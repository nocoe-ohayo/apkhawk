"""Round-6 regressions.

baseline self-suppression, string-pool blowup, made-up platform
permissions as guards, launcher exemption on services, --sdks
duplicate budgets, nested-zip budget, secrets in filenames/labels,
endpoint redaction gaps, duplicate + corrupt entries, NSC padding,
diff severity escalation. plus the atlas snapshot bump.
"""

import io
import json
import struct
import sys
import tempfile
import unittest
import warnings
import zipfile
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from apkhawk import scan_path  # noqa: E402
from apkhawk import scanner, sdks as sdks_mod  # noqa: E402
from apkhawk.axml import AxmlError, _parse_string_pool  # noqa: E402
from apkhawk.checks import run_manifest_checks  # noqa: E402
from apkhawk.cli import main as cli_main  # noqa: E402
from apkhawk.diff import apply_baseline, baseline_document, diff_results, load_baseline  # noqa: E402
from apkhawk.models import Component, Finding, Manifest, ScanResult  # noqa: E402
from apkhawk.report import to_html, to_json, to_markdown, to_sarif, to_text  # noqa: E402

ANDROID = "http://schemas.android.com/apk/res/android"
ROOT = Path(__file__).resolve().parents[1]
CLEAN = ('<application android:allowBackup="false" '
         'android:usesCleartextTraffic="false" '
         'android:networkSecurityConfig="@7f0d0001">{}</application>')


def manifest_xml(body):
    return (f'<manifest xmlns:android="{ANDROID}" '
            'package="com.example.x" android:versionCode="1" '
            'android:versionName="1.0">'
            '<uses-sdk android:minSdkVersion="26" '
            f'android:targetSdkVersion="35"/>{body}</manifest>').encode()


def make_apk(tmp, manifest=None, entries=(), name="app.apk"):
    # entries is a list of pairs so duplicates are possible
    path = Path(tmp) / name
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("AndroidManifest.xml",
                        manifest or manifest_xml(CLEAN.format("")))
            for entry_name, blob in entries:
                zf.writestr(entry_name, blob)
    return path


def by_rule(result, rule):
    return [f for f in result.findings if f.rule_id == rule]


class BaselineSameFileTest(unittest.TestCase):
    def test_same_file_refused_and_untouched(self):
        with tempfile.TemporaryDirectory() as tmp:
            apk = make_apk(tmp, manifest_xml(
                '<application android:debuggable="true" '
                'android:allowBackup="false"/>'))
            base = Path(tmp) / "baseline.json"
            base.write_text('{"findings": []}')
            code = cli_main([str(apk), "--baseline", str(base),
                             "--write-baseline", str(base),
                             "--fail-on", "low"])
            self.assertEqual(code, 2)
            self.assertEqual(base.read_text(), '{"findings": []}')


class StringPoolTest(unittest.TestCase):
    def _pool(self, offsets, blob):
        header = struct.pack("<IIIII", len(offsets), 0, 0x100,
                             28 + 4 * len(offsets), 0)
        payload = header + b"".join(
            struct.pack("<I", o) for o in offsets) + blob
        chunk = struct.pack("<HHI", 1, 28, 8 + len(payload)) + payload
        return chunk

    def test_duplicate_offsets_share_one_copy(self):
        long_s = "A" * 5000
        enc = long_s.encode()
        # utf8 pool entry: two 2-byte lengths, bytes, NUL
        entry = bytes([0x80 | (len(long_s) >> 8), len(long_s) & 0xFF,
                       0x80 | (len(enc) >> 8), len(enc) & 0xFF]) \
            + enc + b"\x00"
        chunk = self._pool([0] * 50_000, entry)
        budget = [8_000_000]
        strings = _parse_string_pool(chunk, 0, 28, len(chunk), budget)
        self.assertEqual(len(strings), 50_000)
        self.assertTrue(all(s is strings[0] for s in strings))
        self.assertEqual(budget[0], 8_000_000 - 5000)  # decoded once

    def test_total_decoded_budget_enforced(self):
        entry = bytes([5, 5]) + b"hello\x00"
        chunk = self._pool([0], entry)
        with self.assertRaises(AxmlError):
            _parse_string_pool(chunk, 0, 28, len(chunk), [4])

    def test_offset_outside_chunk_rejected(self):
        chunk = self._pool([999_999], b"\x01\x01a\x00")
        with self.assertRaises(AxmlError):
            _parse_string_pool(chunk, 0, 28, len(chunk), [100])


class GuardAndLauncherTest(unittest.TestCase):
    def _check(self, comp):
        m = Manifest(package="com.example.x", target_sdk=35,
                     application={"allowBackup": False},
                     components=[comp])
        return [f for f in run_manifest_checks(m) if f.rule_id == "AH032"]

    def test_made_up_platform_permission_is_not_a_guard(self):
        for perm in ("android.permission.TOTALLY_MADE_UP",
                     "android.permission.ACCESS_LOCATION_EXTRA_COMMANDS"):
            comp = Component("service", ".S", {"exported": True,
                                               "permission": perm})
            self.assertEqual(len(self._check(comp)), 1, perm)

    def test_real_signature_platform_permission_still_guards(self):
        for perm in ("android.permission.BIND_INPUT_METHOD",
                     "android.permission.MANAGE_DOCUMENTS",
                     "com.example.x.permission.SYNC"):
            comp = Component("service", ".S", {"exported": True,
                                               "permission": perm})
            self.assertEqual(self._check(comp), [], perm)

    def test_launcher_exemption_is_activities_only(self):
        for kind in ("service", "receiver"):
            comp = Component(kind, ".X", {"exported": True},
                             actions=["android.intent.action.MAIN"],
                             categories=["android.intent.category.LAUNCHER"],
                             has_intent_filter=True)
            self.assertEqual(len(self._check(comp)), 1, kind)
        alias = Component("activity-alias", ".Main", {"exported": True},
                          actions=["android.intent.action.MAIN"],
                          categories=["android.intent.category.LAUNCHER"],
                          has_intent_filter=True)
        self.assertEqual(self._check(alias), [])


class SecretInNameTest(unittest.TestCase):
    SECRET = "sk_live_" + "Ab3dEf6hIjKlMnOpQrStUv"

    def test_secret_filename_and_label_not_in_reports(self):
        body = (f'<application android:label="{self.SECRET}" '
                'android:allowBackup="false">'
                f'<meta-data android:name="MY_SECRET_{self.SECRET}" '
                'android:value="abcd1234efgh5678"/></application>')
        with tempfile.TemporaryDirectory() as tmp:
            apk = make_apk(tmp, manifest_xml(body), [
                (f"assets/{self.SECRET}.txt", self.SECRET.encode())])
            result = scan_path(apk, include_endpoints=True)
        self.assertTrue(by_rule(result, "AH057"))
        for report in (to_text(result), to_json(result),
                       to_markdown(result), to_html(result),
                       to_sarif(result)):
            self.assertNotIn(self.SECRET, report)


class EndpointRedactionTest(unittest.TestCase):
    def test_key_pwd_pass_sig_redacted(self):
        blob = b" ".join([
            b"https://api.example.net/a?key=KEYVALUE123&x=1",
            b"https://api.example.net/b?pwd=PWDVALUE123",
            b"https://api.example.net/c?pass=PASSVALUE123",
            b"https://api.example.net/d?sig=SIGVALUE123",
            b"https://api.example.net/e?x-sig=SIGVALUE456",
            b"https://api.example.net/f?monkey=banana",
            b"assets.example.net/v1?key=BAREKEY12345",
        ])
        with tempfile.TemporaryDirectory() as tmp:
            apk = make_apk(tmp, entries=[("assets/cfg.txt", blob)])
            result = scan_path(apk, include_endpoints=True)
        joined = " ".join(e["endpoint"] for e in result.endpoints)
        for leaked in ("KEYVALUE123", "PWDVALUE123", "PASSVALUE123",
                       "SIGVALUE123", "SIGVALUE456", "BAREKEY12345"):
            self.assertNotIn(leaked, joined)
        self.assertIn("monkey=banana", joined)  # not a credential


class DuplicateAndCorruptTest(unittest.TestCase):
    SECRET = "sk_live_" + "Zx9Qw8Er7Ty6Ui5Op4As3D"

    def test_first_copy_secret_still_found(self):
        with tempfile.TemporaryDirectory() as tmp:
            apk = make_apk(tmp, entries=[
                ("assets/a.txt", self.SECRET.encode()),
                ("assets/a.txt", b"nothing here"),
            ])
            result = scan_path(apk)
        self.assertTrue(by_rule(result, "AH057"))
        self.assertTrue(any("Duplicate" in f.title
                            for f in by_rule(result, "AH080")))

    def test_first_copy_manifest_still_checked(self):
        clean = manifest_xml(CLEAN.format(""))
        dirty = manifest_xml(
            '<application android:debuggable="true" '
            'android:allowBackup="false"/>')
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "app.apk"
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                with zipfile.ZipFile(path, "w") as zf:
                    zf.writestr("AndroidManifest.xml", dirty)
                    zf.writestr("AndroidManifest.xml", clean)
            result = scan_path(path)
        self.assertTrue(by_rule(result, "AH001"))

    def test_corrupt_entry_is_reported_not_silent(self):
        marker = b"CORRUPTME" * 100
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "app.apk"
            with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED) as zf:
                zf.writestr("AndroidManifest.xml",
                            manifest_xml(CLEAN.format("")))
                zf.writestr("assets/blob.bin", marker)
            data = bytearray(path.read_bytes())
            at = data.index(marker)
            data[at] ^= 0xFF      # CRC won't match anymore
            path.write_bytes(bytes(data))
            result = scan_path(path)
        hits = [f for f in by_rule(result, "AH080")
                if "unreadable" in f.title]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].severity, "medium")
        self.assertIn("assets/blob.bin", hits[0].evidence)


class NestedBudgetTest(unittest.TestCase):
    def test_nested_read_capped_by_remaining_budget(self):
        inner_buf = io.BytesIO()
        with zipfile.ZipFile(inner_buf, "w", zipfile.ZIP_STORED) as zf:
            for i in range(50):
                zf.writestr(f"f{i}.bin", b"x" * 20_000)
        blob = inner_buf.getvalue()

        class Counting(io.BytesIO):
            read_bytes = 0

            def read(self, n=-1):
                data = super().read(n)
                self.read_bytes += len(data)
                return data

        stream = Counting(blob)
        budget = scanner._Budget(50_000)
        scanner._scan_stream(stream, "assets/inner.zip",
                             scan_secrets=True, budget=budget,
                             findings=[], http_hosts=set())
        # 50k budget + at most a 1-byte peek, not the whole 1MB blob
        self.assertLessEqual(stream.read_bytes, 50_002)
        self.assertTrue(budget.exhausted)

    def test_corrupt_inner_entry_reported(self):
        inner_buf = io.BytesIO()
        marker = b"INNERBAD" * 50
        with zipfile.ZipFile(inner_buf, "w", zipfile.ZIP_STORED) as zf:
            zf.writestr("a.txt", marker)
        inner = bytearray(inner_buf.getvalue())
        inner[inner.index(marker)] ^= 0xFF
        with tempfile.TemporaryDirectory() as tmp:
            apk = make_apk(tmp, entries=[("assets/inner.zip",
                                          bytes(inner))])
            result = scan_path(apk)
        hits = [f for f in by_rule(result, "AH080")
                if "unreadable" in f.title]
        self.assertTrue(hits)
        self.assertIn("inner.zip!a.txt", hits[0].evidence)


class SdksDuplicateBudgetTest(unittest.TestCase):
    def test_duplicate_dex_first_copy_scanned(self):
        with tempfile.TemporaryDirectory() as tmp:
            apk = make_apk(tmp, entries=[
                ("classes.dex", b"Lcom/umeng/analytics/MobclickAgent;"),
                ("classes.dex", b"nothing"),
            ])
            result = scan_path(apk, include_sdks=True)
        self.assertIn("umeng-analytics", {s["id"] for s in result.sdks})

    def test_duplicate_manifests_share_budget(self):
        entries = [("AndroidManifest.xml", b"x" * 5000)] * 20
        # make_apk writes the real manifest first, then the dupes
        with tempfile.TemporaryDirectory() as tmp:
            apk = make_apk(tmp, entries=entries)
            with mock.patch.object(sdks_mod, "MAX_MANIFEST_BYTES", 4096):
                _matches, source = sdks_mod.detect_sdks_in_apk(apk)
        self.assertIn("manifest scan capped", source)


class NscPaddingTest(unittest.TestCase):
    def test_dummy_xml_padding_does_not_bury_config(self):
        entries = [(f"res/xml/a{i:03d}.xml", b"<foo/>")
                   for i in range(150)]
        entries.append((
            "res/xml/zzz.xml",
            b'<network-security-config>'
            b'<base-config cleartextTrafficPermitted="true"/>'
            b'</network-security-config>'))
        with tempfile.TemporaryDirectory() as tmp:
            result = scan_path(make_apk(tmp, entries=entries))
        self.assertTrue(by_rule(result, "AH070"))

    def test_oversized_config_skip_is_medium(self):
        big = (b'<network-security-config><!--' + b"x" * (1100 * 1024)
               + b'--><base-config cleartextTrafficPermitted="true"/>'
               b'</network-security-config>')
        with tempfile.TemporaryDirectory() as tmp:
            apk = make_apk(tmp, entries=[
                ("res/xml/network_security_config.xml", big)])
            result = scan_path(apk)
        hits = [f for f in by_rule(result, "AH080")
                if "network config" in f.title]
        self.assertTrue(hits)
        self.assertEqual(hits[0].severity, "medium")


class DiffEscalationTest(unittest.TestCase):
    def _result(self, severity):
        r = ScanResult(target="app.apk",
                       manifest=Manifest(package="com.example.x"))
        r.findings = [Finding("AH003", severity, "Backups are allowed",
                              "detail", "application/@allowBackup=true")]
        return r

    def test_severity_escalation_shows_in_diff(self):
        diff = diff_results(self._result("low"), self._result("high"))
        self.assertEqual([f["severity"]
                          for f in diff["findings"]["added"]], ["high"])
        self.assertEqual([f["severity"]
                          for f in diff["findings"]["removed"]], ["low"])

    def test_baseline_does_not_suppress_escalation(self):
        doc = baseline_document(self._result("low"))
        known = load_baseline(json.dumps(doc))
        escalated = self._result("high")
        apply_baseline(escalated, known)
        self.assertEqual(len(escalated.findings), 1)
        same = self._result("low")
        apply_baseline(same, known)
        self.assertEqual(same.findings, [])


class SnapshotTest(unittest.TestCase):
    def test_embedded_snapshot_and_readme_counts(self):
        data = json.loads((ROOT / "src/apkhawk/data/sdks.json")
                          .read_text(encoding="utf-8"))
        self.assertEqual(len(data["sdks"]), 63)
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("63 Chinese SDK fingerprints", readme)
        self.assertIn("16 agent skills", readme)
        self.assertNotIn("56 SDKs", readme)


if __name__ == "__main__":
    unittest.main()
