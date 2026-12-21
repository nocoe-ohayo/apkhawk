"""Round-4 deep-audit regressions + diff/baseline.

Each test names the hole it plugs: AH023 int protectionLevel, AH032
launcher/weak-guard bypasses, namespace overwrite, fake signing
block, decompression budgets, malformed-input exit 2, secret shapes,
report injection, action.yml guards.
"""

import io
import json
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from apkhawk import scan_path  # noqa: E402
from apkhawk.checks import protection_level_name, run_manifest_checks  # noqa: E402
from apkhawk.cli import main as cli_main  # noqa: E402
from apkhawk.diff import diff_results  # noqa: E402
from apkhawk.models import Component, Manifest  # noqa: E402
from apkhawk.report import to_markdown, to_text  # noqa: E402
from axml_builder import build_axml  # noqa: E402

ANDROID = "http://schemas.android.com/apk/res/android"


def manifest_xml(body: str, package="com.example.x", extra="") -> bytes:
    return (f'<manifest xmlns:android="{ANDROID}" package="{package}" '
            f'android:versionCode="1" android:versionName="1.0" {extra}>'
            f'<uses-sdk android:minSdkVersion="26" '
            f'android:targetSdkVersion="35"/>{body}</manifest>').encode()


def make_apk(tmp: Path, manifest: bytes, entries: dict | None = None,
             name="app.apk", signing_block: bytes | None = None) -> Path:
    path = tmp / name
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", manifest)
        for entry_name, blob in (entries or {}).items():
            zf.writestr(entry_name, blob)
    if signing_block is not None:
        _insert_signing_block(path, signing_block)
    return path


def _insert_signing_block(path: Path, pairs: list[tuple[int, bytes]]) -> None:
    """Splice a structurally valid APK Signing Block before the CD."""
    data = path.read_bytes()
    eocd = data.rfind(b"PK\x05\x06")
    cd_size, cd_offset = struct.unpack_from("<II", data, eocd + 12)
    pair_blob = b"".join(
        struct.pack("<QI", 4 + len(v), pid) + v for pid, v in pairs)
    block_size = len(pair_blob) + 24
    block = (struct.pack("<Q", block_size) + pair_blob
             + struct.pack("<Q", block_size) + b"APK Sig Block 42")
    out = bytearray(data[:cd_offset] + block + data[cd_offset:])
    new_eocd = eocd + len(block)
    struct.pack_into("<I", out, new_eocd + 16, cd_offset + len(block))
    path.write_bytes(bytes(out))


def _len_prefixed(blob: bytes) -> bytes:
    return struct.pack("<I", len(blob)) + blob


def _der_seq(payload: bytes) -> bytes:
    if len(payload) < 128:
        return b"\x30" + bytes([len(payload)]) + payload
    return b"\x30\x81" + bytes([len(payload)]) + payload


def fake_x509(text: bytes) -> bytes:
    # SEQUENCE { SEQUENCE { ...text... } } — DER-shaped enough
    # for the scanner's cert check, like a real certificate.
    return _der_seq(_der_seq(text))


def fake_pkcs7(text: bytes) -> bytes:
    oid = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02"
    return _der_seq(oid + text)


V1_ENTRIES = {
    "META-INF/MANIFEST.MF": b"Manifest-Version: 1.0\r\n\r\n",
    "META-INF/CERT.SF": b"Signature-Version: 1.0\r\n\r\n",
    "META-INF/CERT.RSA": fake_pkcs7(b"real cert bytes"),
}


def v2_signer_value(cert: bytes) -> bytes:
    certs = _len_prefixed(fake_x509(cert))
    signed_data = _len_prefixed(b"") + _len_prefixed(certs) + _len_prefixed(b"")
    signer = _len_prefixed(signed_data) + _len_prefixed(b"") + _len_prefixed(b"")
    return _len_prefixed(signer)


CLEAN_APP = ('<application android:allowBackup="false" '
             'android:usesCleartextTraffic="false"/>')


class ProtectionLevelTest(unittest.TestCase):
    def test_int_mapping(self):
        self.assertEqual(protection_level_name(0), "normal")
        self.assertEqual(protection_level_name(1), "dangerous")
        self.assertEqual(protection_level_name(2), "signature")
        self.assertEqual(protection_level_name(3), "signatureOrSystem")
        self.assertEqual(protection_level_name(0x12), "signature")  # +flag
        self.assertEqual(protection_level_name("0"), "normal")
        self.assertEqual(protection_level_name("signature|privileged"), "signature")
        self.assertEqual(protection_level_name(None), "normal")

    def test_ah023_fires_on_binary_axml_int(self):
        # aapt compiles protectionLevel to a typed int; AH023 used to
        # compare against the string "normal" and never fire on APKs.
        tree = ("manifest", {"package": "com.example.x"}, [
            ("uses-sdk", {"minSdkVersion": 26, "targetSdkVersion": 35}, []),
            ("permission", {"name": "com.example.x.permission.SYNC",
                            "protectionLevel": 0}, []),
            ("permission", {"name": "com.example.x.permission.ADMIN",
                            "protectionLevel": 2}, []),
            ("application", {"allowBackup": False}, []),
        ])
        with tempfile.TemporaryDirectory() as tmp:
            apk = make_apk(Path(tmp), build_axml(tree))
            ids = [f.title for f in scan_path(apk).findings
                   if f.rule_id == "AH023"]
        self.assertEqual(len(ids), 1)
        self.assertIn("SYNC", ids[0])


class ExportedGuardTest(unittest.TestCase):
    def _manifest(self, comp, defined=None):
        return Manifest(package="com.example.x", target_sdk=35,
                        application={"allowBackup": False},
                        defined_permissions=defined or [],
                        components=[comp])

    def test_launcher_plus_browsable_flagged(self):
        comp = Component(
            "activity", ".MainActivity", {"exported": True},
            actions=["android.intent.action.MAIN",
                     "android.intent.action.VIEW"],
            categories=["android.intent.category.LAUNCHER",
                        "android.intent.category.BROWSABLE"],
            has_intent_filter=True, data_schemes=["https"])
        ids = {f.rule_id for f in run_manifest_checks(self._manifest(comp))}
        self.assertIn("AH032", ids)

    def test_pure_launcher_still_exempt(self):
        comp = Component(
            "activity", ".MainActivity", {"exported": True},
            actions=["android.intent.action.MAIN"],
            categories=["android.intent.category.LAUNCHER"],
            has_intent_filter=True)
        ids = {f.rule_id for f in run_manifest_checks(self._manifest(comp))}
        self.assertNotIn("AH032", ids)

    def test_internet_is_not_a_guard(self):
        comp = Component("service", ".SyncService",
                         {"exported": True,
                          "permission": "android.permission.INTERNET"})
        findings = [f for f in run_manifest_checks(self._manifest(comp))
                    if f.rule_id == "AH032"]
        self.assertEqual(len(findings), 1)
        self.assertIn("not a guard", findings[0].detail)

    def test_own_normal_permission_is_not_a_guard(self):
        comp = Component("service", ".SyncService",
                         {"exported": True,
                          "permission": "com.example.x.permission.SYNC"})
        defined = [{"name": "com.example.x.permission.SYNC",
                    "protectionLevel": "0"}]
        ids = {f.rule_id for f in run_manifest_checks(
            self._manifest(comp, defined))}
        self.assertIn("AH032", ids)

    def test_own_signature_permission_guards(self):
        comp = Component("service", ".SyncService",
                         {"exported": True,
                          "permission": "com.example.x.permission.SYNC"})
        defined = [{"name": "com.example.x.permission.SYNC",
                    "protectionLevel": "2"}]
        ids = {f.rule_id for f in run_manifest_checks(
            self._manifest(comp, defined))}
        self.assertNotIn("AH032", ids)


class NamespaceTest(unittest.TestCase):
    def test_foreign_ns_does_not_overwrite_android_attr(self):
        xml = manifest_xml(
            '<application xmlns:foo="http://example.com/foo" '
            'android:debuggable="true" foo:debuggable="false" '
            'android:allowBackup="false"/>')
        with tempfile.TemporaryDirectory() as tmp:
            apk = make_apk(Path(tmp), xml)
            ids = {f.rule_id for f in scan_path(apk).findings}
        self.assertIn("AH001", ids)

    def test_foreign_ns_alone_no_false_positive(self):
        xml = manifest_xml(
            '<application xmlns:foo="http://example.com/foo" '
            'foo:debuggable="true" android:allowBackup="false"/>')
        with tempfile.TemporaryDirectory() as tmp:
            apk = make_apk(Path(tmp), xml)
            ids = {f.rule_id for f in scan_path(apk).findings}
        self.assertNotIn("AH001", ids)


class SigningBlockTest(unittest.TestCase):
    def test_magic_in_asset_is_not_signing(self):
        with tempfile.TemporaryDirectory() as tmp:
            apk = make_apk(Path(tmp), manifest_xml(CLEAN_APP),
                           {"assets/note.txt": b"APK Sig Block 42", **V1_ENTRIES})
            result = scan_path(apk)
        self.assertFalse(result.metadata["signing"]["v2_or_newer_block"])
        self.assertIn("AH061", {f.rule_id for f in result.findings})

    def test_real_v2_block_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            apk = make_apk(Path(tmp), manifest_xml(CLEAN_APP),
                           dict(V1_ENTRIES))
            _insert_signing_block(apk, [(0x7109871A, v2_signer_value(b"cert"))])
            result = scan_path(apk)
        self.assertEqual(result.metadata["signing"]["schemes"], ["v2"])
        self.assertNotIn("AH061", {f.rule_id for f in result.findings})

    def test_v2_debug_cert_detected_without_v1(self):
        with tempfile.TemporaryDirectory() as tmp:
            apk = make_apk(Path(tmp), manifest_xml(CLEAN_APP))
            _insert_signing_block(
                apk, [(0x7109871A, v2_signer_value(b"... Android Debug ..."))])
            result = scan_path(apk)
        self.assertTrue(result.metadata["signing"]["debug_certificate"])
        self.assertIn("AH060", {f.rule_id for f in result.findings})

    def test_lowercase_v1_suffix(self):
        with tempfile.TemporaryDirectory() as tmp:
            apk = make_apk(Path(tmp), manifest_xml(CLEAN_APP),
                           {"META-INF/MANIFEST.MF": b"Manifest-Version: 1.0\r\n\r\n",
                            "META-INF/cert.sf": b"Signature-Version: 1.0\r\n\r\n",
                            "META-INF/cert.rsa": fake_pkcs7(b"... Android Debug ...")})
            result = scan_path(apk)
        self.assertTrue(result.metadata["signing"]["debug_certificate"])


class MalformedInputTest(unittest.TestCase):
    def test_crc_damage_exits_2_not_traceback(self):
        with tempfile.TemporaryDirectory() as tmp:
            apk = make_apk(Path(tmp), manifest_xml(CLEAN_APP),
                           {"classes.dex": b"x" * 1000})
            data = bytearray(apk.read_bytes())
            # Corrupt the manifest entry's CRC in the central directory
            # (first PK\x01\x02 record, CRC at +16).
            idx = data.find(b"PK\x01\x02")
            data[idx + 16] ^= 0xFF
            apk.write_bytes(bytes(data))
            self.assertEqual(cli_main([str(apk)]), 2)

    def test_truncated_axml_exits_2(self):
        tree = ("manifest", {"package": "com.example.x"}, [
            ("application", {"debuggable": True}, [])])
        blob = build_axml(tree)[:40]
        with tempfile.TemporaryDirectory() as tmp:
            apk = make_apk(Path(tmp), blob)
            self.assertEqual(cli_main([str(apk)]), 2)

    def test_deeply_nested_xml_exits_2(self):
        xml = manifest_xml("<application>" + "<a>" * 600 + "</a>" * 600
                           + "</application>")
        with tempfile.TemporaryDirectory() as tmp:
            apk = make_apk(Path(tmp), xml)
            self.assertEqual(cli_main([str(apk)]), 2)

    def test_huge_string_pool_rejected(self):
        tree = ("manifest", {"package": "com.example.x"}, [])
        blob = bytearray(build_axml(tree))
        # String pool chunk starts at 8; string_count at +8 within it.
        struct.pack_into("<I", blob, 8 + 8, 0xFFFFFFFF)
        with tempfile.TemporaryDirectory() as tmp:
            apk = make_apk(Path(tmp), bytes(blob))
            self.assertEqual(cli_main([str(apk)]), 2)

    def test_oversized_manifest_rejected(self):
        big = manifest_xml(CLEAN_APP + "<!--" + "x" * (17 * 1024 * 1024) + "-->")
        with tempfile.TemporaryDirectory() as tmp:
            apk = make_apk(Path(tmp), big)
            self.assertEqual(cli_main([str(apk)]), 2)


class SecretsTest(unittest.TestCase):
    def _scan(self, entries, **kwargs):
        with tempfile.TemporaryDirectory() as tmp:
            apk = make_apk(Path(tmp), manifest_xml(CLEAN_APP), entries)
            return scan_path(apk, **kwargs)

    def test_json_and_properties_and_xml_forms(self):
        result = self._scan({
            "assets/config.json": b'{"api_key": "abcd1234efgh5678"}',
            "assets/app.properties": b"password=hunter2hunter2\n",
            "res/values/strings.xml":
                b"<resources><string name=\"api_key\">"
                b"zzzz9999yyyy8888</string></resources>",
        })
        hits = [f for f in result.findings if f.rule_id == "AH055"]
        self.assertEqual(len(hits), 3)

    def test_secret_in_so_and_renamed_png(self):
        result = self._scan({
            "lib/arm64-v8a/libx.so": b"\x7fELF....AKIAIOSFODNN7EXAMPLE....",
            "assets/logo.png": b"not a png: ghp_" + b"A" * 36,
            "assets/real.png": b"\x89PNG\r\n\x1a\nAKIAIOSFODNN7EXAMPLE",
        })
        titles = " ".join(f.title for f in result.findings)
        self.assertIn("libx.so", titles)
        self.assertIn("logo.png", titles)
        self.assertNotIn("real.png", titles)  # real media skipped

    def test_utf16_secret(self):
        blob = 'api_key = "abcd1234efgh5678"'.encode("utf-16-le")
        result = self._scan({"assets/config.txt": blob})
        self.assertIn("AH055", {f.rule_id for f in result.findings})

    def test_nested_zip_secret(self):
        inner = io.BytesIO()
        with zipfile.ZipFile(inner, "w") as zf:
            zf.writestr("config.txt", 'secret = "abcd1234efgh5678"')
        result = self._scan({"assets/bundle.zip": inner.getvalue()})
        hits = [f for f in result.findings if f.rule_id == "AH055"]
        self.assertTrue(any("bundle.zip!config.txt" in f.title for f in hits))

    def test_http_ip_localhost_uppercase_and_no_secrets(self):
        dex = (b"HTTP://192.168.1.10:8080/api http://localhost:3000 "
               b"http://api.example.com")
        result = self._scan({"classes.dex": dex}, scan_secrets=False)
        hits = [f for f in result.findings if f.rule_id == "AH056"]
        self.assertEqual(len(hits), 1)
        self.assertIn("192.168.1.10", hits[0].detail)
        self.assertIn("localhost", hits[0].detail)

    def test_placeholder_not_flagged(self):
        result = self._scan({
            "assets/config.json": b'{"api_key": "example-key-123456"}'})
        self.assertNotIn("AH055", {f.rule_id for f in result.findings})


class ReportInjectionTest(unittest.TestCase):
    def _result_with_evil_component(self):
        # Binary AXML can carry control chars plain XML can't; build
        # the finding directly to test report-side flattening.
        from apkhawk.models import Finding, ScanResult
        result = ScanResult(target="evil.apk",
                            manifest=Manifest(package="com.example.x"))
        result.findings = [Finding(
            "AH032", "medium",
            "Exported activity: .Evil|![p](https://tracker.example/x)"
            "\n::error::pwned\x1b[31m",
            "detail\n::stop-commands::x",
            "evidence|with|pipes\n::error::again")]
        return result

    def test_markdown_escaped(self):
        md = to_markdown(self._result_with_evil_component())
        self.assertNotIn("![p](", md)
        self.assertNotIn("\n::error::", md)
        self.assertIn("\\|", md)

    def test_text_flattened(self):
        text = to_text(self._result_with_evil_component())
        self.assertNotIn("\n::error::", text)
        self.assertNotIn("\x1b", text)


class DiffBaselineTest(unittest.TestCase):
    OLD = manifest_xml(
        '<uses-permission android:name="android.permission.INTERNET"/>'
        '<application android:allowBackup="false">'
        '<activity android:name=".MainActivity" android:exported="true">'
        '<intent-filter><action android:name="android.intent.action.MAIN"/>'
        '<category android:name="android.intent.category.LAUNCHER"/>'
        '</intent-filter></activity></application>')
    NEW = manifest_xml(
        '<uses-permission android:name="android.permission.INTERNET"/>'
        '<uses-permission android:name="android.permission.READ_SMS"/>'
        '<application android:allowBackup="false" android:debuggable="true">'
        '<activity android:name=".MainActivity" android:exported="true">'
        '<intent-filter><action android:name="android.intent.action.MAIN"/>'
        '<category android:name="android.intent.category.LAUNCHER"/>'
        '</intent-filter></activity>'
        '<service android:name=".SyncService" android:exported="true"/>'
        '</application>')

    def test_diff_contents(self):
        with tempfile.TemporaryDirectory() as tmp:
            old = scan_path(make_apk(Path(tmp), self.OLD, name="old.apk"))
            new = scan_path(make_apk(Path(tmp), self.NEW, name="new.apk"))
        diff = diff_results(old, new)
        self.assertEqual(diff["permissions"]["added"],
                         ["android.permission.READ_SMS"])
        self.assertIn("service .SyncService", diff["components"]["added"])
        self.assertLess(diff["score_delta"], 0)
        added_rules = {f["rule_id"] for f in diff["findings"]["added"]}
        self.assertIn("AH001", added_rules)
        self.assertIn("AH032", added_rules)

    def test_diff_cli_fail_on_new(self):
        with tempfile.TemporaryDirectory() as tmp:
            old = make_apk(Path(tmp), self.OLD, name="old.apk")
            new = make_apk(Path(tmp), self.NEW, name="new.apk")
            self.assertEqual(cli_main(["diff", str(old), str(old)]), 0)
            self.assertEqual(
                cli_main(["diff", str(old), str(new),
                          "--fail-on-new", "high"]), 1)
            out = Path(tmp) / "diff.json"
            self.assertEqual(
                cli_main(["diff", str(old), str(new), "-f", "json",
                          "-o", str(out)]), 0)
            self.assertIn("score_delta", json.loads(out.read_text()))

    def test_baseline_suppresses_known_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            apk = make_apk(Path(tmp), self.NEW)
            baseline = Path(tmp) / "baseline.json"
            self.assertEqual(
                cli_main([str(apk), "--write-baseline", str(baseline)]), 0)
            # Same APK + baseline: nothing new, fail-on stays quiet.
            self.assertEqual(
                cli_main([str(apk), "--baseline", str(baseline),
                          "--fail-on", "low"]), 0)
            # Without baseline it trips.
            self.assertEqual(cli_main([str(apk), "--fail-on", "low"]), 1)

    def test_baseline_from_json_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            apk = make_apk(Path(tmp), self.NEW)
            report = Path(tmp) / "report.json"
            self.assertEqual(
                cli_main([str(apk), "-f", "json", "-o", str(report)]), 0)
            self.assertEqual(
                cli_main([str(apk), "--baseline", str(report),
                          "--fail-on", "low"]), 0)


class ActionYmlTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.action = (Path(__file__).resolve().parents[1]
                      / "action.yml").read_text()

    def test_upload_condition_uses_normalized_outputs(self):
        self.assertIn("steps.scan.outputs.format == 'sarif'", self.action)
        self.assertIn("steps.scan.outputs.upload-sarif == 'true'", self.action)
        self.assertNotIn("inputs.format == 'sarif'", self.action)

    def test_output_cannot_be_the_apk(self):
        self.assertIn('realpath -m -- "$APK_PATH"', self.action)
        self.assertIn('rm -f -- "$OUTPUT"', self.action)

    def test_apk_path_dashdash_guard(self):
        self.assertIn('args+=(-- "$APK_PATH")', self.action)


if __name__ == "__main__":
    unittest.main()
