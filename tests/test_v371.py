"""0.37.1: maintenance round -- lying zip headers, baseline
fingerprints, logcat line shapes, AH204 launch owners.

Read requests are capped at the declared entry size + 1
(zipfile decompresses the full chunk before truncating to the
declared size and CRC-failing, so a dex declaring 10 bytes
over 8 MiB of zeros cost 1 MiB a copy, charged to nobody), and
budgets charge failed reads too. ELF phdr tables past the read prefix are
AH115 instead of a decompression order. Baseline fingerprints
hash the scrubbed title/evidence the file actually stores, so a
baseline suppresses its own findings. Logcat lines are capped
and the threadtime split is linear (space runs were quadratic).
One unreferenced bad dex string offset no longer kills the dex.
AH204 knows Service/Application/Fragment/ContextCompat launches
and startForegroundService. frida --rule typos exit 2.
"""

import io
import json
import struct
import sys
import tempfile
import unittest
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from apkhawk.cli import main  # noqa: E402
from apkhawk.dex import dex_findings, parse_dex  # noqa: E402
from apkhawk.diff import (apply_baseline, baseline_document,  # noqa: E402
                          load_baseline_doc)
from apkhawk.dynamic import (correlate_logcat,  # noqa: E402
                             parse_logcat_line, select_hooks)
from apkhawk.models import Finding, Manifest, ScanResult  # noqa: E402
from apkhawk.report import to_json  # noqa: E402
from apkhawk.scanner import scan_path  # noqa: E402
from axml_builder import build_axml  # noqa: E402
from dex_builder import build_dex  # noqa: E402
from test_v310 import result_with  # noqa: E402

MANIFEST = build_axml(("manifest", {"package": "com.example.x"}, [
    ("application", {"label": "x"}, [])]))
INTENT = "Landroid/content/Intent;"


def make_apk(tmp, entries, name="app.apk"):
    path = Path(tmp) / name
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for entry_name, blob in entries.items():
            z.writestr(entry_name, blob)
    return path


def lie_about_sizes(path, suffix, declared=10):
    """Patch central-directory uncompressed sizes for entries
    ending in suffix; the deflate stream still holds the truth."""
    data = bytearray(path.read_bytes())
    pos = 0
    while True:
        i = data.find(b"PK\x01\x02", pos)
        if i < 0:
            break
        nlen, elen, clen = struct.unpack_from("<HHH", data, i + 28)
        if bytes(data[i + 46:i + 46 + nlen]).endswith(suffix):
            struct.pack_into("<I", data, i + 24, declared)
        pos = i + 46 + nlen + elen + clen
    path.write_bytes(bytes(data))


class LyingZipBudgetTest(unittest.TestCase):
    def test_dex_budget_charges_actual_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            entries = {"AndroidManifest.xml": MANIFEST}
            for i in range(10):
                entries[f"classes{i}.dex" if i else "classes.dex"] = \
                    b"\0" * (8 * 1024 * 1024)
            apk = make_apk(tmp, entries)
            lie_about_sizes(apk, b".dex")
            requests = []
            real_open = zipfile.ZipFile.open

            def recording_open(self, name, mode="r", pwd=None):
                fh = real_open(self, name, mode, pwd)
                filename = getattr(name, "filename", str(name))
                if filename.endswith(".dex"):
                    real_read = fh.read

                    def read(n=-1):
                        requests.append(n)
                        return real_read(n)
                    fh.read = read
                return fh

            with mock.patch.object(zipfile.ZipFile, "open",
                                   recording_open):
                result = scan_path(apk, scan_secrets=False)
            # zipfile decompresses the full requested chunk before
            # truncating to the declared 10 bytes and CRC-failing,
            # so the request itself is the budget: never ask for
            # more than declared+1. (This used to ask for 1 MiB
            # per copy, ten copies, charged to nobody.)
            self.assertTrue(requests)
            self.assertLessEqual(max(requests), 11)
            self.assertTrue(any(
                f.rule_id == "AH080" for f in result.findings))

    def test_elf_phdr_table_past_prefix_not_read(self):
        elf = bytearray(64)
        elf[:4] = b"\x7fELF"
        elf[4] = 2
        elf[5] = 1
        struct.pack_into("<HHIQQQIHHHHHH", elf, 16,
                         3, 183, 1, 0, 64 * 1024 * 1024, 0, 0,
                         64, 56, 1, 0, 0, 0)
        with tempfile.TemporaryDirectory() as tmp:
            apk = make_apk(tmp, {
                "AndroidManifest.xml": MANIFEST,
                "lib/arm64-v8a/libx.so":
                    bytes(elf) + b"\0" * (64 * 1024 * 1024)})
            result = scan_path(apk, scan_secrets=False)
        ah115 = [f for f in result.findings if f.rule_id == "AH115"]
        self.assertEqual(len(ah115), 1)
        self.assertIn("past the", ah115[0].detail)
        # hardening claims need the segments; none were read
        self.assertNotIn("AH116",
                         {f.rule_id for f in result.findings})


class BaselineFingerprintTest(unittest.TestCase):
    def _roundtrip(self, title, evidence):
        finding = Finding("AH032", "high", title, "d", evidence,
                          "fix")
        result = ScanResult(
            target="x.apk",
            manifest=Manifest(package="com.example.x"),
            findings=[finding])
        for doc in (json.dumps(baseline_document(result)),
                    to_json(result)):
            counter, _pkg = load_baseline_doc(doc)
            again = ScanResult(
                target="x.apk",
                manifest=Manifest(package="com.example.x"),
                findings=[finding])
            self.assertEqual(apply_baseline(again, counter), 1)

    def test_secret_shaped_title_suppresses_itself(self):
        self._roundtrip(
            "Exported service: AKIAIOSFODNN7EXAMPLE",
            "service AKIAIOSFODNN7EXAMPLE")

    def test_bidi_and_ansi_titles_suppress_themselves(self):
        self._roundtrip("Exported .Main\u202egnp",
                        "activity .Main\u202egnp")
        self._roundtrip("Weird \x1b[31mred\x1b[0m name",
                        "evidence \x1b[31mred")


class LogcatLineCapTest(unittest.TestCase):
    def test_space_run_line_is_not_quadratic(self):
        # Used to hang for minutes in the threadtime tag regex.
        entry = parse_logcat_line(
            1, "12-28 10:00:00.000  1234  1234 D " + " " * 200000)
        self.assertFalse(entry.parsed)

    def test_repeated_prefix_line_is_capped(self):
        result = result_with()
        report = correlate_logcat(result, ["PrivateKey " * 8000])
        self.assertEqual(report["lines_total"], 1)

    def test_threadtime_still_parses(self):
        entry = parse_logcat_line(
            7, "12-28 10:00:00.000  1234  5678 D My Tag: "
               "hello: world")
        self.assertTrue(entry.parsed)
        self.assertEqual((entry.pid, entry.level, entry.tag,
                          entry.message),
                         ("1234", "D", "My Tag", "hello: world"))

    def test_signal_before_cap_still_found(self):
        report = correlate_logcat(result_with(), [
            "12-28 10:00:00.000  1234  1234 D App: "
            "DownloadManager enqueue " + "x" * 50000])
        self.assertIn("AH206", report["signals"])


class DexBadStringOffsetTest(unittest.TestCase):
    def test_unreferenced_bad_offset_does_not_kill_dex(self):
        blob = bytearray(build_dex(
            methods=[("Ljava/security/SecureRandom;",
                      "getInstance")],
            strings=["SHA1PRNG", "zzzzunused"]))
        # last string id (zzzzunused, unreferenced) -> past EOF
        struct.pack_into("<I", blob, 112 + 4 * 5, 999999)
        refs = parse_dex(bytes(blob))
        self.assertEqual(refs.algo_strings, {"SHA1PRNG"})
        findings = dex_findings({"classes.dex": refs})
        self.assertIn("AH200", {f.rule_id for f in findings})


class IntentForwardingOwnersTest(unittest.TestCase):
    def _rules(self, methods):
        return dex_findings(
            {"classes.dex": parse_dex(build_dex(methods=methods))})

    def test_service_start_foreground_service(self):
        findings = self._rules([
            (INTENT, "getParcelableExtra"),
            ("Landroid/app/Service;", "startForegroundService")])
        self.assertIn("AH204", {f.rule_id for f in findings})
        targets, unhooked = select_hooks(result_with(*findings))
        self.assertEqual(unhooked, [])
        self.assertIn(("android.app.Service",
                       "startForegroundService"),
                      {(t.cls, t.method) for t in targets})

    def test_fragment_and_contextcompat_launches(self):
        for owner, name in (
                ("Landroidx/fragment/app/Fragment;",
                 "startActivity"),
                ("Landroidx/core/content/ContextCompat;",
                 "startActivity"),
                ("Landroid/app/Application;", "sendBroadcast")):
            findings = self._rules([
                (INTENT, "getSerializableExtra"), (owner, name)])
            self.assertIn("AH204", {f.rule_id for f in findings},
                          owner)

    def test_fragment_has_no_start_service(self):
        # honest per-owner sets: this ref can't compile, and
        # inventing it would hook a method that doesn't exist
        findings = self._rules([
            (INTENT, "getParcelableExtra"),
            ("Landroidx/fragment/app/Fragment;", "startService")])
        self.assertNotIn("AH204", {f.rule_id for f in findings})

    def test_grant_uri_permission_service_owner(self):
        findings = self._rules([
            ("Landroid/app/Service;", "grantUriPermission")])
        hits = [f for f in findings if f.rule_id == "AH195"]
        self.assertEqual([f.severity for f in hits], ["low"])


class FridaRuleTypoTest(unittest.TestCase):
    def test_malformed_rule_exits_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            apk = make_apk(tmp, {"AndroidManifest.xml": MANIFEST})
            with redirect_stdout(io.StringIO()), \
                    redirect_stderr(io.StringIO()):
                self.assertEqual(
                    main(["frida", str(apk), "--rule", "AH09O"]), 2)
                self.assertEqual(
                    main(["frida", str(apk), "--rule", "AH090"]), 0)


if __name__ == "__main__":
    unittest.main()
