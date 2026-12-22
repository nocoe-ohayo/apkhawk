"""v0.32: logcat correlation.

Signals must be specific shapes (not "line contains exec"),
examples must be redacted, and the three-way split must not
call manifest findings "static-only" just because logcat
can't see them.
"""

import io
import json
import sys
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from dex_builder import build_dex  # noqa: E402
from test_v310 import MANIFEST, result_with  # noqa: E402

from apkhawk.cli import main  # noqa: E402
from apkhawk.dynamic import (correlate_logcat, logcat_to_text,  # noqa: E402
                             parse_logcat_line, redact_log_line)
from apkhawk.models import Finding  # noqa: E402


def finding(rule, severity="medium"):
    return Finding(rule, severity, rule, "d", "evidence", "fix")


class ParseTests(unittest.TestCase):
    def test_threadtime(self):
        e = parse_logcat_line(
            1, "12-23 04:00:00.123  1234  5678 D MyTag: hello: world")
        self.assertTrue(e.parsed)
        self.assertEqual((e.pid, e.level, e.tag), ("1234", "D", "MyTag"))
        self.assertEqual(e.message, "hello: world")

    def test_threadtime_with_year(self):
        e = parse_logcat_line(
            1, "2026-12-23 04:00:00.123 1234 5678 W Tag: msg")
        self.assertTrue(e.parsed)
        self.assertEqual(e.level, "W")

    def test_brief_and_print(self):
        e = parse_logcat_line(1, "E/AndroidRuntime( 1234): FATAL")
        self.assertEqual((e.level, e.tag, e.pid),
                         ("E", "AndroidRuntime", "1234"))
        e = parse_logcat_line(2, "I/System.out: plain")
        self.assertEqual((e.level, e.tag, e.pid),
                         ("I", "System.out", ""))

    def test_unparsed_still_scanned(self):
        result = result_with(finding("AH090"))
        report = correlate_logcat(result, [
            "--------- beginning of main",
            "\tat java.lang.Runtime.exec(Runtime.java:123)",
        ])
        self.assertEqual(report["lines_parsed"], 0)
        self.assertEqual(report["observed"], ["AH090"])


class SignalTests(unittest.TestCase):
    def correlate(self, lines, *rules):
        return correlate_logcat(
            result_with(*[finding(r) for r in rules]), lines)

    def test_frida_line_maps_straight_back(self):
        report = self.correlate(
            ["[apkhawk] AH099 android.telephony.SmsManager."
             "sendTextMessage(string(len=5, head=\"1234\"))"],
            "AH099")
        self.assertEqual(report["observed"], ["AH099"])
        self.assertIn("frida hook fired",
                      report["signals"]["AH099"]["labels"])

    def test_exec_word_alone_no_signal(self):
        report = self.correlate([
            "12-23 04:00:00.100 1 1 D App: executing task, "
            "result ok, support enabled",
            "12-23 04:00:00.101 1 1 D App: executor shutdown",
        ], "AH090", "AH192")
        self.assertEqual(report["signals"], {})
        self.assertEqual(report["static_only"], ["AH090", "AH192"])

    def test_su_shapes(self):
        report = self.correlate([
            "D/App( 1): running /system/bin/su now",
            "D/App( 1): cmd=su -c id",
            "D/App( 1): result: success, support: yes",
        ], "AH192")
        self.assertEqual(report["signals"]["AH192"]["count"], 2)

    def test_cleartext_and_tls_and_crypto(self):
        report = self.correlate([
            "E/App( 1): Cleartext HTTP traffic to example.com "
            "not permitted",
            "W/App( 1): javax.net.ssl.SSLHandshakeException: "
            "Trust anchor for certification path not found",
            'D/App( 1): Cipher.getInstance("DES/ECB/PKCS5Padding")',
            'D/App( 1): Cipher.getInstance("AES/GCM/NoPadding")',
        ], "AH004", "AH094", "AH093")
        self.assertEqual(report["observed"],
                         ["AH004", "AH094", "AH093"])
        self.assertEqual(report["signals"]["AH093"]["count"], 1)

    def test_sensitive_content_uri_only(self):
        report = self.correlate([
            "D/App( 1): query content://sms/inbox",
            "D/App( 1): query content://media/external/images",
        ], "AH133")
        self.assertEqual(report["signals"]["AH133"]["count"], 1)

    def test_examples_capped_count_not(self):
        lines = [f"D/App( 1): Runtime.exec( run {i}"
                 for i in range(9)]
        report = self.correlate(lines, "AH090")
        bucket = report["signals"]["AH090"]
        self.assertEqual(bucket["count"], 9)
        self.assertEqual(len(bucket["examples"]), 5)


class RedactionTests(unittest.TestCase):
    def test_secret_shapes_redacted(self):
        cases = [
            "Authorization: Bearer abcdef1234567890",
            "token=supersecretvalue123",
            "api_key: AKIAIOSFODNN7EXAMPLE",
            "key ghp_1234567890abcdefghij1234",
            "https://user:hunter2pass@example.com/x",
            "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0."
            "abcDEF123",
        ]
        for raw in cases:
            out = redact_log_line(raw)
            for secret in ("abcdef1234567890", "supersecretvalue123",
                           "AKIAIOSFODNN7EXAMPLE", "hunter2pass",
                           "eyJhbGciOiJIUzI1NiJ9"):
                self.assertNotIn(secret, out, raw)

    def test_ansi_and_control_stripped(self):
        out = redact_log_line("\x1b[31mred\x1b[0m \x00\x07bell")
        self.assertEqual(out, "red bell")

    def test_example_in_report_redacted(self):
        result = result_with(finding("AH090"))
        report = correlate_logcat(result, [
            "D/App( 1): Runtime.exec( token=supersecretvalue123"])
        text = logcat_to_text(report)
        self.assertNotIn("supersecretvalue123", text)
        self.assertIn("<redacted>", text)


class SplitTests(unittest.TestCase):
    def test_three_way_split(self):
        result = result_with(
            finding("AH090"),               # observed
            finding("AH099"),               # static-only
            finding("AH001", "critical"),   # not checkable... but
            finding("AH113", "high"),       # native, not checkable
        )
        report = correlate_logcat(result, [
            "D/App( 1): java.lang.Runtime.exec called",
            "D/App( 1): DexClassLoader loading plugin",
        ])
        self.assertEqual(report["observed"], ["AH090"])
        self.assertEqual(report["runtime_only"], ["AH091"])
        # AH001 is in the signal table (debugger attach), so it
        # lands static-only; AH113 truly can't be seen in logcat.
        self.assertEqual(report["static_only"], ["AH099", "AH001"])
        self.assertEqual(report["not_runtime_checkable"], ["AH113"])

    def test_text_report_honest_notes(self):
        result = result_with(finding("AH099"))
        text = logcat_to_text(correlate_logcat(result, []))
        self.assertIn("static-only (1)", text)
        self.assertIn("absence in one capture proves nothing", text)


class LogcatCliTests(unittest.TestCase):
    def _apk(self, tmp):
        path = Path(tmp) / "app.apk"
        with zipfile.ZipFile(path, "w") as zf:
            zf.writestr("AndroidManifest.xml", MANIFEST)
            zf.writestr("classes.dex", build_dex(methods=[
                ("Ljava/lang/Runtime;", "exec"),
                ("Landroid/telephony/SmsManager;", "sendTextMessage"),
            ]))
        return path

    def test_end_to_end_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            apk = self._apk(tmp)
            capture = Path(tmp) / "capture.log"
            capture.write_text(
                "12-23 04:00:00.123  1234  1234 D App: "
                "java.lang.Runtime.exec ping\n"
                "12-23 04:00:01.123  1234  1234 D App: idle\n",
                encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(["logcat", str(apk), str(capture),
                           "--format", "json"])
            self.assertEqual(rc, 0)
            report = json.loads(buf.getvalue())
        self.assertEqual(report["observed"], ["AH090"])
        self.assertIn("AH099", report["static_only"])
        self.assertEqual(report["lines_total"], 2)
        self.assertEqual(report["lines_parsed"], 2)

    def test_refuses_overwrite_capture_or_apk(self):
        with tempfile.TemporaryDirectory() as tmp:
            apk = self._apk(tmp)
            capture = Path(tmp) / "capture.log"
            capture.write_text("D/App( 1): hi\n")
            self.assertEqual(main(
                ["logcat", str(apk), str(capture),
                 "-o", str(capture)]), 2)
            self.assertEqual(main(
                ["logcat", str(apk), str(capture),
                 "-o", str(apk)]), 2)

    def test_missing_capture_exit_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            apk = self._apk(tmp)
            self.assertEqual(main(
                ["logcat", str(apk), str(Path(tmp) / "nope.log")]), 2)

    def test_binary_junk_in_capture_survives(self):
        with tempfile.TemporaryDirectory() as tmp:
            apk = self._apk(tmp)
            capture = Path(tmp) / "capture.log"
            capture.write_bytes(
                b"\xff\xfe junk \x00\nD/App( 1): Runtime.exec(\n")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(["logcat", str(apk), str(capture)])
            self.assertEqual(rc, 0)
            self.assertIn("observed (1)", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
