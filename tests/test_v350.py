"""0.35.0: dynamic deepening.

AH200-AH203 join frida catalog + logcat signals. Same method
named by two rules (MediaRecorder.start: AH153+AH203) hooks
once with a merged label, and logcat maps that label back to
both rules. frida --stack. logcat --pid filters other
processes (and pid-less lines) out, counted honestly.
Signal buckets carry first/last line + pids. Still not
verified on a real device; JS syntax-checked only.
"""

import io
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from dex_builder import build_dex  # noqa: E402
from test_v310 import MANIFEST, result_with  # noqa: E402

from apkhawk.cli import main  # noqa: E402
from apkhawk.dynamic import (correlate_logcat, frida_script,  # noqa: E402
                             logcat_to_text, select_hooks)
from apkhawk.models import Finding  # noqa: E402


def finding(rule, evidence, severity="medium"):
    return Finding(rule, severity, rule, "d", evidence, "fix")


class NewRuleHooksTest(unittest.TestCase):
    def test_ah200_setseed_and_sha1prng_filter(self):
        result = result_with(finding(
            "AH200",
            'java.security.SecureRandom.setSeed (classes.dex); '
            'SecureRandom.getInstance("SHA1PRNG")-shaped string '
            "(classes.dex)"))
        targets, unhooked = select_hooks(result)
        self.assertEqual(unhooked, [])
        got = {(t.method, t.filter_kind, t.filter_value)
               for t in targets}
        self.assertEqual(got, {("setSeed", "", ""),
                               ("getInstance", "contains-ci",
                                "SHA1PRNG")})

    def test_ah201_entry_and_sink_named_only(self):
        result = result_with(finding(
            "AH201",
            "java.util.zip.ZipInputStream.getNextEntry "
            "(classes.dex); java.io.FileOutputStream.<init> "
            "(classes.dex)"))
        targets, _ = select_hooks(result)
        self.assertEqual({(t.cls, t.method) for t in targets}, {
            ("java.util.zip.ZipInputStream", "getNextEntry"),
            ("java.io.FileOutputStream", "$init")})

    def test_ah202_load_and_extra(self):
        result = result_with(finding(
            "AH202",
            "android.webkit.WebView.loadUrl (classes.dex); "
            "android.content.Intent.getStringExtra "
            "(classes.dex)"))
        targets, _ = select_hooks(result)
        self.assertEqual({t.method for t in targets},
                         {"loadUrl", "getStringExtra"})

    def test_same_method_two_rules_hooks_once_merged(self):
        result = result_with(
            finding("AH153",
                    "android.media.MediaRecorder.start "
                    "(classes.dex)"),
            finding("AH203",
                    "android.telephony.TelephonyManager.listen "
                    "(classes.dex); "
                    "android.media.MediaRecorder.start "
                    "(classes.dex)", severity="medium"))
        targets, unhooked = select_hooks(result)
        self.assertEqual(unhooked, [])
        starts = [t for t in targets if t.method == "start"]
        self.assertEqual(len(starts), 1)
        self.assertEqual(starts[0].rule_id, "AH153+AH203")
        self.assertIn("AH153+AH203", frida_script(result))

    def test_stack_flag(self):
        result = result_with(finding(
            "AH090", "java.lang.Runtime.exec (classes.dex)"))
        self.assertIn("var SHOW_STACK = false;",
                      frida_script(result))
        self.assertIn("var SHOW_STACK = true;",
                      frida_script(result, show_stack=True))

    @unittest.skipUnless(shutil.which("node"), "node not around")
    def test_merged_script_parses(self):
        result = result_with(
            finding("AH153",
                    "android.media.MediaRecorder.start "
                    "(classes.dex)"),
            finding("AH203",
                    "android.media.MediaRecorder.start "
                    "(classes.dex)"))
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "hooks.js"
            path.write_text(
                frida_script(result, show_stack=True),
                encoding="utf-8")
            proc = subprocess.run(
                ["node", "--check", str(path)],
                capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)


class LogcatPidTest(unittest.TestCase):
    LINES = [
        "12-23 04:00:00.123  1111  1111 D App: "
        "java.lang.Runtime.exec(id)",
        "12-23 04:00:01.123  2222  2222 D Other: "
        "java.lang.Runtime.exec(id)",
        "12-23 04:00:02.123  1111  1111 D App: "
        "getNextEntry ../../evil",
        "D/App: loadUrl https://example.com",
        "[apkhawk] AH153+AH203 android.media.MediaRecorder."
        "start()",
    ]

    def result(self):
        return result_with(
            finding("AH090", "java.lang.Runtime.exec (x)"),
            finding("AH153", "android.media.MediaRecorder.start"
                    " (x)"),
            finding("AH201", "getNextEntry (x)"),
            finding("AH203", "listen (x)"))

    def test_no_pid_counts_everything(self):
        report = correlate_logcat(self.result(), self.LINES)
        self.assertEqual(report["signals"]["AH090"]["count"], 2)
        self.assertEqual(report["signals"]["AH090"]["pids"],
                         ["1111", "2222"])
        self.assertEqual(report["signals"]["AH090"]
                         ["first_line"], 1)
        self.assertEqual(report["signals"]["AH090"]
                         ["last_line"], 2)
        self.assertIsNone(report["pid_filter"])

    def test_pid_filter_excludes_other_and_pidless(self):
        report = correlate_logcat(self.result(), self.LINES,
                                  pid="1111")
        self.assertEqual(report["signals"]["AH090"]["count"], 1)
        self.assertEqual(report["lines_pid_matched"], 2)
        self.assertEqual(report["lines_filtered_out"], 3)
        # pid-less frida line filtered out, not silently kept
        self.assertNotIn("AH153", report["signals"])
        text = logcat_to_text(report)
        self.assertIn("pid     : 1111 only", text)
        self.assertIn("L1", text)

    def test_merged_frida_label_maps_to_both_rules(self):
        report = correlate_logcat(self.result(), self.LINES)
        self.assertIn("AH153", report["observed"])
        self.assertIn("AH203", report["observed"])

    def test_new_rule_signals(self):
        report = correlate_logcat(self.result(), [
            "W/App: SecureRandom setSeed called",
            "W/App: onCallStateChanged state=1",
            "W/App: SHA1PRNG provider chosen",
            "W/App: seeding the garden, loading urls, "
            "listening to music",
        ])
        self.assertEqual(report["signals"]["AH200"]["count"], 2)
        self.assertEqual(report["signals"]["AH203"]["count"], 1)


class DynamicCliTest(unittest.TestCase):
    def make_apk(self, td):
        apk = Path(td) / "app.apk"
        with zipfile.ZipFile(apk, "w") as zf:
            zf.writestr("AndroidManifest.xml", MANIFEST)
            zf.writestr("classes.dex", build_dex(methods=[
                ("Ljava/lang/Runtime;", "exec")]))
        return apk

    def test_logcat_pid_cli_and_bad_pid(self):
        with tempfile.TemporaryDirectory() as td:
            apk = self.make_apk(td)
            cap = Path(td) / "cap.log"
            cap.write_text(
                "12-23 04:00:00.123  1111  1111 D App: "
                "java.lang.Runtime.exec(id)\n"
                "12-23 04:00:01.123  2222  2222 D Other: "
                "java.lang.Runtime.exec(id)\n",
                encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                code = main(["logcat", str(apk), str(cap),
                             "--pid", "1111", "--format", "json"])
            self.assertEqual(code, 0)
            report = json.loads(out.getvalue())
            self.assertEqual(report["pid_filter"], "1111")
            self.assertEqual(
                report["signals"]["AH090"]["count"], 1)
            err = io.StringIO()
            with redirect_stderr(err):
                code = main(["logcat", str(apk), str(cap),
                             "--pid", "abc"])
            self.assertEqual(code, 2)
            self.assertIn("--pid", err.getvalue())

    def test_frida_stack_cli(self):
        with tempfile.TemporaryDirectory() as td:
            apk = self.make_apk(td)
            out = io.StringIO()
            with redirect_stdout(out), redirect_stderr(io.StringIO()):
                code = main(["frida", str(apk), "--stack"])
            self.assertEqual(code, 0)
            self.assertIn("var SHOW_STACK = true;", out.getvalue())


if __name__ == "__main__":
    unittest.main()
