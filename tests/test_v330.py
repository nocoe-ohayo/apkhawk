"""v0.33: dynamic demo examples + launch draft.

The demo apk/logcat in examples/ are what README quotes, so
they get tested like code: if the numbers in README drift from
what the demo actually produces, this fails.
"""

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "examples"))
import make_dynamic_apk  # noqa: E402

from apkhawk.dynamic import (correlate_logcat, frida_script,  # noqa: E402
                             logcat_to_text, select_hooks)
from apkhawk.scanner import scan_path  # noqa: E402


class DynamicDemoTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.apk = make_dynamic_apk.build(
            Path(self.tmp.name) / "dynamic.apk")
        self.result = scan_path(str(self.apk))

    def tearDown(self):
        self.tmp.cleanup()

    def test_demo_apk_trips_the_dex_rules(self):
        rules = {f.rule_id for f in self.result.findings}
        for rule in ("AH090", "AH091", "AH092", "AH093", "AH099",
                     "AH133", "AH192"):
            self.assertIn(rule, rules)

    def test_demo_frida_hooks_ten(self):
        targets, _unhooked = select_hooks(self.result)
        self.assertEqual(len(targets), 10)
        script = frida_script(self.result)
        self.assertIn("// hooks       : 10", script)

    @unittest.skipUnless(shutil.which("node"), "node not around")
    def test_demo_frida_script_parses(self):
        path = Path(self.tmp.name) / "hooks.js"
        path.write_text(frida_script(self.result), encoding="utf-8")
        proc = subprocess.run(["node", "--check", str(path)],
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_sample_logcat_split(self):
        capture = (ROOT / "examples" / "sample-logcat.txt").read_text(
            encoding="utf-8").splitlines()
        report = correlate_logcat(self.result, capture)
        self.assertEqual(
            report["observed"],
            ["AH004", "AH090", "AH093", "AH133", "AH192"])
        self.assertEqual(report["runtime_only"], ["AH154"])
        for rule in ("AH091", "AH092", "AH099"):
            self.assertIn(rule, report["static_only"])
        # the "executing startup tasks" line is a non-signal
        self.assertEqual(report["signals"]["AH090"]["count"], 1)

    def test_sample_logcat_secret_redacted_in_report(self):
        capture = (ROOT / "examples" / "sample-logcat.txt").read_text(
            encoding="utf-8").splitlines()
        text = logcat_to_text(correlate_logcat(self.result, capture))
        self.assertNotIn("demo-secret-value-123", text)
        self.assertIn("token=<redacted>", text)


class LaunchDraftTests(unittest.TestCase):
    def test_launch_draft_exists_and_is_honest(self):
        text = (ROOT / "docs" / "launch.md").read_text(
            encoding="utf-8")
        self.assertIn("DRAFT, not posted", text)
        self.assertIn("NOT verified on a real device", text)
        self.assertIn("169 rules", text)

    def test_readmes_quote_demo_numbers(self):
        for name in ("README.md", "README.zh-CN.md"):
            text = (ROOT / name).read_text(encoding="utf-8")
            self.assertIn("make_dynamic_apk.py", text, name)
            self.assertIn("sample-logcat.txt", text, name)
            self.assertIn("observed (5)", text, name)


if __name__ == "__main__":
    unittest.main()
