"""0.36.0: output/CI -- github annotations + rule filter.

--format github emits workflow commands with proper escaping
(a crafted title must not forge a second ::error line), caps
annotations and says so. --only-rule/--exclude-rule gate on a
subset: score/--fail-on cover kept rules only, report counts
what was filtered, typo'd ids exit 2, all-filtered warns.
"""

import io
import json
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
from apkhawk.models import Finding  # noqa: E402
from apkhawk.report import to_github, to_json, to_text  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def finding(rule, severity="medium", title=None, detail="d"):
    return Finding(rule, severity, title or rule, detail,
                   "evidence", "fix")


class GithubFormatTest(unittest.TestCase):
    def test_levels_and_summary(self):
        result = result_with(
            finding("AH001", "critical", "debuggable"),
            finding("AH090", "medium", "exec"),
            finding("AH007", "info", "extracted"))
        out = to_github(result)
        lines = out.splitlines()
        self.assertTrue(lines[0].startswith(
            "::notice title=apkhawk::score "))
        self.assertIn("critical=1", lines[0])
        self.assertTrue(any(
            l.startswith("::error title=AH001 debuggable::")
            for l in lines))
        self.assertTrue(any(
            l.startswith("::warning title=AH090") for l in lines))
        self.assertTrue(any(
            l.startswith("::notice title=AH007") for l in lines))

    def test_crafted_title_cannot_forge_command(self):
        evil = finding(
            "AH001", "critical",
            title="x%0A::error title=pwned::owned, y: z",
            detail="line1\n::error::forged %0A")
        out = to_github(result_with(evil))
        lines = out.splitlines()
        # summary + exactly one annotation, nothing forged
        self.assertEqual(len(lines), 2)
        self.assertIn("%250A", lines[1])
        self.assertIn("%2C", lines[1])   # comma in title prop
        self.assertIn("%3A", lines[1])   # colon in title prop
        self.assertNotIn("\n::error::forged", out)

    def test_cap_and_min_severity(self):
        result = result_with(*[
            finding("AH001", "high", f"f{i}") for i in range(60)])
        out = to_github(result)
        self.assertIn("annotations_capped=50/60", out)
        self.assertEqual(
            len([l for l in out.splitlines()
                 if l.startswith("::error")]), 50)
        result.display_floor = "critical"
        out = to_github(result)
        self.assertIn("hidden_below_critical=60", out)
        self.assertIn("no findings at or above", out)

    def test_clean_result(self):
        out = to_github(result_with())
        self.assertIn("score 100/100", out)
        self.assertIn("no findings", out)


class RuleFilterCliTest(unittest.TestCase):
    def make_apk(self, td):
        apk = Path(td) / "app.apk"
        with zipfile.ZipFile(apk, "w") as zf:
            zf.writestr("AndroidManifest.xml", MANIFEST)
            zf.writestr("classes.dex", build_dex(methods=[
                ("Ljava/lang/Runtime;", "exec")]))
        return apk

    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_only_rule_gates_score_and_fail_on(self):
        with tempfile.TemporaryDirectory() as td:
            apk = str(self.make_apk(td))
            code, out, _ = self.run_cli(
                [apk, "--only-rule", "AH090", "--fail-on",
                 "critical"])
            self.assertEqual(code, 0)  # AH001 critical filtered
            self.assertIn("AH090", out)
            self.assertNotIn("[CRITICAL] AH001", out)
            self.assertIn("removed by rule filter", out)
            code, _, _ = self.run_cli(
                [apk, "--only-rule", "ah001,AH090",
                 "--fail-on", "critical"])
            self.assertEqual(code, 1)

    def test_exclude_wins_over_only(self):
        with tempfile.TemporaryDirectory() as td:
            apk = str(self.make_apk(td))
            code, out, _ = self.run_cli(
                [apk, "--only-rule", "AH001",
                 "--exclude-rule", "AH001",
                 "--fail-on", "critical"])
            self.assertEqual(code, 0)
            self.assertNotIn("[CRITICAL] AH001", out)

    def test_bad_rule_id_exit_2(self):
        with tempfile.TemporaryDirectory() as td:
            apk = str(self.make_apk(td))
            for bad in ("AH01", "XX001", "AH0011", "debuggable"):
                code, _, err = self.run_cli(
                    [apk, "--only-rule", bad])
                self.assertEqual(code, 2, bad)
                self.assertIn("AH001", err)

    def test_all_filtered_warns_not_silent_clean(self):
        with tempfile.TemporaryDirectory() as td:
            apk = str(self.make_apk(td))
            code, out, err = self.run_cli(
                [apk, "--only-rule", "AH999"])
            self.assertEqual(code, 0)
            self.assertIn("kept 0 of", err)
            self.assertIn("removed by rule filter", out)

    def test_json_carries_rule_filter(self):
        with tempfile.TemporaryDirectory() as td:
            apk = str(self.make_apk(td))
            code, out, _ = self.run_cli(
                [apk, "--exclude-rule", "AH001",
                 "--format", "json"])
            self.assertEqual(code, 0)
            doc = json.loads(out)
            self.assertEqual(doc["rule_filter"]["exclude"],
                             ["AH001"])
            self.assertGreater(
                doc["rule_filter"]["filtered_out"], 0)
            self.assertNotIn(
                "AH001",
                {f["rule_id"] for f in doc["findings"]})

    def test_github_format_cli_case_insensitive(self):
        with tempfile.TemporaryDirectory() as td:
            apk = str(self.make_apk(td))
            code, out, _ = self.run_cli(
                [apk, "--format", "GITHUB",
                 "--only-rule", "AH001"])
            self.assertEqual(code, 0)
            self.assertIn("::error title=AH001", out)
            self.assertIn("rule_filtered_out=", out)

    def test_action_yml_inputs(self):
        text = (ROOT / "action.yml").read_text(encoding="utf-8")
        self.assertIn("only-rule:", text)
        self.assertIn("exclude-rule:", text)
        self.assertIn('--only-rule="$ONLY_RULE"', text)
        self.assertIn("html|github", text)


if __name__ == "__main__":
    unittest.main()
