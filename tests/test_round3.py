import io
import json
import os
import sys
import tempfile
import unittest
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from apkhawk import scan_path  # noqa: E402
from apkhawk.cli import main  # noqa: E402
from apkhawk.models import Finding, Manifest, ScanResult  # noqa: E402
from apkhawk.report import to_html, to_sarif  # noqa: E402
from apkhawk import sdks as sdks_mod  # noqa: E402
from axml_builder import build_axml  # noqa: E402
from test_sdks_html_action import make_apk  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]

PLAIN_XML = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.plain">
    <uses-sdk android:minSdkVersion="26" android:targetSdkVersion="34" />
    <application android:label="Plain">
        <activity android:name=".MainActivity" android:exported="true" />
        <meta-data android:name="UMENG_APPKEY" android:value="abc123" />
        <meta-data android:name="UMENG_MESSAGE_SECRET" android:value="s3cret" />
        <meta-data android:name="com.amap.api.v2.apikey" android:value="k" />
    </application>
</manifest>
"""


def result_with(target, title="Debuggable", sdks=None):
    r = ScanResult(target=target, manifest=Manifest(package="com.x"))
    r.findings = [Finding("AH001", "high", title, "detail", "evidence", "fix")]
    r.sdks = sdks or []
    r.sdk_source = "embedded cn-sdk-atlas snapshot (2026-12-21)"
    return r


class SarifTest(unittest.TestCase):
    def test_region_and_relative_uri(self):
        with tempfile.TemporaryDirectory() as td:
            cwd = os.getcwd()
            os.chdir(td)
            try:
                target = str(Path(td) / "build" / "app release.apk")
                payload = json.loads(to_sarif(result_with(target)))
            finally:
                os.chdir(cwd)
        loc = payload["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
        self.assertEqual(loc["artifactLocation"]["uri"], "build/app%20release.apk")
        self.assertEqual(loc["region"], {"startLine": 1, "startColumn": 1})

    def test_uri_never_absolute_or_parent_chain(self):
        for target in ("/home/runner/work/repo/app.apk", "../../etc/app.apk",
                       "./app.apk"):
            payload = json.loads(to_sarif(result_with(target)))
            uri = payload["runs"][0]["results"][0]["locations"][0][
                "physicalLocation"]["artifactLocation"]["uri"]
            self.assertFalse(uri.startswith("/"), uri)
            self.assertNotIn("..", uri)

    def test_rule_name_truncated_to_255(self):
        long_title = "Exported component " + "com.example." + "a" * 400
        payload = json.loads(to_sarif(result_with("app.apk", title=long_title)))
        rule = payload["runs"][0]["tool"]["driver"]["rules"][0]
        self.assertLessEqual(len(rule["name"]), 255)
        self.assertLessEqual(len(rule["shortDescription"]["text"]), 255)

    def test_sdks_included_in_sarif(self):
        sdk = {"id": "umeng-analytics", "name_zh": "友盟统计",
               "name_en": "Umeng Analytics", "vendor": "友盟+",
               "category": "analytics", "confidence": "high",
               "evidence": ["package:com.umeng.analytics"],
               "data_types": ["device_id"]}
        payload = json.loads(to_sarif(result_with("app.apk", sdks=[sdk])))
        run = payload["runs"][0]
        sdk_results = [r for r in run["results"]
                       if r["ruleId"] == "SDK-umeng-analytics"]
        self.assertEqual(len(sdk_results), 1)
        self.assertEqual(sdk_results[0]["level"], "note")
        self.assertIn("region", sdk_results[0]["locations"][0]["physicalLocation"])
        self.assertIn("SDK-umeng-analytics",
                      {r["id"] for r in run["tool"]["driver"]["rules"]})


class PlainXmlMetaDataTest(unittest.TestCase):
    def test_plain_xml_meta_data_hits(self):
        with tempfile.TemporaryDirectory() as td:
            manifest = Path(td) / "AndroidManifest.xml"
            manifest.write_text(PLAIN_XML, encoding="utf-8")
            result = scan_path(manifest, include_sdks=True)
        by_id = {s["id"]: s for s in result.sdks}
        self.assertIn("umeng-analytics", by_id)
        evidence = " ".join(by_id["umeng-analytics"]["evidence"])
        self.assertIn("meta:UMENG_APPKEY", evidence)
        self.assertIn("umeng-push", by_id)
        self.assertTrue(any("amap" in i for i in by_id), by_id)


class DexScanBoundTest(unittest.TestCase):
    def test_streaming_detection_and_boundaries(self):
        with tempfile.TemporaryDirectory() as td:
            apk = make_apk(Path(td))
            result = scan_path(apk, include_sdks=True)
        by_id = {s["id"] for s in result.sdks}
        self.assertIn("umeng-analytics", by_id)
        self.assertNotIn("kuaishou-ads", by_id)

    def test_dex_cap_truncates_and_labels(self):
        tree = ("manifest", {"package": "com.x"}, [
            ("application", {"label": "x"}, [])])
        with tempfile.TemporaryDirectory() as td:
            apk = Path(td) / "big.apk"
            with zipfile.ZipFile(apk, "w") as zf:
                zf.writestr("AndroidManifest.xml", build_axml(tree))
                # SDK descriptor sits past the (patched) cap.
                zf.writestr("classes.dex",
                            b"\x00" * 4096 + b"Lcom/umeng/analytics/A;")
            with mock.patch.object(sdks_mod, "MAX_DEX_SCAN_BYTES", 1024):
                result = scan_path(apk, include_sdks=True)
        self.assertNotIn("umeng-analytics", {s["id"] for s in result.sdks})
        self.assertIn("capped", result.sdk_source)


class CliRound3Test(unittest.TestCase):
    def test_write_failure_exit_2_not_traceback(self):
        with tempfile.TemporaryDirectory() as td:
            apk = make_apk(Path(td))
            err = io.StringIO()
            with redirect_stderr(err):
                code = main([str(apk), "--format", "sarif",
                             "-o", str(Path(td) / "nope" / "out.sarif")])
        self.assertEqual(code, 2)
        self.assertIn("cannot write report", err.getvalue())

    def test_case_insensitive_choices(self):
        with tempfile.TemporaryDirectory() as td:
            apk = make_apk(Path(td))
            out = io.StringIO()
            with redirect_stdout(out):
                code = main([str(apk), "--format", "SARIF",
                             "--min-severity", "INFO", "--fail-on", "CRITICAL"])
        self.assertEqual(code, 0)
        json.loads(out.getvalue())  # really SARIF, not an argparse death


class ActionYmlRound3Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = (ROOT / "action.yml").read_text(encoding="utf-8")

    def test_stale_report_deleted_before_scan(self):
        self.assertIn('rm -f -- "$OUTPUT"', self.text)
        self.assertLess(self.text.index('rm -f -- "$OUTPUT"'),
                        self.text.index('apkhawk "${args[@]}'))

    def test_upload_conditional_on_fresh_report(self):
        self.assertIn("steps.scan.outputs.exit-code != '2'", self.text)
        self.assertIn("steps.scan.outputs.report-exists == 'true'", self.text)

    def test_fork_pr_upload_skipped(self):
        self.assertIn("github.event.pull_request.head.repo.fork == true",
                      self.text)

    def test_fail_step_always(self):
        self.assertIn("always() && steps.scan.outputs.exit-code", self.text)

    def test_boolean_case_normalized(self):
        self.assertIn("truthy()", self.text)
        self.assertIn('truthy "$SDKS"', self.text)
        self.assertIn('truthy "$NO_SECRETS"', self.text)


def _contrast(fg, bg):
    def lum(hexc):
        c = [int(hexc[i:i + 2], 16) / 255 for i in (1, 3, 5)]
        c = [x / 12.92 if x <= 0.03928 else ((x + 0.055) / 1.055) ** 2.4
             for x in c]
        return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]
    la, lb = lum(fg), lum(bg)
    return (max(la, lb) + 0.05) / (min(la, lb) + 0.05)


class HtmlContrastTest(unittest.TestCase):
    def test_all_text_pairs_pass_45(self):
        page = to_html(result_with("app.apk"))
        pairs = [
            # severity text, light bg / dark bg
            ("#991b1b", "#ffffff"), ("#c2410c", "#ffffff"),
            ("#b45309", "#ffffff"), ("#4d7c0f", "#ffffff"),
            ("#475569", "#ffffff"),
            ("#fca5a5", "#0f172a"), ("#fdba74", "#0f172a"),
            ("#fcd34d", "#0f172a"), ("#bef264", "#0f172a"),
            ("#cbd5e1", "#0f172a"),
            # chips: white on severity bg
            ("#ffffff", "#991b1b"), ("#ffffff", "#c2410c"),
            ("#ffffff", "#b45309"), ("#ffffff", "#4d7c0f"),
            ("#ffffff", "#475569"),
            # note/ev/fix/link both modes
            ("#64748b", "#ffffff"), ("#94a3b8", "#0f172a"),
            ("#166534", "#ffffff"), ("#86efac", "#0f172a"),
            ("#1d4ed8", "#ffffff"), ("#93c5fd", "#0f172a"),
        ]
        for fg, bg in pairs:
            self.assertTrue(fg in page or (fg == "#ffffff" and "#fff" in page), fg)
            self.assertGreaterEqual(_contrast(fg, bg), 4.5, f"{fg} on {bg}")
        self.assertIn('class="sev sev-high"', page)
        self.assertNotIn('class="sev" style=', page)


if __name__ == "__main__":
    unittest.main()
