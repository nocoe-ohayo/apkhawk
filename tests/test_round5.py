"""Round-5 P0 regressions.

FileProvider exported=false false positive, manifest meta-data
secrets, placeholder masking, silent scan-budget exhaustion,
component false positives (disabled / application-level permission /
provider read-only guard), CLI -o truncating the input APK, and the
README toolbox/screenshot fixes.
"""

import os
import re
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from apkhawk import scan_path  # noqa: E402
from apkhawk import scanner  # noqa: E402
from apkhawk.checks import run_manifest_checks  # noqa: E402
from apkhawk.cli import main as cli_main  # noqa: E402
from apkhawk.models import Component, Manifest  # noqa: E402
from apkhawk.report import (to_html, to_json, to_markdown,  # noqa: E402
                            to_sarif, to_text)

ANDROID = "http://schemas.android.com/apk/res/android"
ROOT = Path(__file__).resolve().parents[1]


def manifest_xml(body: str) -> bytes:
    return (f'<manifest xmlns:android="{ANDROID}" '
            f'package="com.example.x" android:versionCode="1" '
            f'android:versionName="1.0">'
            f'<uses-sdk android:minSdkVersion="26" '
            f'android:targetSdkVersion="35"/>{body}</manifest>').encode()


def make_apk(tmp: Path, manifest: bytes, entries: dict | None = None,
             name="app.apk") -> Path:
    path = tmp / name
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", manifest)
        for entry_name, blob in (entries or {}).items():
            zf.writestr(entry_name, blob)
    return path


CLEAN = ('<application android:allowBackup="false" '
         'android:usesCleartextTraffic="false">{}</application>')


def base_manifest(components, application=None, defined=None):
    return Manifest(
        package="com.example.x", target_sdk=35,
        application=application or {"allowBackup": False},
        defined_permissions=defined or [], components=components)


def by_rule(findings, rule):
    return [f for f in findings if f.rule_id == rule]


class FileProviderTest(unittest.TestCase):
    def test_exported_false_grant_uri_is_not_flagged(self):
        # The recommended FileProvider setup. This used to eat a
        # medium (AH031) on essentially every real app.
        comp = Component(
            "provider", "androidx.core.content.FileProvider",
            {"exported": False, "grantUriPermissions": True,
             "authorities": "com.example.x.fileprovider"})
        findings = run_manifest_checks(base_manifest([comp]))
        self.assertEqual(by_rule(findings, "AH031"), [])
        self.assertEqual(by_rule(findings, "AH030"), [])

    def test_exported_provider_with_grants_still_flagged(self):
        comp = Component(
            "provider", ".DataProvider",
            {"exported": True, "grantUriPermissions": True,
             "authorities": "com.example.x.data"})
        findings = run_manifest_checks(base_manifest([comp]))
        hits = by_rule(findings, "AH031")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].severity, "medium")


class ManifestMetaDataSecretsTest(unittest.TestCase):
    GEO_KEY = "AIza" + "A" * 35
    UMENG_KEY = "5f8d0a1b2c3d4e5f6a7b8c9d"
    UMENG_SECRET = "0123456789abcdef" * 2
    BODY = CLEAN.format(
        f'<meta-data android:name="com.google.android.geo.API_KEY" '
        f'android:value="{GEO_KEY}"/>'
        f'<meta-data android:name="UMENG_APPKEY" '
        f'android:value="{UMENG_KEY}"/>'
        f'<meta-data android:name="UMENG_MESSAGE_SECRET" '
        f'android:value="{UMENG_SECRET}"/>'
        '<meta-data android:name="com.example.API_KEY" '
        'android:value="abcd1234efgh5678"/>'
        '<meta-data android:name="com.example.SECRET_KEY" '
        'android:value="YOUR_SECRET_KEY_HERE"/>'
        '<meta-data android:name="com.example.OTHER_SECRET" '
        'android:resource="@string/secret"/>'
        '<meta-data android:name="UMENG_CHANNEL" '
        'android:value="official-release-channel"/>')

    def _scan(self, **kwargs):
        with tempfile.TemporaryDirectory() as tmp:
            apk = make_apk(Path(tmp), manifest_xml(self.BODY))
            return scan_path(apk, **kwargs)

    def test_meta_data_keys_found_with_split_severity(self):
        result = self._scan()
        hits = {f.title.rsplit(": ", 1)[-1]: f for f in result.findings
                if f.rule_id in ("AH051", "AH055")}
        # Designed-to-ship identifiers: found, but low.
        self.assertEqual(
            hits["com.google.android.geo.API_KEY"].severity, "low")
        self.assertEqual(hits["com.google.android.geo.API_KEY"].rule_id,
                         "AH051")
        self.assertEqual(hits["UMENG_APPKEY"].severity, "low")
        # A real secret name is high; a generic api_key is medium.
        self.assertEqual(hits["UMENG_MESSAGE_SECRET"].severity, "high")
        self.assertEqual(hits["com.example.API_KEY"].severity, "medium")
        # Placeholder, resource ref and channel name are not findings.
        self.assertNotIn("com.example.SECRET_KEY", hits)
        self.assertNotIn("com.example.OTHER_SECRET", hits)
        self.assertNotIn("UMENG_CHANNEL", hits)

    def test_meta_data_values_redacted_everywhere(self):
        result = self._scan()
        for rendered in (to_text(result), to_json(result),
                         to_markdown(result), to_html(result),
                         to_sarif(result)):
            self.assertNotIn(self.UMENG_SECRET, rendered)
            self.assertNotIn(self.GEO_KEY, rendered)
            self.assertNotIn(self.UMENG_KEY, rendered)

    def test_no_secrets_skips_meta_data(self):
        result = self._scan(scan_secrets=False)
        self.assertFalse([f for f in result.findings
                          if f.rule_id in ("AH051", "AH055")])

    def test_bare_manifest_meta_data_scanned(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "AndroidManifest.xml"
            path.write_bytes(manifest_xml(self.BODY))
            result = scan_path(path)
        severities = {f.severity for f in result.findings
                      if f.rule_id == "AH055"}
        self.assertIn("high", severities)
        self.assertIn("low", severities)


class PlaceholderMaskingTest(unittest.TestCase):
    def _scan(self, blob: bytes):
        with tempfile.TemporaryDirectory() as tmp:
            apk = make_apk(Path(tmp), manifest_xml(CLEAN.format("")),
                           {"assets/config.txt": blob})
            return scan_path(apk)

    def test_placeholder_does_not_mask_real_key_same_file(self):
        result = self._scan(
            b'api_key = "YOUR_API_KEY_HERE"\n'
            b'api_key = "abcd1234efgh5678"\n')
        hits = by_rule(result.findings, "AH055")
        self.assertEqual(len(hits), 1)
        self.assertIn("abcd***", hits[0].evidence)

    def test_example_does_not_mask_real_key_same_file(self):
        result = self._scan(
            b'{"api_key": "example-key-123456", '
            b'"secret": "zzzz9999yyyy8888"}')
        hits = by_rule(result.findings, "AH055")
        self.assertTrue(hits)
        self.assertTrue(any("zzzz***" in f.evidence for f in hits))

    def test_placeholder_only_still_clean(self):
        result = self._scan(b'api_key = "YOUR_API_KEY_HERE"\n')
        self.assertEqual(by_rule(result.findings, "AH055"), [])


class ScanBudgetTest(unittest.TestCase):
    def test_budget_exhaustion_is_a_finding_in_every_format(self):
        with tempfile.TemporaryDirectory() as tmp:
            apk = make_apk(
                Path(tmp), manifest_xml(CLEAN.format("")),
                {"assets/a.bin": b"A" * 4096,
                 "assets/b.bin": b"B" * 4096,
                 "classes.dex": b"http://api.example.com"})
            with mock.patch.object(scanner, "_MAX_TOTAL_SCAN", 1024):
                result = scan_path(apk)
        # the fake classes.dex also earns an AH080 info (not a real
        # dex); the budget exhaustion itself is the one medium
        hits = [f for f in by_rule(result.findings, "AH080")
                if f.severity == "medium"]
        self.assertEqual(len(hits), 1)
        self.assertIn("scan_budget", result.metadata)
        for rendered in (to_text(result), to_markdown(result),
                         to_html(result), to_sarif(result),
                         to_json(result)):
            self.assertIn("AH080", rendered)


class ComponentFalsePositivesTest(unittest.TestCase):
    def test_disabled_component_not_flagged(self):
        comp = Component("service", ".SyncService",
                         {"exported": True, "enabled": False})
        findings = run_manifest_checks(base_manifest([comp]))
        self.assertEqual(by_rule(findings, "AH032"), [])

    def test_disabled_application_not_flagged(self):
        comp = Component("service", ".SyncService", {"exported": True})
        m = base_manifest([comp], application={
            "allowBackup": False, "enabled": False})
        self.assertEqual(by_rule(run_manifest_checks(m), "AH032"), [])

    def test_disabled_exported_provider_not_flagged(self):
        comp = Component("provider", ".DataProvider",
                         {"exported": True, "enabled": False,
                          "grantUriPermissions": True,
                          "authorities": "com.example.x.data"})
        findings = run_manifest_checks(base_manifest([comp]))
        self.assertEqual(by_rule(findings, "AH030"), [])
        self.assertEqual(by_rule(findings, "AH031"), [])

    def test_application_level_permission_guards_component(self):
        comp = Component("service", ".SyncService", {"exported": True})
        m = base_manifest([comp], application={
            "allowBackup": False,
            "permission": "com.example.x.permission.SYNC"})
        self.assertEqual(by_rule(run_manifest_checks(m), "AH032"), [])

    def test_application_level_weak_permission_still_flagged(self):
        comp = Component("service", ".SyncService", {"exported": True})
        m = base_manifest([comp], application={
            "allowBackup": False,
            "permission": "android.permission.INTERNET"})
        hits = by_rule(run_manifest_checks(m), "AH032")
        self.assertEqual(len(hits), 1)
        self.assertIn("application-level", hits[0].detail)

    def test_provider_read_only_guard_is_medium_not_unprotected(self):
        comp = Component(
            "provider", ".DataProvider",
            {"exported": True, "authorities": "com.example.x.data",
             "readPermission": "com.example.x.permission.READ"})
        hits = by_rule(run_manifest_checks(base_manifest([comp])),
                       "AH030")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].severity, "medium")
        self.assertIn("unguarded write", hits[0].title)

    def test_provider_write_only_guard_is_medium(self):
        comp = Component(
            "provider", ".DataProvider",
            {"exported": True, "authorities": "com.example.x.data",
             "writePermission": "com.example.x.permission.WRITE"})
        hits = by_rule(run_manifest_checks(base_manifest([comp])),
                       "AH030")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].severity, "medium")
        self.assertIn("unguarded read", hits[0].title)

    def test_provider_both_sides_guarded_not_flagged(self):
        comp = Component(
            "provider", ".DataProvider",
            {"exported": True, "authorities": "com.example.x.data",
             "readPermission": "com.example.x.permission.READ",
             "writePermission": "com.example.x.permission.WRITE"})
        findings = run_manifest_checks(base_manifest([comp]))
        self.assertEqual(by_rule(findings, "AH030"), [])

    def test_provider_application_permission_guards_both_sides(self):
        comp = Component(
            "provider", ".DataProvider",
            {"exported": True, "authorities": "com.example.x.data"})
        m = base_manifest([comp], application={
            "allowBackup": False,
            "permission": "com.example.x.permission.SYNC"})
        self.assertEqual(by_rule(run_manifest_checks(m), "AH030"), [])

    def test_provider_unguarded_still_high(self):
        comp = Component(
            "provider", ".DataProvider",
            {"exported": True, "authorities": "com.example.x.data"})
        hits = by_rule(run_manifest_checks(base_manifest([comp])),
                       "AH030")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].severity, "high")


class OutputTruncationTest(unittest.TestCase):
    def test_output_same_as_input_refused_and_apk_intact(self):
        with tempfile.TemporaryDirectory() as tmp:
            apk = make_apk(Path(tmp), manifest_xml(CLEAN.format("")))
            before = apk.read_bytes()
            self.assertEqual(cli_main([str(apk), "-o", str(apk)]), 2)
            self.assertEqual(apk.read_bytes(), before)

    def test_output_symlink_to_input_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            apk = make_apk(Path(tmp), manifest_xml(CLEAN.format("")))
            link = Path(tmp) / "report.json"
            link.symlink_to(apk)
            before = apk.read_bytes()
            self.assertEqual(
                cli_main([str(apk), "-f", "json", "-o", str(link)]), 2)
            self.assertEqual(apk.read_bytes(), before)

    def test_output_hardlink_to_input_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            apk = make_apk(Path(tmp), manifest_xml(CLEAN.format("")))
            link = Path(tmp) / "report.txt"
            os.link(apk, link)
            before = apk.read_bytes()
            self.assertEqual(cli_main([str(apk), "-o", str(link)]), 2)
            self.assertEqual(apk.read_bytes(), before)

    def test_write_baseline_same_as_input_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            apk = make_apk(Path(tmp), manifest_xml(CLEAN.format("")))
            before = apk.read_bytes()
            self.assertEqual(
                cli_main([str(apk), "--write-baseline", str(apk)]), 2)
            self.assertEqual(apk.read_bytes(), before)

    def test_diff_output_same_as_either_input_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            old = make_apk(Path(tmp), manifest_xml(CLEAN.format("")),
                           name="old.apk")
            new = make_apk(Path(tmp), manifest_xml(CLEAN.format("")),
                           name="new.apk")
            before = new.read_bytes()
            self.assertEqual(
                cli_main(["diff", str(old), str(new),
                          "-o", str(new)]), 2)
            self.assertEqual(new.read_bytes(), before)


class ReadmeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.readme = (ROOT / "README.md").read_text(encoding="utf-8")

    def test_toolbox_this_repo_only_on_apkhawk(self):
        toolbox = self.readme.split("## nocoe's Android security toolbox")[1]
        self.assertIn("[MetaXray](https://github.com/nocoe-ohayo/metaxray)",
                      toolbox)
        self.assertNotIn("**MetaXray** (this repo)", toolbox)
        self.assertIn("**APKHawk** (this repo)", toolbox)

    def test_screenshot_on_first_screen_and_exists(self):
        head = self.readme.split("## Quick start")[0]
        match = re.search(r"!\[[^\]]+\]\(([^)]+\.png)\)", head)
        self.assertIsNotNone(match)
        self.assertTrue((ROOT / match.group(1)).is_file())

    def test_readme_is_english_only(self):
        self.assertIsNone(re.search(r"[一-鿿]", self.readme))


if __name__ == "__main__":
    unittest.main()
