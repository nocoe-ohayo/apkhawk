"""0.12.0: the stuff nobody opened.

FileProvider paths file actually read (AH120), shell-profileable
release builds (AH121), shipped instrumentation (AH122),
signature-only permission requests (AH123), device-admin and
package-install dex APIs (AH124/AH125), iOS privacy manifest
(AH126). Every rule gets a true positive and the shape that must
stay quiet — scoped FileProvider subdir, shell=false, obtainable
REQUEST_INSTALL_PACKAGES, SharedPreferences commit, privacy
manifest with tracking off, that kind of thing.
"""

import plistlib
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from apkhawk import scan_path  # noqa: E402
from apkhawk.checks import run_manifest_checks  # noqa: E402
from apkhawk.dex import dex_findings, parse_dex  # noqa: E402
from apkhawk.models import Component, Manifest  # noqa: E402
from axml_builder import build_axml  # noqa: E402
from dex_builder import build_dex  # noqa: E402


def by_rule(findings, rule):
    return [f for f in findings if f.rule_id == rule]


def manifest(**kw):
    base = dict(
        package="com.example.app", min_sdk=26, target_sdk=35,
        application={"allowBackup": False,
                     "usesCleartextTraffic": False,
                     "networkSecurityConfig": "@7f0d0001"},
        permissions=["android.permission.INTERNET"],
        components=[])
    base.update(kw)
    return Manifest(**base)


def dex_rules(**kw):
    return dex_findings({"classes.dex": parse_dex(build_dex(**kw))})


def apk_with_paths(td, paths_tree, *, referenced=True):
    provider_children = []
    if referenced:
        provider_children.append(
            ("meta-data",
             {"name": "android.support.FILE_PROVIDER_PATHS",
              "resource": "@xml/file_paths"}, []))
    tree = ("manifest",
            {"package": "com.example.app", "versionCode": 1,
             "versionName": "1.0"},
            [("uses-sdk", {"minSdkVersion": 26,
                           "targetSdkVersion": 35}, []),
             ("application",
              {"label": "App", "allowBackup": False},
              [("provider",
                {"name": "androidx.core.content.FileProvider",
                 "authorities": "com.example.app.fileprovider",
                 "exported": False,
                 "grantUriPermissions": True},
                provider_children)])])
    apk = Path(td) / "app.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", build_axml(tree))
        if paths_tree is not None:
            zf.writestr("res/xml/file_paths.xml",
                        build_axml(paths_tree))
    return scan_path(apk)


class FileProviderPathsTest(unittest.TestCase):
    def scan_paths(self, entries, **kw):
        tree = ("paths", {}, [
            (tag, {"name": tag, "path": path}, [])
            for tag, path in entries])
        with tempfile.TemporaryDirectory() as td:
            return apk_with_paths(td, tree, **kw)

    def test_root_path_dot_is_high(self):
        result = self.scan_paths([("root-path", ".")])
        hits = by_rule(result.findings, "AH120")
        self.assertEqual([h.severity for h in hits], ["high"])
        self.assertTrue(
            result.metadata["file_provider_paths"]["checked"])

    def test_root_path_subdir_still_medium(self):
        hits = by_rule(self.scan_paths(
            [("root-path", "sdcard/")]).findings, "AH120")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_external_path_dot_medium(self):
        hits = by_rule(self.scan_paths(
            [("external-path", ".")]).findings, "AH120")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_files_path_dot_low(self):
        hits = by_rule(self.scan_paths(
            [("files-path", "")]).findings, "AH120")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_traversal_out_of_base_medium(self):
        hits = by_rule(self.scan_paths(
            [("files-path", "../shared_prefs/")]).findings, "AH120")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("..", hits[0].detail)

    def test_scoped_subdirs_quiet(self):
        result = self.scan_paths([
            ("files-path", "shared/"),
            ("cache-path", "images/"),
            ("external-files-path", "docs/"),
            ("external-path", "Download/MyApp/")])
        self.assertEqual(by_rule(result.findings, "AH120"), [])
        self.assertEqual(
            len(result.metadata["file_provider_paths"]["entries"]),
            4)

    def test_dotdot_inside_name_is_not_traversal(self):
        # a folder literally called "..data" is odd, not an escape
        hits = by_rule(self.scan_paths(
            [("files-path", "..data/")]).findings, "AH120")
        self.assertEqual(hits, [])

    def test_unreferenced_paths_file_not_graded(self):
        result = self.scan_paths([("root-path", ".")],
                                 referenced=False)
        self.assertEqual(by_rule(result.findings, "AH120"), [])
        self.assertFalse(
            result.metadata["file_provider_paths"]["referenced"])

    def test_referenced_but_missing_is_ah080_not_silence(self):
        with tempfile.TemporaryDirectory() as td:
            result = apk_with_paths(td, None)
        self.assertEqual(by_rule(result.findings, "AH120"), [])
        self.assertTrue(any(
            "FileProvider paths" in f.title
            for f in by_rule(result.findings, "AH080")))


class ProfileableTest(unittest.TestCase):
    def test_shell_true_medium(self):
        hits = by_rule(run_manifest_checks(manifest(
            profileable_entries=[{"shell": True}])), "AH121")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_shell_false_and_absent_quiet(self):
        self.assertEqual(by_rule(run_manifest_checks(manifest(
            profileable_entries=[{"shell": False}])), "AH121"), [])
        self.assertEqual(by_rule(run_manifest_checks(manifest(
            profileable_entries=[{}])), "AH121"), [])
        self.assertEqual(by_rule(
            run_manifest_checks(manifest()), "AH121"), [])

    def test_disabled_profileable_quiet(self):
        self.assertEqual(by_rule(run_manifest_checks(manifest(
            profileable_entries=[{"shell": True,
                                  "enabled": False}])), "AH121"),
            [])

    def test_plain_xml_element_reaches_rule(self):
        xml = ('<manifest xmlns:android="http://schemas.android.com/apk/res/android"'
               ' package="com.example.app">'
               '<uses-sdk android:minSdkVersion="26"'
               ' android:targetSdkVersion="35"/>'
               '<application android:allowBackup="false">'
               '<profileable android:shell="true"/>'
               '</application></manifest>')
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "AndroidManifest.xml"
            path.write_text(xml)
            result = scan_path(path)
        self.assertEqual(len(by_rule(result.findings, "AH121")), 1)


class InstrumentationTest(unittest.TestCase):
    def test_own_package_low(self):
        hits = by_rule(run_manifest_checks(manifest(
            instrumentations=[{"name": ".Runner",
                               "targetPackage":
                                   "com.example.app"}])), "AH122")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_foreign_target_medium(self):
        hits = by_rule(run_manifest_checks(manifest(
            instrumentations=[{"name": ".Runner",
                               "targetPackage":
                                   "com.other.app"}])), "AH122")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("com.other.app", hits[0].detail)

    def test_absent_quiet(self):
        self.assertEqual(by_rule(
            run_manifest_checks(manifest()), "AH122"), [])


class SignatureOnlyRequestTest(unittest.TestCase):
    def test_install_packages_and_read_logs(self):
        hits = by_rule(run_manifest_checks(manifest(permissions=[
            "android.permission.INSTALL_PACKAGES",
            "android.permission.READ_LOGS"])), "AH123")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].severity, "low")
        self.assertIn("INSTALL_PACKAGES", hits[0].evidence)

    def test_bind_permission_requested_in_uses_permission(self):
        hits = by_rule(run_manifest_checks(manifest(permissions=[
            "android.permission.BIND_ACCESSIBILITY_SERVICE"])),
            "AH123")
        self.assertEqual(len(hits), 1)

    def test_obtainable_versions_quiet(self):
        # REQUEST_* are the user-consent versions; dangerous and
        # special-access permissions are other rules' business.
        self.assertEqual(by_rule(run_manifest_checks(manifest(
            permissions=[
                "android.permission.REQUEST_INSTALL_PACKAGES",
                "android.permission.REQUEST_DELETE_PACKAGES",
                "android.permission.CAMERA",
                "android.permission.QUERY_ALL_PACKAGES"])),
            "AH123"), [])

    def test_bind_as_service_guard_is_not_a_request(self):
        comp = Component(
            "service", ".A11y",
            {"exported": True,
             "permission":
                 "android.permission.BIND_ACCESSIBILITY_SERVICE"})
        comp.actions = [
            "android.accessibilityservice.AccessibilityService"]
        comp.has_intent_filter = True
        self.assertEqual(by_rule(run_manifest_checks(
            manifest(components=[comp])), "AH123"), [])

    def test_usage_stats_and_write_settings_are_special(self):
        hits = by_rule(run_manifest_checks(manifest(permissions=[
            "android.permission.PACKAGE_USAGE_STATS",
            "android.permission.WRITE_SETTINGS"])), "AH020")
        self.assertEqual(
            sorted(h.severity for h in hits), ["low", "medium"])


class DeviceAdminDexTest(unittest.TestCase):
    def test_wipe_and_reset_medium(self):
        hits = by_rule(dex_rules(methods=[
            ("Landroid/app/admin/DevicePolicyManager;", "wipeData"),
            ("Landroid/app/admin/DevicePolicyManager;",
             "resetPassword")]), "AH124")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("wipeData", hits[0].evidence)

    def test_lock_now_low(self):
        hits = by_rule(dex_rules(methods=[
            ("Landroid/app/admin/DevicePolicyManager;", "lockNow")]),
            "AH124")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_read_only_admin_apis_quiet(self):
        self.assertEqual(by_rule(dex_rules(methods=[
            ("Landroid/app/admin/DevicePolicyManager;",
             "isAdminActive"),
            ("Landroid/app/admin/DevicePolicyManager;",
             "getPasswordQuality")]), "AH124"), [])

    def test_same_name_on_app_class_quiet(self):
        self.assertEqual(by_rule(dex_rules(methods=[
            ("Lcom/example/Admin;", "wipeData")]), "AH124"), [])


class InstallDexTest(unittest.TestCase):
    def test_session_commit_medium(self):
        hits = by_rule(dex_rules(methods=[
            ("Landroid/content/pm/PackageInstaller$Session;",
             "commit")]), "AH125")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_install_package_medium(self):
        hits = by_rule(dex_rules(methods=[
            ("Landroid/content/pm/PackageManager;",
             "installPackage")]), "AH125")
        self.assertEqual(len(hits), 1)

    def test_shared_preferences_commit_quiet(self):
        # the reason owner matching matters for a name this common
        self.assertEqual(by_rule(dex_rules(methods=[
            ("Landroid/content/SharedPreferences$Editor;",
             "commit")]), "AH125"), [])

    def test_create_session_and_abandon_quiet(self):
        self.assertEqual(by_rule(dex_rules(methods=[
            ("Landroid/content/pm/PackageInstaller;",
             "createSession"),
            ("Landroid/content/pm/PackageInstaller$Session;",
             "abandon")]), "AH125"), [])


def macho():
    header = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0,
                         2, 1, 20, 0x200000, 0)
    return header + struct.pack("<IIIII", 0x2C, 20, 0, 0, 1)


def build_ipa(path, plist_extra=None, privacy=None,
              privacy_path="Payload/App.app/PrivacyInfo.xcprivacy"):
    plist = {"CFBundleIdentifier": "com.example.app",
             "CFBundleName": "App",
             "CFBundleExecutable": "App",
             "CFBundleShortVersionString": "1.0",
             "CFBundleVersion": "1",
             "MinimumOSVersion": "16.0",
             **(plist_extra or {})}
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("Payload/App.app/Info.plist",
                    plistlib.dumps(plist, fmt=plistlib.FMT_BINARY))
        zf.writestr("Payload/App.app/App", macho())
        zf.writestr("Payload/App.app/_CodeSignature/CodeResources",
                    b"<plist/>")
        if privacy is not None:
            blob = privacy if isinstance(privacy, bytes) \
                else plistlib.dumps(privacy)
            zf.writestr(privacy_path, blob)
    return path


class PrivacyManifestTest(unittest.TestCase):
    def scan(self, **kw):
        with tempfile.TemporaryDirectory() as td:
            return scan_path(build_ipa(Path(td) / "app.ipa", **kw))

    def test_tracking_without_att_string_medium(self):
        result = self.scan(privacy={
            "NSPrivacyTracking": True,
            "NSPrivacyTrackingDomains": ["tracker.example.com"]})
        hits = by_rule(result.findings, "AH126")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("tracker.example.com", hits[0].detail)
        meta = result.metadata["privacy_manifests"]
        self.assertTrue(meta[0]["tracking"])

    def test_tracking_with_att_string_low(self):
        result = self.scan(
            plist_extra={"NSUserTrackingUsageDescription":
                         "ads, sorry"},
            privacy={"NSPrivacyTracking": True})
        hits = by_rule(result.findings, "AH126")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_sensitive_linked_collection_low(self):
        result = self.scan(privacy={
            "NSPrivacyTracking": False,
            "NSPrivacyCollectedDataTypes": [{
                "NSPrivacyCollectedDataType":
                    "NSPrivacyCollectedDataTypePreciseLocation",
                "NSPrivacyCollectedDataTypeLinked": True,
                "NSPrivacyCollectedDataTypeTracking": False,
                "NSPrivacyCollectedDataTypePurposes": [
                    "NSPrivacyCollectedDataTypePurposeAnalytics"],
            }]})
        hits = by_rule(result.findings, "AH126")
        self.assertEqual([h.severity for h in hits], ["low"])
        self.assertIn("PreciseLocation", hits[0].detail)

    def test_tracking_off_unlinked_quiet(self):
        result = self.scan(privacy={
            "NSPrivacyTracking": False,
            "NSPrivacyCollectedDataTypes": [{
                "NSPrivacyCollectedDataType":
                    "NSPrivacyCollectedDataTypeCrashData",
                "NSPrivacyCollectedDataTypeLinked": False,
                "NSPrivacyCollectedDataTypeTracking": False,
            }]})
        self.assertEqual(by_rule(result.findings, "AH126"), [])

    def test_no_privacy_manifest_not_flagged(self):
        result = self.scan()
        self.assertEqual(by_rule(result.findings, "AH126"), [])
        self.assertEqual(result.metadata["privacy_manifests"], [])

    def test_framework_privacy_manifest_counts(self):
        result = self.scan(
            privacy={"NSPrivacyTracking": True},
            privacy_path="Payload/App.app/Frameworks/Ads.framework/"
                         "PrivacyInfo.xcprivacy")
        self.assertEqual(
            len(by_rule(result.findings, "AH126")), 1)

    def test_broken_privacy_manifest_is_ah080(self):
        result = self.scan(privacy=b"not a plist at all")
        self.assertEqual(by_rule(result.findings, "AH126"), [])
        self.assertTrue(any(
            "privacy manifest" in f.title
            for f in by_rule(result.findings, "AH080")))


if __name__ == "__main__":
    unittest.main()
