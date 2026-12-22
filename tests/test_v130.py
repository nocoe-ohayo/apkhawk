"""0.13.0: component traps the exported check walked past.

Missing android:exported at targetSdk 31+ (AH127, install fails,
not implicit export), high-priority SMS/call intercept receivers
(AH128), provider grant-uri / path-permission holes (AH129), dead
storage permissions (AH130). Each rule gets the true positive and
the shape that must stay quiet — capped storage permission, scoped
grant prefix, priority=0 receiver, that kind of thing.
"""

import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from apkhawk import scan_path  # noqa: E402
from apkhawk.checks import run_manifest_checks  # noqa: E402
from apkhawk.manifest import manifest_from_tree  # noqa: E402
from apkhawk.models import Component, ElementNode, Manifest  # noqa: E402
from axml_builder import build_axml  # noqa: E402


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


def comp(kind, name=".Thing", *, exported=True, actions=(),
         filters=None, attrs=None, **kw):
    a = dict(attrs or {})
    if exported is not None:
        a["exported"] = exported
    c = Component(kind=kind, name=name, attrs=a,
                  actions=list(actions),
                  has_intent_filter=bool(actions or filters),
                  intent_filters=filters or [], **kw)
    return c


def filt(actions, priority=None):
    return {"actions": list(actions), "categories": [],
            "schemes": [], "hosts": [], "auto_verify": False,
            "priority": priority}


class MissingExportedTest(unittest.TestCase):
    def test_activity_filter_no_exported_target35(self):
        m = manifest(components=[comp(
            "activity", exported=None,
            actions=["android.intent.action.VIEW"])])
        hits = by_rule(run_manifest_checks(m), "AH127")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("refuses to install", hits[0].detail)

    def test_service_and_receiver_and_alias(self):
        m = manifest(components=[
            comp("service", ".S", exported=None, actions=["a.B"]),
            comp("receiver", ".R", exported=None, actions=["a.C"]),
            comp("activity-alias", ".A", exported=None,
                 actions=["android.intent.action.MAIN"])])
        self.assertEqual(
            len(by_rule(run_manifest_checks(m), "AH127")), 3)

    def test_declared_exported_quiet(self):
        for value in (True, False):
            m = manifest(components=[comp(
                "activity", exported=value,
                actions=["android.intent.action.VIEW"])])
            self.assertEqual(
                by_rule(run_manifest_checks(m), "AH127"), [])

    def test_no_filter_quiet(self):
        m = manifest(components=[comp("activity", exported=None)])
        self.assertEqual(by_rule(run_manifest_checks(m), "AH127"), [])

    def test_target30_quiet(self):
        # below 31 it's implicit export (AH032's story), not AH127
        m = manifest(target_sdk=30, components=[comp(
            "activity", exported=None,
            actions=["android.intent.action.VIEW"])])
        self.assertEqual(by_rule(run_manifest_checks(m), "AH127"), [])

    def test_provider_quiet(self):
        m = manifest(components=[comp(
            "provider", exported=None, actions=["a.B"],
            attrs={"authorities": "com.example.app.p"})])
        self.assertEqual(by_rule(run_manifest_checks(m), "AH127"), [])

    def test_disabled_quiet(self):
        m = manifest(components=[comp(
            "activity", exported=None,
            actions=["android.intent.action.VIEW"],
            attrs={"enabled": False})])
        self.assertEqual(by_rule(run_manifest_checks(m), "AH127"), [])

    def test_axml_end_to_end(self):
        tree = ("manifest",
                {"package": "com.example.app", "versionCode": 1},
                [("uses-sdk", {"minSdkVersion": 26,
                               "targetSdkVersion": 35}, []),
                 ("application", {"label": "App",
                                  "allowBackup": False},
                  [("activity", {"name": ".Main"},
                    [("intent-filter", {},
                      [("action",
                        {"name": "android.intent.action.MAIN"}, []),
                       ("category",
                        {"name":
                         "android.intent.category.LAUNCHER"},
                        [])])])])])
        with tempfile.TemporaryDirectory() as td:
            apk = Path(td) / "app.apk"
            with zipfile.ZipFile(apk, "w") as zf:
                zf.writestr("AndroidManifest.xml", build_axml(tree))
            result = scan_path(apk)
        self.assertEqual(
            len(by_rule(result.findings, "AH127")), 1)


class InterceptReceiverTest(unittest.TestCase):
    SMS = "android.provider.Telephony.SMS_RECEIVED"

    def receiver(self, priority, actions=None, **kw):
        return comp("receiver", ".Sms", actions=actions or [self.SMS],
                    filters=[filt(actions or [self.SMS], priority)],
                    **kw)

    def test_priority_999_medium(self):
        m = manifest(components=[self.receiver(999)])
        hits = by_rule(run_manifest_checks(m), "AH128")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("999", hits[0].evidence)

    def test_small_priority_low(self):
        m = manifest(components=[self.receiver(10)])
        hits = by_rule(run_manifest_checks(m), "AH128")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_no_priority_quiet(self):
        for priority in (None, 0, -100):
            m = manifest(components=[self.receiver(priority)])
            self.assertEqual(
                by_rule(run_manifest_checks(m), "AH128"), [])

    def test_boot_receiver_high_priority_quiet(self):
        m = manifest(components=[self.receiver(
            999, ["android.intent.action.BOOT_COMPLETED"])])
        self.assertEqual(by_rule(run_manifest_checks(m), "AH128"), [])

    def test_outgoing_call(self):
        m = manifest(components=[self.receiver(
            500, ["android.intent.action.NEW_OUTGOING_CALL"])])
        self.assertEqual(
            len(by_rule(run_manifest_checks(m), "AH128")), 1)

    def test_exported_false_still_fires(self):
        # protected broadcast: system delivers it anyway
        m = manifest(components=[self.receiver(999, exported=False)])
        self.assertEqual(
            len(by_rule(run_manifest_checks(m), "AH128")), 1)

    def test_disabled_quiet(self):
        m = manifest(components=[self.receiver(
            999, attrs={"enabled": False})])
        self.assertEqual(by_rule(run_manifest_checks(m), "AH128"), [])

    def test_plain_xml_priority_parsed(self):
        root = ElementNode("manifest", {"package": "com.example.app"}, [
            ElementNode("uses-sdk", {"minSdkVersion": "26",
                                     "targetSdkVersion": "35"}),
            ElementNode("application", {"allowBackup": "false"}, [
                ElementNode("receiver",
                            {"name": ".Sms", "exported": "true"}, [
                                ElementNode(
                                    "intent-filter",
                                    {"priority": "999"}, [
                                        ElementNode(
                                            "action",
                                            {"name": self.SMS})])])])])
        m = manifest_from_tree(root)
        self.assertEqual(
            len(by_rule(run_manifest_checks(m), "AH128")), 1)


class ProviderPathTest(unittest.TestCase):
    def provider(self, grants=(), path_perms=(), **attrs):
        base = {"authorities": "com.example.app.p",
                "grantUriPermissions": True}
        base.update(attrs)
        return comp("provider", ".P", attrs=base,
                    grant_uri_paths=list(grants),
                    path_permissions=list(path_perms))

    def test_wide_grant_prefix(self):
        m = manifest(components=[self.provider(
            grants=[{"pathPrefix": "/"}])])
        hits = by_rule(run_manifest_checks(m), "AH129")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_grant_no_path_at_all(self):
        m = manifest(components=[self.provider(grants=[{}])])
        self.assertEqual(
            len(by_rule(run_manifest_checks(m), "AH129")), 1)

    def test_grant_pattern_everything(self):
        m = manifest(components=[self.provider(
            grants=[{"pathPattern": "/.*"}])])
        self.assertEqual(
            len(by_rule(run_manifest_checks(m), "AH129")), 1)

    def test_scoped_grant_quiet(self):
        for grant in ({"pathPrefix": "/shared/"},
                      {"path": "/shared/one.txt"},
                      {"pathPattern": "/shared/.*"}):
            m = manifest(components=[self.provider(grants=[grant])])
            self.assertEqual(
                by_rule(run_manifest_checks(m), "AH129"), [], grant)

    def test_grants_off_quiet(self):
        m = manifest(components=[self.provider(
            grants=[{"pathPrefix": "/"}],
            grantUriPermissions=False)])
        self.assertEqual(by_rule(run_manifest_checks(m), "AH129"), [])

    def test_path_permission_bypass(self):
        m = manifest(
            defined_permissions=[{
                "name": "com.example.app.GUARD",
                "protectionLevel": "signature"}],
            components=[self.provider(
                permission="com.example.app.GUARD",
                path_perms=[{
                    "pathPrefix": "/secret",
                    "readPermission":
                        "android.permission.INTERNET"}])])
        hits = by_rule(run_manifest_checks(m), "AH129")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("/secret", hits[0].detail)

    def test_path_permission_signature_quiet(self):
        m = manifest(
            defined_permissions=[{
                "name": "com.example.app.GUARD",
                "protectionLevel": "signature"}],
            components=[self.provider(
                permission="com.example.app.GUARD",
                path_perms=[{
                    "pathPrefix": "/secret",
                    "readPermission": "com.example.app.GUARD",
                    "writePermission": "com.example.app.GUARD"}])])
        self.assertEqual(by_rule(run_manifest_checks(m), "AH129"), [])

    def test_unguarded_provider_not_double_reported(self):
        # AH030 tells that story; AH129 path bypass needs a guard
        # to bypass in the first place
        m = manifest(components=[self.provider(
            path_perms=[{"pathPrefix": "/x",
                         "readPermission":
                             "android.permission.INTERNET"}])])
        findings = run_manifest_checks(m)
        self.assertEqual(by_rule(findings, "AH129"), [])
        self.assertEqual(len(by_rule(findings, "AH030")), 1)

    def test_axml_children_parsed(self):
        tree = ("manifest",
                {"package": "com.example.app", "versionCode": 1},
                [("uses-sdk", {"minSdkVersion": 26,
                               "targetSdkVersion": 35}, []),
                 ("application", {"label": "App",
                                  "allowBackup": False},
                  [("provider",
                    {"name": ".P",
                     "authorities": "com.example.app.p",
                     "exported": False,
                     "grantUriPermissions": True},
                    [("grant-uri-permission",
                      {"pathPrefix": "/"}, [])])])])
        with tempfile.TemporaryDirectory() as td:
            apk = Path(td) / "app.apk"
            with zipfile.ZipFile(apk, "w") as zf:
                zf.writestr("AndroidManifest.xml", build_axml(tree))
            result = scan_path(apk)
        self.assertEqual(
            len(by_rule(result.findings, "AH129")), 1)


class DeadStorageTest(unittest.TestCase):
    READ = "android.permission.READ_EXTERNAL_STORAGE"
    WRITE = "android.permission.WRITE_EXTERNAL_STORAGE"

    def with_perms(self, details, target=35):
        return manifest(
            target_sdk=target,
            permissions=["android.permission.INTERNET"]
            + [d["name"] for d in details],
            permission_details=details)

    def test_both_dead_one_finding(self):
        m = self.with_perms([{"name": self.READ},
                             {"name": self.WRITE}])
        hits = by_rule(run_manifest_checks(m), "AH130")
        self.assertEqual([h.severity for h in hits], ["low"])
        self.assertIn("READ_EXTERNAL_STORAGE", hits[0].detail)
        self.assertIn("WRITE_EXTERNAL_STORAGE", hits[0].detail)

    def test_capped_quiet(self):
        m = self.with_perms([
            {"name": self.READ, "maxSdkVersion": "32"},
            {"name": self.WRITE, "maxSdkVersion": "29"}])
        self.assertEqual(by_rule(run_manifest_checks(m), "AH130"), [])

    def test_cap_at_cutoff_still_dead(self):
        m = self.with_perms([
            {"name": self.WRITE, "maxSdkVersion": "30"}])
        self.assertEqual(
            len(by_rule(run_manifest_checks(m), "AH130")), 1)

    def test_one_uncapped_copy_reopens(self):
        m = self.with_perms([
            {"name": self.READ, "maxSdkVersion": "32"},
            {"name": self.READ}])
        self.assertEqual(
            len(by_rule(run_manifest_checks(m), "AH130")), 1)

    def test_old_target_quiet(self):
        # target 29: both still do something there
        m = self.with_perms([{"name": self.READ},
                             {"name": self.WRITE}], target=29)
        self.assertEqual(by_rule(run_manifest_checks(m), "AH130"), [])

    def test_write_dead_read_alive_target32(self):
        m = self.with_perms([{"name": self.READ},
                             {"name": self.WRITE}], target=32)
        hits = by_rule(run_manifest_checks(m), "AH130")
        self.assertEqual(len(hits), 1)
        self.assertIn("WRITE_EXTERNAL_STORAGE", hits[0].detail)
        self.assertNotIn("READ_EXTERNAL_STORAGE", hits[0].detail)

    def test_media_permissions_quiet(self):
        m = self.with_perms([
            {"name": "android.permission.READ_MEDIA_IMAGES"}])
        self.assertEqual(by_rule(run_manifest_checks(m), "AH130"), [])


if __name__ == "__main__":
    unittest.main()
