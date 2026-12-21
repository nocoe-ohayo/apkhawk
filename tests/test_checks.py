import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from apkhawk import scan_path  # noqa: E402
from apkhawk.checks import run_manifest_checks  # noqa: E402
from apkhawk.models import Component, Manifest  # noqa: E402

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "sketchy-manifest.xml"


def rule_ids(findings):
    return {f.rule_id for f in findings}


class SketchyExampleTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = scan_path(EXAMPLE)
        cls.ids = rule_ids(cls.result.findings)

    def test_flags_the_obvious_stuff(self):
        for expected in ("AH001", "AH003", "AH004", "AH010", "AH011",
                         "AH020", "AH021", "AH022", "AH023", "AH030",
                         "AH031", "AH032"):
            self.assertIn(expected, self.ids)

    def test_launcher_activity_not_flagged_as_exported(self):
        titles = [f.title for f in self.result.findings if f.rule_id == "AH032"]
        self.assertFalse(any("MainActivity" in t for t in titles))
        self.assertTrue(any("DeepLinkActivity" in t for t in titles))
        self.assertTrue(any("SyncService" in t for t in titles))

    def test_protected_broadcast_receiver_not_flagged(self):
        # BOOT_COMPLETED can only be sent by the system, so the implicit
        # export isn't actually reachable by other apps.
        titles = [f.title for f in self.result.findings if f.rule_id == "AH032"]
        self.assertFalse(any("BootReceiver" in t for t in titles))

    def test_score_is_bad(self):
        self.assertLess(self.result.score, 40)
        self.assertEqual(self.result.grade, "F")


class CleanManifestTest(unittest.TestCase):
    def test_clean_manifest_scores_well(self):
        m = Manifest(
            package="com.example.clean",
            min_sdk=26,
            target_sdk=35,
            application={
                "allowBackup": False,
                "usesCleartextTraffic": False,
                "networkSecurityConfig": "@7f0d0001",
            },
            permissions=["android.permission.INTERNET"],
            components=[
                Component("activity", ".MainActivity", {"exported": True},
                          actions=["android.intent.action.MAIN"],
                          categories=["android.intent.category.LAUNCHER"],
                          has_intent_filter=True),
                Component("provider", ".DataProvider",
                          {"exported": False, "authorities": "com.example.clean.data"}),
            ],
        )
        findings = run_manifest_checks(m)
        self.assertEqual(findings, [])

    def test_allowbackup_defaults_to_true(self):
        m = Manifest(package="com.example.x", min_sdk=26, target_sdk=35)
        self.assertIn("AH003", rule_ids(run_manifest_checks(m)))

    def test_implicit_export_for_old_target(self):
        m = Manifest(
            package="com.example.x", min_sdk=26, target_sdk=29,
            application={"allowBackup": False},
            components=[Component(
                "receiver", ".SyncReceiver", {},
                actions=["com.example.x.ACTION_SYNC"], has_intent_filter=True,
            )],
        )
        self.assertIn("AH032", rule_ids(run_manifest_checks(m)))

    def test_exported_component_with_permission_is_ok(self):
        m = Manifest(
            package="com.example.x", min_sdk=26, target_sdk=35,
            application={"allowBackup": False},
            components=[Component(
                "service", ".SyncService",
                {"exported": True, "permission": "com.example.x.permission.SYNC"},
            )],
        )
        self.assertNotIn("AH032", rule_ids(run_manifest_checks(m)))


class RuleFixesTest(unittest.TestCase):
    def test_ah003_backup_rules_downgrade(self):
        m = Manifest(package="com.example.x", target_sdk=35,
                     application={"allowBackup": True,
                                  "dataExtractionRules": "@7f0d0002"})
        f = [x for x in run_manifest_checks(m) if x.rule_id == "AH003"]
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0].severity, "low")

    def test_ah004_cleartext_default_old_target(self):
        m = Manifest(package="com.example.x", target_sdk=27,
                     application={"allowBackup": False},
                     permissions=["android.permission.INTERNET"])
        self.assertIn("AH004", rule_ids(run_manifest_checks(m)))

    def test_no_ah005_for_modern_target_without_nsc(self):
        # platform defaults are already safe on targetSdk 28+
        m = Manifest(package="com.example.x", target_sdk=35,
                     application={"allowBackup": False},
                     permissions=["android.permission.INTERNET"])
        self.assertNotIn("AH005", rule_ids(run_manifest_checks(m)))

    def test_bind_permission_in_uses_permission_not_flagged(self):
        # signature-level: never granted via <uses-permission>
        m = Manifest(package="com.example.x", target_sdk=35,
                     application={"allowBackup": False},
                     permissions=["android.permission.BIND_ACCESSIBILITY_SERVICE"])
        self.assertNotIn("AH020", rule_ids(run_manifest_checks(m)))

    def test_bind_service_flagged_via_component_permission(self):
        m = Manifest(package="com.example.x", target_sdk=35,
                     application={"allowBackup": False},
                     components=[Component(
                         "service", ".A11yService",
                         {"exported": True,
                          "permission": "android.permission.BIND_ACCESSIBILITY_SERVICE"},
                         actions=["android.accessibilityservice.AccessibilityService"],
                         has_intent_filter=True)])
        hits = [f for f in run_manifest_checks(m) if f.rule_id == "AH020"]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].severity, "high")


if __name__ == "__main__":
    unittest.main()
