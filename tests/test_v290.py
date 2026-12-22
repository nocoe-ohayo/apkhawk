"""0.29.0: dex root/accessibility-read/package-tamper/grant.

Exact su string + exec same dex medium AH192, su string
alone low, substring su quiet, split dex stays low.
Accessibility tree reading medium AH193 (injection is
AH145). Package hide low / disable+delete medium AH194.
grantUriPermission + write flag same dex medium AH195,
grant alone low, flag alone quiet, wrong owner quiet.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from apkhawk.dex import dex_findings, parse_dex  # noqa: E402
from dex_builder import build_dex  # noqa: E402


def by_rule(findings, rule):
    return [f for f in findings if f.rule_id == rule]


def dex_rules(**kw):
    return dex_findings(
        {"classes.dex": parse_dex(build_dex(**kw))})


RUNTIME = "Ljava/lang/Runtime;"
PM = "Landroid/content/pm/PackageManager;"


class RootStringTest(unittest.TestCase):
    def test_su_plus_exec_medium(self):
        hits = by_rule(dex_rules(
            methods=[(RUNTIME, "exec")],
            strings=["/system/bin/su"]), "AH192")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("/system/bin/su", hits[0].evidence)

    def test_su_command_string_medium(self):
        hits = by_rule(dex_rules(
            methods=[("Ljava/lang/ProcessBuilder;", "start")],
            strings=["su -c id"]), "AH192")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_su_alone_low(self):
        hits = by_rule(dex_rules(
            strings=["/system/xbin/su"]), "AH192")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_substring_su_quiet(self):
        self.assertEqual(by_rule(dex_rules(
            methods=[(RUNTIME, "exec")],
            strings=["superuser", "result", "suicide-prevention"]),
            "AH192"), [])

    def test_split_dex_stays_low(self):
        findings = dex_findings({
            "classes.dex": parse_dex(build_dex(
                strings=["su"])),
            "classes2.dex": parse_dex(build_dex(
                methods=[(RUNTIME, "exec")])),
        })
        hits = by_rule(findings, "AH192")
        self.assertEqual([h.severity for h in hits], ["low"])


class AccessibilityReadTest(unittest.TestCase):
    def test_root_window_medium(self):
        hits = by_rule(dex_rules(methods=[(
            "Landroid/accessibilityservice/"
            "AccessibilityService;", "getRootInActiveWindow")]),
            "AH193")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_find_by_text_medium(self):
        hits = by_rule(dex_rules(methods=[(
            "Landroid/view/accessibility/"
            "AccessibilityNodeInfo;",
            "findAccessibilityNodeInfosByText")]), "AH193")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_same_name_other_owner_quiet(self):
        self.assertEqual(by_rule(dex_rules(methods=[(
            "Lcom/example/Thing;", "getRootInActiveWindow")]),
            "AH193"), [])


class PackageTamperTest(unittest.TestCase):
    def test_hide_component_low(self):
        hits = by_rule(dex_rules(methods=[(
            PM, "setComponentEnabledSetting")]), "AH194")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_disable_and_delete_medium(self):
        for name in ("setApplicationEnabledSetting",
                     "deletePackage"):
            hits = by_rule(dex_rules(
                methods=[(PM, name)]), "AH194")
            self.assertEqual(
                [h.severity for h in hits], ["medium"], name)

    def test_same_name_other_owner_quiet(self):
        self.assertEqual(by_rule(dex_rules(methods=[(
            "Lcom/example/Thing;", "deletePackage")]),
            "AH194"), [])


class GrantUriTest(unittest.TestCase):
    def test_grant_plus_write_flag_medium(self):
        hits = by_rule(dex_rules(
            methods=[("Landroid/content/ContextWrapper;",
                      "grantUriPermission")],
            fields=[("Landroid/content/Intent;",
                     "FLAG_GRANT_WRITE_URI_PERMISSION")]),
            "AH195")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("FLAG_GRANT_WRITE", hits[0].evidence)

    def test_grant_alone_low(self):
        hits = by_rule(dex_rules(methods=[(
            "Landroid/content/Context;", "grantUriPermission")]),
            "AH195")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_flag_alone_quiet(self):
        self.assertEqual(by_rule(dex_rules(fields=[(
            "Landroid/content/Intent;",
            "FLAG_GRANT_WRITE_URI_PERMISSION")]), "AH195"), [])

    def test_wrong_owners_quiet(self):
        self.assertEqual(by_rule(dex_rules(
            methods=[("Lcom/example/Thing;",
                      "grantUriPermission")],
            fields=[("Lcom/example/Flags;",
                     "FLAG_GRANT_WRITE_URI_PERMISSION")]),
            "AH195"), [])


if __name__ == "__main__":
    unittest.main()
