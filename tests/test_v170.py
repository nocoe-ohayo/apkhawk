"""0.17.0: dex, four more shapes code actually does.

Location subscription vs one-shot fix (AH144), accessibility
input injection (AH145), overlay window type + WindowManager
.addView paired per-dex (AH146), AccountManager credentials
(AH147). Quiet shapes: LocationManager plumbing, reading the
accessibility tree, ViewGroup.addView, overlay halves in
different dex files (low, not medium), same method name on an
unrelated owner.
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
    return dex_findings({"classes.dex": parse_dex(build_dex(**kw))})


LM = "Landroid/location/LocationManager;"
FUSED = "Lcom/google/android/gms/location/FusedLocationProviderClient;"
A11Y = "Landroid/accessibilityservice/AccessibilityService;"
NODE = "Landroid/view/accessibility/AccessibilityNodeInfo;"
WM = "Landroid/view/WindowManager;"
PARAMS = "Landroid/view/WindowManager$LayoutParams;"
ACCOUNTS = "Landroid/accounts/AccountManager;"


class LocationTest(unittest.TestCase):
    def test_request_updates_medium(self):
        hits = by_rule(dex_rules(
            methods=[(LM, "requestLocationUpdates")]), "AH144")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_fused_request_updates_medium(self):
        hits = by_rule(dex_rules(
            methods=[(FUSED, "requestLocationUpdates")]), "AH144")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("FusedLocationProviderClient",
                      hits[0].evidence)

    def test_last_known_only_low(self):
        hits = by_rule(dex_rules(
            methods=[(LM, "getLastKnownLocation"),
                     (FUSED, "getLastLocation")]), "AH144")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_plumbing_quiet(self):
        self.assertEqual(by_rule(dex_rules(methods=[
            (LM, "getProviders"), (LM, "removeUpdates"),
            (LM, "isProviderEnabled")]), "AH144"), [])

    def test_same_name_other_owner_quiet(self):
        self.assertEqual(by_rule(dex_rules(methods=[
            ("Lcom/example/Tracker;", "requestLocationUpdates"),
            ("Lcom/example/Cache;", "getLastLocation")]),
            "AH144"), [])

    def test_subclass_owner_resolves(self):
        hits = by_rule(dex_rules(
            methods=[("Lcom/example/MyLm;",
                      "requestLocationUpdates")],
            classes=[("Lcom/example/MyLm;", LM, [])]), "AH144")
        self.assertEqual(len(hits), 1)
        self.assertIn("via", hits[0].evidence)


class AccessibilityInjectionTest(unittest.TestCase):
    def test_global_action_medium(self):
        hits = by_rule(dex_rules(
            methods=[(A11Y, "performGlobalAction")]), "AH145")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_dispatch_gesture_and_node_click(self):
        hits = by_rule(dex_rules(methods=[
            (A11Y, "dispatchGesture"),
            (NODE, "performAction")]), "AH145")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("performAction", hits[0].evidence)

    def test_reading_tree_quiet(self):
        self.assertEqual(by_rule(dex_rules(methods=[
            (A11Y, "getRootInActiveWindow"),
            (A11Y, "findFocus"),
            (NODE, "getText")]), "AH145"), [])

    def test_perform_action_other_owner_quiet(self):
        self.assertEqual(by_rule(dex_rules(methods=[
            ("Lcom/example/Button;", "performAction")]),
            "AH145"), [])


class OverlayWindowTest(unittest.TestCase):
    def test_type_plus_addview_same_dex_medium(self):
        hits = by_rule(dex_rules(
            methods=[(WM, "addView")],
            fields=[(PARAMS, "TYPE_APPLICATION_OVERLAY")]),
            "AH146")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("TYPE_APPLICATION_OVERLAY", hits[0].evidence)

    def test_legacy_system_alert_type(self):
        hits = by_rule(dex_rules(
            methods=[(WM, "addView")],
            fields=[(PARAMS, "TYPE_SYSTEM_ALERT")]), "AH146")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_type_alone_low(self):
        hits = by_rule(dex_rules(
            fields=[(PARAMS, "TYPE_APPLICATION_OVERLAY")]),
            "AH146")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_addview_alone_low(self):
        hits = by_rule(dex_rules(
            methods=[(WM, "addView")]), "AH146")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_halves_in_different_dex_low_not_medium(self):
        findings = dex_findings({
            "classes.dex": parse_dex(build_dex(
                methods=[(WM, "addView")])),
            "classes2.dex": parse_dex(build_dex(
                fields=[(PARAMS, "TYPE_APPLICATION_OVERLAY")]))})
        hits = by_rule(findings, "AH146")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_viewgroup_addview_quiet(self):
        self.assertEqual(by_rule(dex_rules(
            methods=[("Landroid/view/ViewGroup;", "addView")],
            fields=[(PARAMS, "TYPE_APPLICATION_OVERLAY")]),
            "AH146")[0].severity, "low")  # type alone still low
        self.assertEqual(by_rule(dex_rules(
            methods=[("Landroid/view/ViewGroup;", "addView")]),
            "AH146"), [])

    def test_type_name_other_owner_quiet(self):
        self.assertEqual(by_rule(dex_rules(
            fields=[("Lcom/example/Const;",
                     "TYPE_APPLICATION_OVERLAY")]), "AH146"), [])


class AccountCredentialTest(unittest.TestCase):
    def test_get_password_medium(self):
        hits = by_rule(dex_rules(
            methods=[(ACCOUNTS, "getPassword")]), "AH147")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_token_apis_medium(self):
        hits = by_rule(dex_rules(methods=[
            (ACCOUNTS, "peekAuthToken"),
            (ACCOUNTS, "getAuthToken")]), "AH147")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_enumerate_only_low(self):
        hits = by_rule(dex_rules(methods=[
            (ACCOUNTS, "getAccountsByType")]), "AH147")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_same_name_other_owner_quiet(self):
        self.assertEqual(by_rule(dex_rules(methods=[
            ("Lcom/example/Vault;", "getPassword"),
            ("Lcom/example/Auth;", "getAuthToken")]), "AH147"), [])


if __name__ == "__main__":
    unittest.main()
