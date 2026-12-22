"""0.14.0: dex, the data-stealing shapes.

Clipboard read/write (AH131), screen capture (AH132), sensitive
content:// provider URIs paired with ContentResolver calls in the
same dex (AH133), app-usage / notification-content reading
(AH134). Quiet shapes matter as much: EditText.getText is not the
clipboard, DisplayManager virtual displays are not capture,
content://media is a gallery, a URI constant with no resolver
call is only low.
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


CLIP = "Landroid/content/ClipboardManager;"


class ClipboardTest(unittest.TestCase):
    def test_read_medium(self):
        hits = by_rule(dex_rules(
            methods=[(CLIP, "getPrimaryClip")]), "AH131")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("getPrimaryClip", hits[0].evidence)

    def test_write_only_low(self):
        hits = by_rule(dex_rules(
            methods=[(CLIP, "setPrimaryClip")]), "AH131")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_read_plus_write_medium(self):
        hits = by_rule(dex_rules(methods=[
            (CLIP, "setText"), (CLIP, "getText")]), "AH131")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_deprecated_text_clipboard(self):
        hits = by_rule(dex_rules(methods=[
            ("Landroid/text/ClipboardManager;", "getText")]), "AH131")
        self.assertEqual(len(hits), 1)

    def test_edittext_gettext_quiet(self):
        self.assertEqual(by_rule(dex_rules(methods=[
            ("Landroid/widget/EditText;", "getText"),
            ("Landroid/widget/TextView;", "setText")]), "AH131"), [])

    def test_subclass_owner_resolves(self):
        hits = by_rule(dex_rules(
            methods=[("Lcom/example/MyClip;", "getPrimaryClip")],
            classes=[("Lcom/example/MyClip;", CLIP, [])]), "AH131")
        self.assertEqual(len(hits), 1)
        self.assertIn("via", hits[0].evidence)


class ScreenCaptureTest(unittest.TestCase):
    def test_projection_capture_medium(self):
        hits = by_rule(dex_rules(methods=[
            ("Landroid/media/projection/MediaProjection;",
             "createVirtualDisplay")]), "AH132")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_intent_only_low(self):
        hits = by_rule(dex_rules(methods=[
            ("Landroid/media/projection/MediaProjectionManager;",
             "createScreenCaptureIntent")]), "AH132")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_accessibility_screenshot_medium(self):
        hits = by_rule(dex_rules(methods=[
            ("Landroid/accessibilityservice/AccessibilityService;",
             "takeScreenshot")]), "AH132")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_display_manager_virtual_display_quiet(self):
        self.assertEqual(by_rule(dex_rules(methods=[
            ("Landroid/hardware/display/DisplayManager;",
             "createVirtualDisplay")]), "AH132"), [])


class ContentUriTest(unittest.TestCase):
    RESOLVER = "Landroid/content/ContentResolver;"

    def test_sms_uri_plus_query_medium(self):
        hits = by_rule(dex_rules(
            methods=[(self.RESOLVER, "query")],
            strings=["content://sms/inbox"]), "AH133")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("content://sms", hits[0].evidence)
        # path/ids are not evidence, authority only
        self.assertNotIn("inbox", hits[0].evidence)

    def test_uri_alone_low(self):
        hits = by_rule(dex_rules(
            strings=["content://call_log/calls"]), "AH133")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_contacts_and_calendar(self):
        hits = by_rule(dex_rules(
            methods=[(self.RESOLVER, "query")],
            strings=["content://com.android.contacts/contacts",
                     "content://com.android.calendar/events"]),
            "AH133")
        self.assertEqual(len(hits), 1)
        self.assertIn("com.android.contacts", hits[0].evidence)
        self.assertIn("com.android.calendar", hits[0].evidence)

    def test_media_uri_quiet(self):
        self.assertEqual(by_rule(dex_rules(
            methods=[(self.RESOLVER, "query")],
            strings=["content://media/external/images/media"]),
            "AH133"), [])

    def test_own_provider_quiet(self):
        self.assertEqual(by_rule(dex_rules(
            methods=[(self.RESOLVER, "query")],
            strings=["content://com.example.app.provider/items"]),
            "AH133"), [])

    def test_query_on_other_owner_not_paired(self):
        # a random .query() is not ContentResolver
        hits = by_rule(dex_rules(
            methods=[("Lcom/example/Db;", "query")],
            strings=["content://sms"]), "AH133")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_pairing_is_per_dex(self):
        findings = dex_findings({
            "classes.dex": parse_dex(build_dex(
                strings=["content://sms/inbox"])),
            "classes2.dex": parse_dex(build_dex(
                methods=[(self.RESOLVER, "query")]))})
        hits = by_rule(findings, "AH133")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_delete_verb_pairs(self):
        hits = by_rule(dex_rules(
            methods=[(self.RESOLVER, "delete")],
            strings=["content://sms/conversations/3"]), "AH133")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_https_string_quiet(self):
        self.assertEqual(by_rule(dex_rules(
            strings=["https://example.com/sms"]), "AH133"), [])


class SurveillanceTest(unittest.TestCase):
    def test_usage_stats_medium(self):
        hits = by_rule(dex_rules(methods=[
            ("Landroid/app/usage/UsageStatsManager;",
             "queryUsageStats")]), "AH134")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_query_events(self):
        hits = by_rule(dex_rules(methods=[
            ("Landroid/app/usage/UsageStatsManager;",
             "queryEvents")]), "AH134")
        self.assertEqual(len(hits), 1)

    def test_active_notifications_medium(self):
        hits = by_rule(dex_rules(methods=[
            ("Landroid/service/notification/"
             "NotificationListenerService;",
             "getActiveNotifications")]), "AH134")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("getActiveNotifications", hits[0].evidence)

    def test_notification_manager_quiet(self):
        # posting notifications is not reading them
        self.assertEqual(by_rule(dex_rules(methods=[
            ("Landroid/app/NotificationManager;", "notify"),
            ("Landroid/app/NotificationManager;",
             "getActiveNotifications")]), "AH134"), [])


if __name__ == "__main__":
    unittest.main()
