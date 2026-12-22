"""0.11.0: the stuff between components.

Manifest: sharedUserId/persistent (AH008), capability combos
(AH024), task-hijacking surface (AH034), foreground-service type
without its permission (AH035). Dex: WebView deep (AH097),
world-accessible/public storage (AH098), SMS sending (AH099),
mutable PendingIntent (AH119). Every rule gets a true positive
and the false-positive shape that must stay quiet — launcher
singleTask, mixed-content setter without the ALWAYS_ALLOW
constant, FLAG_IMMUTABLE, that kind of thing.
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
from apkhawk.dex import dex_findings, parse_dex  # noqa: E402
from apkhawk.models import Component, Manifest  # noqa: E402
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


def service(name, perm, action, **attrs):
    comp = Component("service", name, {"exported": True,
                                       "permission": perm, **attrs})
    comp.actions = [action]
    comp.has_intent_filter = True
    return comp


ACCESSIBILITY = service(
    ".A11y", "android.permission.BIND_ACCESSIBILITY_SERVICE",
    "android.accessibilityservice.AccessibilityService")
NOTIF_LISTENER = service(
    ".Notif", "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE",
    "android.service.notification.NotificationListenerService")


def dex_rules(**kw):
    return dex_findings({"classes.dex": parse_dex(build_dex(**kw))})


class SharedUserTest(unittest.TestCase):
    def test_shared_user_id_medium(self):
        hits = by_rule(run_manifest_checks(
            manifest(shared_user_id="com.example.shared")), "AH008")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].severity, "medium")

    def test_phase_out_cap_is_low(self):
        hits = by_rule(run_manifest_checks(manifest(
            shared_user_id="com.example.shared",
            shared_user_max_sdk=32)), "AH008")
        self.assertEqual(hits[0].severity, "low")

    def test_cap_below_min_sdk_never_applies(self):
        # min 26, cap 25: no installable device honours it.
        self.assertEqual(by_rule(run_manifest_checks(manifest(
            shared_user_id="com.example.shared",
            shared_user_max_sdk=25)), "AH008"), [])

    def test_persistent_low_and_absent_quiet(self):
        hits = by_rule(run_manifest_checks(manifest(
            application={"allowBackup": False, "persistent": True})),
            "AH008")
        self.assertEqual([h.severity for h in hits], ["low"])
        self.assertEqual(by_rule(
            run_manifest_checks(manifest()), "AH008"), [])

    def test_plain_xml_root_attr_reaches_rule(self):
        xml = ('<manifest xmlns:android="http://schemas.android.com/apk/res/android"'
               ' package="com.example.app"'
               ' android:sharedUserId="com.example.shared">'
               '<uses-sdk android:minSdkVersion="26"'
               ' android:targetSdkVersion="35"/>'
               '<application android:allowBackup="false"/></manifest>')
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "AndroidManifest.xml"
            path.write_text(xml)
            result = scan_path(path)
        self.assertEqual(len(by_rule(result.findings, "AH008")), 1)


class ComboTest(unittest.TestCase):
    def test_overlay_plus_accessibility_is_high(self):
        hits = by_rule(run_manifest_checks(manifest(
            permissions=["android.permission.SYSTEM_ALERT_WINDOW"],
            components=[ACCESSIBILITY])), "AH024")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].severity, "high")

    def test_overlay_plus_notification_listener(self):
        hits = by_rule(run_manifest_checks(manifest(
            permissions=["android.permission.SYSTEM_ALERT_WINDOW"],
            components=[NOTIF_LISTENER])), "AH024")
        self.assertEqual(len(hits), 1)

    def test_overlay_alone_no_combo(self):
        self.assertEqual(by_rule(run_manifest_checks(manifest(
            permissions=["android.permission.SYSTEM_ALERT_WINDOW"])),
            "AH024"), [])

    def test_accessibility_alone_no_combo(self):
        self.assertEqual(by_rule(run_manifest_checks(manifest(
            components=[ACCESSIBILITY])), "AH024"), [])

    def test_bind_permission_without_action_is_not_a_service(self):
        fake = service(".Fake",
                       "android.permission.BIND_ACCESSIBILITY_SERVICE",
                       "com.example.DO_THING")
        self.assertEqual(by_rule(run_manifest_checks(manifest(
            permissions=["android.permission.SYSTEM_ALERT_WINDOW"],
            components=[fake])), "AH024"), [])

    def test_disabled_accessibility_service_no_combo(self):
        off = service(".A11y",
                      "android.permission.BIND_ACCESSIBILITY_SERVICE",
                      "android.accessibilityservice.AccessibilityService",
                      enabled=False)
        self.assertEqual(by_rule(run_manifest_checks(manifest(
            permissions=["android.permission.SYSTEM_ALERT_WINDOW"],
            components=[off])), "AH024"), [])

    def test_dropper_combo(self):
        hits = by_rule(run_manifest_checks(manifest(permissions=[
            "android.permission.QUERY_ALL_PACKAGES",
            "android.permission.REQUEST_INSTALL_PACKAGES"])), "AH024")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].severity, "medium")

    def test_install_alone_no_combo(self):
        self.assertEqual(by_rule(run_manifest_checks(manifest(
            permissions=["android.permission.REQUEST_INSTALL_PACKAGES"])),
            "AH024"), [])

    def test_full_sms_combo_and_partial_quiet(self):
        hits = by_rule(run_manifest_checks(manifest(permissions=[
            "android.permission.READ_SMS",
            "android.permission.RECEIVE_SMS",
            "android.permission.SEND_SMS"])), "AH024")
        self.assertEqual(len(hits), 1)
        self.assertEqual(by_rule(run_manifest_checks(manifest(
            permissions=["android.permission.READ_SMS",
                         "android.permission.SEND_SMS"])), "AH024"), [])


class TaskHijackTest(unittest.TestCase):
    def activity(self, **attrs):
        comp = Component("activity", ".Login",
                         {"exported": True, **attrs})
        return comp

    def test_single_task_empty_affinity(self):
        hits = by_rule(run_manifest_checks(manifest(components=[
            self.activity(launchMode="singleTask", taskAffinity="")])),
            "AH034")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].severity, "medium")

    def test_compiled_int_launch_mode_foreign_affinity(self):
        # aapt compiles singleInstance to 3.
        hits = by_rule(run_manifest_checks(manifest(components=[
            self.activity(launchMode=3,
                          taskAffinity="com.other.app")])), "AH034")
        self.assertEqual(len(hits), 1)

    def test_launcher_single_task_default_affinity_quiet(self):
        self.assertEqual(by_rule(run_manifest_checks(manifest(
            components=[self.activity(launchMode="singleTask")])),
            "AH034"), [])

    def test_own_package_affinity_quiet(self):
        self.assertEqual(by_rule(run_manifest_checks(manifest(
            components=[self.activity(
                launchMode="singleTask",
                taskAffinity="com.example.app")])), "AH034"), [])

    def test_standard_mode_foreign_affinity_quiet(self):
        self.assertEqual(by_rule(run_manifest_checks(manifest(
            components=[self.activity(taskAffinity="")])), "AH034"), [])

    def test_allow_task_reparenting(self):
        hits = by_rule(run_manifest_checks(manifest(components=[
            self.activity(allowTaskReparenting=True)])), "AH034")
        self.assertEqual(len(hits), 1)

    def test_not_exported_quiet(self):
        comp = Component("activity", ".Login",
                         {"exported": False, "launchMode": "singleTask",
                          "taskAffinity": "",
                          "allowTaskReparenting": True})
        self.assertEqual(by_rule(run_manifest_checks(
            manifest(components=[comp])), "AH034"), [])

    def test_signature_guard_exempts(self):
        comp = self.activity(launchMode="singleTask", taskAffinity="",
                             permission="com.example.SIGNATURE")
        m = manifest(components=[comp], defined_permissions=[
            {"name": "com.example.SIGNATURE",
             "protectionLevel": "signature"}])
        self.assertEqual(by_rule(run_manifest_checks(m), "AH034"), [])


class ForegroundServiceTypeTest(unittest.TestCase):
    def svc(self, **attrs):
        return Component("service", ".Sync",
                         {"exported": False, **attrs})

    def test_type_without_permission_target35(self):
        hits = by_rule(run_manifest_checks(manifest(
            permissions=["android.permission.FOREGROUND_SERVICE"],
            components=[self.svc(foregroundServiceType="camera")])),
            "AH035")
        self.assertEqual(len(hits), 1)
        self.assertIn("FOREGROUND_SERVICE_CAMERA", hits[0].detail)

    def test_bitmask_type_from_axml(self):
        # camera|microphone = 64|128, only camera permission held.
        hits = by_rule(run_manifest_checks(manifest(
            permissions=["android.permission.FOREGROUND_SERVICE",
                         "android.permission.FOREGROUND_SERVICE_CAMERA"],
            components=[self.svc(foregroundServiceType=64 | 128)])),
            "AH035")
        self.assertEqual(len(hits), 1)
        self.assertIn("MICROPHONE", hits[0].detail)
        self.assertNotIn("needs android.permission."
                         "FOREGROUND_SERVICE_CAMERA", hits[0].detail)

    def test_matching_permission_quiet(self):
        self.assertEqual(by_rule(run_manifest_checks(manifest(
            permissions=["android.permission.FOREGROUND_SERVICE",
                         "android.permission.FOREGROUND_SERVICE_CAMERA"],
            components=[self.svc(foregroundServiceType="camera")])),
            "AH035"), [])

    def test_target33_type_permission_not_mandatory(self):
        self.assertEqual(by_rule(run_manifest_checks(manifest(
            target_sdk=33,
            components=[self.svc(foregroundServiceType="camera")])),
            "AH035"), [])

    def test_no_type_declared_quiet(self):
        self.assertEqual(by_rule(run_manifest_checks(manifest(
            components=[self.svc()])), "AH035"), [])

    def test_missing_base_permission_named(self):
        hits = by_rule(run_manifest_checks(manifest(
            permissions=["android.permission.FOREGROUND_SERVICE_CAMERA"],
            components=[self.svc(foregroundServiceType="camera")])),
            "AH035")
        self.assertEqual(len(hits), 1)
        self.assertIn("FOREGROUND_SERVICE", hits[0].detail)

    def test_special_use_needs_subtype_property(self):
        perms = ["android.permission.FOREGROUND_SERVICE",
                 "android.permission.FOREGROUND_SERVICE_SPECIAL_USE"]
        hits = by_rule(run_manifest_checks(manifest(
            permissions=perms,
            components=[self.svc(foregroundServiceType="specialUse")])),
            "AH035")
        self.assertEqual(len(hits), 1)
        self.assertIn("PROPERTY_SPECIAL_USE_FGS_SUBTYPE",
                      hits[0].detail)
        ok = self.svc(foregroundServiceType="specialUse")
        ok.properties = ["android.app.PROPERTY_SPECIAL_USE_FGS_SUBTYPE"]
        self.assertEqual(by_rule(run_manifest_checks(manifest(
            permissions=perms, components=[ok])), "AH035"), [])

    def test_short_service_no_type_permission_needed(self):
        self.assertEqual(by_rule(run_manifest_checks(manifest(
            permissions=["android.permission.FOREGROUND_SERVICE"],
            components=[self.svc(foregroundServiceType="shortService")])),
            "AH035"), [])


class WebViewDeepTest(unittest.TestCase):
    def test_debugging_enabled_ref_low(self):
        hits = by_rule(dex_rules(methods=[
            ("Landroid/webkit/WebView;",
             "setWebContentsDebuggingEnabled")]), "AH097")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_save_password_and_form_data(self):
        hits = by_rule(dex_rules(methods=[
            ("Landroid/webkit/WebSettings;", "setSavePassword"),
            ("Landroid/webkit/WebSettings;", "setSaveFormData")]),
            "AH097")
        self.assertEqual(len(hits), 1)
        self.assertIn("setSavePassword", hits[0].evidence)

    def test_mixed_content_method_plus_constant_medium(self):
        hits = by_rule(dex_rules(
            methods=[("Landroid/webkit/WebSettings;",
                      "setMixedContentMode")],
            fields=[("Landroid/webkit/WebSettings;",
                     "MIXED_CONTENT_ALWAYS_ALLOW")]), "AH097")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_mixed_content_setter_alone_quiet(self):
        # setMixedContentMode(NEVER_ALLOW) is the safe call.
        self.assertEqual(by_rule(dex_rules(methods=[
            ("Landroid/webkit/WebSettings;", "setMixedContentMode")]),
            "AH097"), [])

    def test_mixed_content_constant_alone_quiet(self):
        self.assertEqual(by_rule(dex_rules(fields=[
            ("Landroid/webkit/WebSettings;",
             "MIXED_CONTENT_ALWAYS_ALLOW")]), "AH097"), [])

    def test_same_name_on_app_class_quiet(self):
        self.assertEqual(by_rule(dex_rules(methods=[
            ("Lcom/example/MySettings;", "setSavePassword"),
            ("Lcom/example/MyView;",
             "setWebContentsDebuggingEnabled")]), "AH097"), [])

    def test_third_party_cookies_low(self):
        hits = by_rule(dex_rules(methods=[
            ("Landroid/webkit/CookieManager;",
             "setAcceptThirdPartyCookies")]), "AH097")
        self.assertEqual([h.severity for h in hits], ["low"])


class StorageTest(unittest.TestCase):
    def test_mode_world_readable_medium(self):
        hits = by_rule(dex_rules(fields=[
            ("Landroid/content/Context;", "MODE_WORLD_READABLE")]),
            "AH098")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_mode_world_writeable_via_context_wrapper(self):
        hits = by_rule(dex_rules(fields=[
            ("Landroid/content/ContextWrapper;",
             "MODE_WORLD_WRITEABLE")]), "AH098")
        self.assertEqual(len(hits), 1)

    def test_same_constant_name_on_app_class_quiet(self):
        self.assertEqual(by_rule(dex_rules(fields=[
            ("Lcom/example/Consts;", "MODE_WORLD_READABLE")]),
            "AH098"), [])

    def test_public_external_storage_low(self):
        hits = by_rule(dex_rules(methods=[
            ("Landroid/os/Environment;",
             "getExternalStoragePublicDirectory")]), "AH098")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_app_specific_external_dir_quiet(self):
        self.assertEqual(by_rule(dex_rules(methods=[
            ("Landroid/content/Context;", "getExternalFilesDir")]),
            "AH098"), [])


class SmsDexTest(unittest.TestCase):
    def test_send_text_message(self):
        hits = by_rule(dex_rules(methods=[
            ("Landroid/telephony/SmsManager;", "sendTextMessage")]),
            "AH099")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_multipart_and_legacy_gsm_owner(self):
        hits = by_rule(dex_rules(methods=[
            ("Landroid/telephony/SmsManager;",
             "sendMultipartTextMessage"),
            ("Landroid/telephony/gsm/SmsManager;", "sendDataMessage")]),
            "AH099")
        self.assertEqual(len(hits), 1)
        self.assertIn("sendMultipartTextMessage", hits[0].evidence)

    def test_get_default_alone_quiet(self):
        self.assertEqual(by_rule(dex_rules(methods=[
            ("Landroid/telephony/SmsManager;", "getDefault")]),
            "AH099"), [])

    def test_app_class_named_sms_manager_quiet(self):
        self.assertEqual(by_rule(dex_rules(methods=[
            ("Lcom/example/SmsManager;", "sendTextMessage")]),
            "AH099"), [])


class MutablePendingIntentTest(unittest.TestCase):
    def test_flag_plus_factory_medium(self):
        hits = by_rule(dex_rules(
            fields=[("Landroid/app/PendingIntent;", "FLAG_MUTABLE")],
            methods=[("Landroid/app/PendingIntent;", "getActivity")]),
            "AH119")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_flag_alone_low(self):
        hits = by_rule(dex_rules(
            fields=[("Landroid/app/PendingIntent;", "FLAG_MUTABLE")]),
            "AH119")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_immutable_only_quiet(self):
        self.assertEqual(by_rule(dex_rules(
            fields=[("Landroid/app/PendingIntent;", "FLAG_IMMUTABLE")],
            methods=[("Landroid/app/PendingIntent;", "getBroadcast")]),
            "AH119"), [])

    def test_factory_alone_quiet(self):
        self.assertEqual(by_rule(dex_rules(
            methods=[("Landroid/app/PendingIntent;", "getService")]),
            "AH119"), [])

    def test_flag_on_app_class_quiet(self):
        self.assertEqual(by_rule(dex_rules(
            fields=[("Lcom/example/Consts;", "FLAG_MUTABLE")],
            methods=[("Landroid/app/PendingIntent;", "getActivity")]),
            "AH119"), [])


class WholeApkTest(unittest.TestCase):
    def test_new_rules_fire_through_scan_path(self):
        # plain-xml manifest inside a zip is not a real apk shape;
        # use the binary manifest builder the other tests use.
        from axml_builder import build_axml
        tree = ("manifest",
                {"package": "com.example.app", "versionCode": 1,
                 "versionName": "1.0",
                 "sharedUserId": "com.example.shared"},
                [("uses-sdk", {"minSdkVersion": 26,
                               "targetSdkVersion": 35}, []),
                 ("uses-permission",
                  {"name": "android.permission.SYSTEM_ALERT_WINDOW"}, []),
                 ("application",
                  {"label": "App", "allowBackup": False},
                  [("activity",
                    {"name": ".Login", "exported": True,
                     "launchMode": 2, "taskAffinity": ""}, []),
                   ("service",
                    {"name": ".A11y", "exported": True,
                     "permission":
                         "android.permission.BIND_ACCESSIBILITY_SERVICE"},
                    [("intent-filter", {}, [
                        ("action",
                         {"name": "android.accessibilityservice."
                                  "AccessibilityService"}, [])])]),
                   ("service",
                    {"name": ".Cam", "exported": False,
                     "foregroundServiceType": 64}, [])])])
        dex = build_dex(
            methods=[("Landroid/telephony/SmsManager;",
                      "sendTextMessage"),
                     ("Landroid/app/PendingIntent;", "getActivity")],
            fields=[("Landroid/app/PendingIntent;", "FLAG_MUTABLE"),
                    ("Landroid/content/Context;",
                     "MODE_WORLD_READABLE")])
        with tempfile.TemporaryDirectory() as td:
            apk = Path(td) / "app.apk"
            with zipfile.ZipFile(apk, "w") as zf:
                zf.writestr("AndroidManifest.xml", build_axml(tree))
                zf.writestr("classes.dex", dex)
            result = scan_path(apk)
        ids = {f.rule_id for f in result.findings}
        for rule in ("AH008", "AH024", "AH034", "AH035",
                     "AH098", "AH099", "AH119"):
            self.assertIn(rule, ids)


if __name__ == "__main__":
    unittest.main()
