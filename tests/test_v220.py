"""0.22.0: lock-screen / pre-unlock surface, permission trees,
impossible SDK windows.

Exported showWhenLocked/turnScreenOn activity AH164 (own alarm
exported=false quiet, signature guard quiet, implicit export
pre-31 counts). Exported directBootAware component AH165
(application-level inherited, explicit opt-out quiet,
non-exported boot shape quiet). <permission-tree> AH166 (own
package low, foreign prefix medium). maxSdk/targetSdk below
minSdk AH167 (equal pin quiet).
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from apkhawk.axml import parse_xml_bytes  # noqa: E402
from apkhawk.checks import run_manifest_checks  # noqa: E402
from apkhawk.manifest import manifest_from_tree  # noqa: E402


def by_rule(findings, rule):
    return [f for f in findings if f.rule_id == rule]


def manifest(body="", root_extra="", app_attrs="", sdk=None):
    if sdk is None:
        sdk = ('android:minSdkVersion="26" '
               'android:targetSdkVersion="35"')
    xml = ('<manifest xmlns:android="http://schemas.android.com/'
           'apk/res/android" package="com.example.app">'
           f'<uses-sdk {sdk}/>{root_extra}'
           f'<application android:allowBackup="false" {app_attrs}>'
           f'{body}</application></manifest>')
    return manifest_from_tree(parse_xml_bytes(xml.encode()))


def check(body="", **kw):
    return run_manifest_checks(manifest(body, **kw))


SIG_PERM = ('<permission android:name="com.example.app.GUARD" '
            'android:protectionLevel="signature"/>')


class LockScreenTest(unittest.TestCase):
    def test_exported_show_when_locked_medium(self):
        hits = by_rule(check(
            '<activity android:name=".Alarm" '
            'android:exported="true" '
            'android:showWhenLocked="true" '
            'android:turnScreenOn="true"/>'), "AH164")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("showWhenLocked", hits[0].evidence)
        self.assertIn("turnScreenOn", hits[0].evidence)

    def test_own_alarm_not_exported_quiet(self):
        self.assertEqual(by_rule(check(
            '<activity android:name=".Alarm" '
            'android:exported="false" '
            'android:showWhenLocked="true"/>'), "AH164"), [])

    def test_signature_guarded_quiet(self):
        self.assertEqual(by_rule(check(
            '<activity android:name=".Alarm" '
            'android:exported="true" '
            'android:showWhenLocked="true" '
            'android:permission="com.example.app.GUARD"/>',
            root_extra=SIG_PERM), "AH164"), [])

    def test_implicit_export_pre31_counts(self):
        hits = by_rule(check(
            '<activity android:name=".Alarm" '
            'android:showWhenLocked="true">'
            '<intent-filter><action '
            'android:name="android.intent.action.VIEW"/>'
            '</intent-filter></activity>',
            sdk='android:minSdkVersion="26" '
                'android:targetSdkVersion="30"'), "AH164")
        self.assertEqual(len(hits), 1)

    def test_disabled_and_plain_quiet(self):
        self.assertEqual(by_rule(check(
            '<activity android:name=".Alarm" '
            'android:exported="true" android:enabled="false" '
            'android:showWhenLocked="true"/>'), "AH164"), [])
        self.assertEqual(by_rule(check(
            '<activity android:name=".Main" '
            'android:exported="true"/>'), "AH164"), [])


class DirectBootTest(unittest.TestCase):
    def test_exported_receiver_medium(self):
        hits = by_rule(check(
            '<receiver android:name=".Boot" '
            'android:exported="true" '
            'android:directBootAware="true"/>'), "AH165")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_non_exported_boot_shape_quiet(self):
        self.assertEqual(by_rule(check(
            '<receiver android:name=".Boot" '
            'android:exported="false" '
            'android:directBootAware="true"/>'), "AH165"), [])

    def test_application_level_inherited(self):
        hits = by_rule(check(
            '<service android:name=".Sync" '
            'android:exported="true"/>',
            app_attrs='android:directBootAware="true"'), "AH165")
        self.assertEqual(len(hits), 1)

    def test_component_opt_out_quiet(self):
        self.assertEqual(by_rule(check(
            '<service android:name=".Sync" '
            'android:exported="true" '
            'android:directBootAware="false"/>',
            app_attrs='android:directBootAware="true"'),
            "AH165"), [])

    def test_signature_guarded_quiet(self):
        self.assertEqual(by_rule(check(
            '<service android:name=".Sync" '
            'android:exported="true" '
            'android:directBootAware="true" '
            'android:permission="com.example.app.GUARD"/>',
            root_extra=SIG_PERM), "AH165"), [])


class PermissionTreeTest(unittest.TestCase):
    def test_own_package_low(self):
        hits = by_rule(check(root_extra=(
            '<permission-tree '
            'android:name="com.example.app.perms"/>')), "AH166")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_foreign_prefix_medium(self):
        hits = by_rule(check(root_extra=(
            '<permission-tree '
            'android:name="com.other.perms"/>')), "AH166")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("com.other.perms", hits[0].evidence)

    def test_no_tree_quiet(self):
        self.assertEqual(by_rule(check(), "AH166"), [])


class SdkWindowTest(unittest.TestCase):
    def test_max_below_min_medium(self):
        hits = by_rule(check(sdk=(
            'android:minSdkVersion="26" '
            'android:targetSdkVersion="35" '
            'android:maxSdkVersion="25"')), "AH167")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("installs nowhere", hits[0].evidence)

    def test_target_below_min_medium(self):
        hits = by_rule(check(sdk=(
            'android:minSdkVersion="31" '
            'android:targetSdkVersion="29"')), "AH167")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_equal_pin_quiet(self):
        self.assertEqual(by_rule(check(sdk=(
            'android:minSdkVersion="31" '
            'android:targetSdkVersion="31" '
            'android:maxSdkVersion="31"')), "AH167"), [])

    def test_normal_window_quiet(self):
        self.assertEqual(by_rule(check(), "AH167"), [])


if __name__ == "__main__":
    unittest.main()
