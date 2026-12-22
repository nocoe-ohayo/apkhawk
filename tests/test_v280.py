"""0.28.0: visibility / capture surface.

forceQueryable application medium / component low AH188
(absent/false quiet, disabled component quiet).
allowAudioPlaybackCapture explicit true low AH189 (absent
quiet -- unset already allows capture at targetSdk 29+).
Broad <queries> intent AH190: MAIN+LAUNCHER medium,
browsable http/https no host low (named package, host-scoped
and custom-action queries quiet). Exported multiprocess
provider medium AH191 (non-exported/disabled quiet).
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


def check(body="", root_extra="", app_attrs=""):
    xml = ('<manifest xmlns:android="http://schemas.android.com/'
           'apk/res/android" package="com.example.app">'
           '<uses-sdk android:minSdkVersion="26" '
           'android:targetSdkVersion="35"/>'
           f'{root_extra}'
           f'<application android:allowBackup="false" {app_attrs}>'
           f'{body}</application></manifest>')
    return run_manifest_checks(
        manifest_from_tree(parse_xml_bytes(xml.encode())))


class ForceQueryableTest(unittest.TestCase):
    def test_application_medium(self):
        hits = by_rule(check(
            app_attrs='android:forceQueryable="true"'), "AH188")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_component_low(self):
        hits = by_rule(check(
            '<activity android:name=".Main" '
            'android:exported="false" '
            'android:forceQueryable="true"/>'), "AH188")
        self.assertEqual([h.severity for h in hits], ["low"])
        self.assertIn(".Main", hits[0].evidence)

    def test_absent_and_false_quiet(self):
        self.assertEqual(by_rule(check(), "AH188"), [])
        self.assertEqual(by_rule(check(
            app_attrs='android:forceQueryable="false"'),
            "AH188"), [])

    def test_disabled_component_quiet(self):
        self.assertEqual(by_rule(check(
            '<activity android:name=".Main" '
            'android:exported="false" android:enabled="false" '
            'android:forceQueryable="true"/>'), "AH188"), [])


class AudioCaptureTest(unittest.TestCase):
    def test_explicit_true_low(self):
        hits = by_rule(check(
            app_attrs='android:allowAudioPlaybackCapture="true"'),
            "AH189")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_absent_quiet(self):
        # unset allows capture at targetSdk 29+ by default;
        # grading absent would fire on every modern app
        self.assertEqual(by_rule(check(), "AH189"), [])

    def test_false_quiet(self):
        self.assertEqual(by_rule(check(
            app_attrs='android:allowAudioPlaybackCapture="false"'),
            "AH189"), [])


class BroadQueriesTest(unittest.TestCase):
    def test_main_launcher_medium(self):
        hits = by_rule(check(root_extra=(
            '<queries><intent>'
            '<action android:name="android.intent.action.MAIN"/>'
            '<category android:name='
            '"android.intent.category.LAUNCHER"/>'
            '</intent></queries>')), "AH190")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_browsable_https_no_host_low(self):
        hits = by_rule(check(root_extra=(
            '<queries><intent>'
            '<action android:name="android.intent.action.VIEW"/>'
            '<category android:name='
            '"android.intent.category.BROWSABLE"/>'
            '<data android:scheme="https"/>'
            '</intent></queries>')), "AH190")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_named_package_quiet(self):
        self.assertEqual(by_rule(check(root_extra=(
            '<queries><package android:name="com.partner.app"/>'
            '</queries>')), "AH190"), [])

    def test_host_scoped_quiet(self):
        self.assertEqual(by_rule(check(root_extra=(
            '<queries><intent>'
            '<action android:name="android.intent.action.VIEW"/>'
            '<category android:name='
            '"android.intent.category.BROWSABLE"/>'
            '<data android:scheme="https" '
            'android:host="example.com"/>'
            '</intent></queries>')), "AH190"), [])

    def test_custom_action_quiet(self):
        self.assertEqual(by_rule(check(root_extra=(
            '<queries><intent>'
            '<action android:name="com.partner.action.SYNC"/>'
            '</intent></queries>')), "AH190"), [])


class MultiprocessProviderTest(unittest.TestCase):
    def test_exported_multiprocess_medium(self):
        hits = by_rule(check(
            '<provider android:name=".Data" '
            'android:authorities="com.example.app.data" '
            'android:exported="true" '
            'android:multiprocess="true"/>'), "AH191")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_not_exported_quiet(self):
        self.assertEqual(by_rule(check(
            '<provider android:name=".Data" '
            'android:authorities="com.example.app.data" '
            'android:exported="false" '
            'android:multiprocess="true"/>'), "AH191"), [])

    def test_exported_not_multiprocess_quiet(self):
        self.assertEqual(by_rule(check(
            '<provider android:name=".Data" '
            'android:authorities="com.example.app.data" '
            'android:exported="true"/>'), "AH191"), [])

    def test_disabled_quiet(self):
        self.assertEqual(by_rule(check(
            '<provider android:name=".Data" '
            'android:authorities="com.example.app.data" '
            'android:exported="true" android:enabled="false" '
            'android:multiprocess="true"/>'), "AH191"), [])


if __name__ == "__main__":
    unittest.main()
