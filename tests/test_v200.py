"""0.20.0: manifest declarations that bite later.

Duplicate enabled component class (AH156, relative and
fully-qualified spellings are one class, disabled copy is the
deliberate override and quiet), installLocation preferExternal
(AH157, string and AXML enum int, auto/internalOnly quiet),
defaultToDeviceProtectedStorage (AH158), preserveLegacy
ExternalStorage (AH159, dead at minSdk 31+ so quiet there).
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from apkhawk.axml import parse_xml_bytes  # noqa: E402
from apkhawk.checks import run_manifest_checks  # noqa: E402
from apkhawk.manifest import manifest_from_tree  # noqa: E402
from axml_builder import build_axml  # noqa: E402


def by_rule(findings, rule):
    return [f for f in findings if f.rule_id == rule]


def manifest(body="", root_attrs="", app_attrs="", min_sdk=26):
    xml = ('<manifest xmlns:android="http://schemas.android.com/'
           'apk/res/android" package="com.example.app" '
           f'{root_attrs}>'
           f'<uses-sdk android:minSdkVersion="{min_sdk}" '
           'android:targetSdkVersion="35"/>'
           f'<application android:allowBackup="false" {app_attrs}>'
           f'{body}</application></manifest>')
    return manifest_from_tree(parse_xml_bytes(xml.encode()))


def check(body="", **kw):
    return run_manifest_checks(manifest(body, **kw))


class DuplicateComponentTest(unittest.TestCase):
    def test_same_activity_twice_medium(self):
        hits = by_rule(check(
            '<activity android:name=".Main" '
            'android:exported="false"/>'
            '<activity android:name=".Main" '
            'android:exported="true"/>'), "AH156")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("com.example.app.Main", hits[0].evidence)

    def test_relative_and_qualified_are_one_class(self):
        hits = by_rule(check(
            '<activity android:name=".Main" '
            'android:exported="false"/>'
            '<service android:name="com.example.app.Main" '
            'android:exported="false"/>'), "AH156")
        self.assertEqual(len(hits), 1)
        self.assertIn("activity", hits[0].evidence)
        self.assertIn("service", hits[0].evidence)

    def test_disabled_copy_quiet(self):
        self.assertEqual(by_rule(check(
            '<activity android:name=".Main" '
            'android:exported="false"/>'
            '<activity android:name=".Main" '
            'android:enabled="false" '
            'android:exported="true"/>'), "AH156"), [])

    def test_distinct_components_quiet(self):
        self.assertEqual(by_rule(check(
            '<activity android:name=".Main" '
            'android:exported="false"/>'
            '<activity android:name=".Settings" '
            'android:exported="false"/>'
            '<service android:name=".Sync" '
            'android:exported="false"/>'), "AH156"), [])


class InstallLocationTest(unittest.TestCase):
    def test_prefer_external_low(self):
        hits = by_rule(check(root_attrs=(
            'android:installLocation="preferExternal"')), "AH157")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_axml_enum_int(self):
        # Real AXML carries the enum as int 1, not the string.
        tree = ("manifest",
                {"package": "com.example.app", "installLocation": 1},
                [("uses-sdk", {"minSdkVersion": 26,
                               "targetSdkVersion": 35}, []),
                 ("application", {"allowBackup": False}, [])])
        m = manifest_from_tree(parse_xml_bytes(build_axml(tree)))
        hits = by_rule(run_manifest_checks(m), "AH157")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_auto_and_internal_quiet(self):
        for value in ("auto", "internalOnly"):
            self.assertEqual(by_rule(check(root_attrs=(
                f'android:installLocation="{value}"')),
                "AH157"), [], value)

    def test_unset_quiet(self):
        self.assertEqual(by_rule(check(), "AH157"), [])


class DeviceProtectedStorageTest(unittest.TestCase):
    def test_default_dps_medium(self):
        hits = by_rule(check(app_attrs=(
            'android:defaultToDeviceProtectedStorage="true"')),
            "AH158")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_false_and_unset_quiet(self):
        self.assertEqual(by_rule(check(app_attrs=(
            'android:defaultToDeviceProtectedStorage="false"')),
            "AH158"), [])
        self.assertEqual(by_rule(check(), "AH158"), [])


class PreserveLegacyStorageTest(unittest.TestCase):
    def test_preserve_legacy_low(self):
        hits = by_rule(check(app_attrs=(
            'android:preserveLegacyExternalStorage="true"')),
            "AH159")
        self.assertEqual([h.severity for h in hits], ["low"])
        # AH006 is the requestLegacy sibling, not this one
        self.assertEqual(by_rule(check(app_attrs=(
            'android:preserveLegacyExternalStorage="true"')),
            "AH006"), [])

    def test_dead_at_min_sdk_31_quiet(self):
        self.assertEqual(by_rule(check(
            app_attrs=('android:preserveLegacyExternalStorage'
                       '="true"'),
            min_sdk=31), "AH159"), [])

    def test_false_quiet(self):
        self.assertEqual(by_rule(check(app_attrs=(
            'android:preserveLegacyExternalStorage="false"')),
            "AH159"), [])


if __name__ == "__main__":
    unittest.main()
