"""0.16.0: declarations that don't do what they say.

AH140 autoVerify filter missing a piece Android needs before it
even tries to verify (VIEW/DEFAULT/BROWSABLE/https/host) — the
https+browsable one used to read as verified. AH141 <data>
host/port/path with no scheme (or port/path with no host):
Android ignores the restriction, the filter matches wider than
written. AH142 two providers, one authority. AH143 alias whose
targetActivity isn't a declared activity. Quiet shapes: complete
app-link filter, scheme/host split across sibling <data>
elements, mimeType-only filter, one provider listing its own
authority twice, relative alias target that resolves.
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


def manifest(body, package="com.example.app"):
    xml = (f'<manifest xmlns:android="http://schemas.android.com/'
           f'apk/res/android" package="{package}">'
           '<uses-sdk android:minSdkVersion="26" '
           'android:targetSdkVersion="35"/>'
           '<application android:allowBackup="false">'
           f'{body}</application></manifest>')
    return manifest_from_tree(parse_xml_bytes(xml.encode()))


def activity(filter_xml, exported="true", name=".Link"):
    return (f'<activity android:name="{name}" '
            f'android:exported="{exported}">{filter_xml}</activity>')


def link_filter(*, auto="true", scheme="https", host="example.com",
                default=True, browsable=True, view=True):
    parts = [f'<intent-filter android:autoVerify="{auto}">']
    if view:
        parts.append('<action android:name='
                     '"android.intent.action.VIEW"/>')
    if default:
        parts.append('<category android:name='
                     '"android.intent.category.DEFAULT"/>')
    if browsable:
        parts.append('<category android:name='
                     '"android.intent.category.BROWSABLE"/>')
    data = ""
    if scheme:
        data += f' android:scheme="{scheme}"'
    if host:
        data += f' android:host="{host}"'
    if data:
        parts.append(f"<data{data}/>")
    parts.append("</intent-filter>")
    return "".join(parts)


class AutoVerifyShapeTest(unittest.TestCase):
    def test_complete_app_link_quiet(self):
        m = manifest(activity(link_filter()))
        self.assertEqual(by_rule(run_manifest_checks(m), "AH140"), [])
        self.assertEqual(by_rule(run_manifest_checks(m), "AH033"), [])

    def test_missing_default_medium(self):
        # https + browsable + autoVerify looks verified to AH033;
        # without DEFAULT, verification never runs.
        m = manifest(activity(link_filter(default=False)))
        hits = by_rule(run_manifest_checks(m), "AH140")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("DEFAULT", hits[0].evidence)

    def test_missing_host_medium(self):
        m = manifest(activity(link_filter(host=None)))
        hits = by_rule(run_manifest_checks(m), "AH140")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("host", hits[0].detail)

    def test_missing_browsable_low(self):
        m = manifest(activity(link_filter(browsable=False)))
        hits = by_rule(run_manifest_checks(m), "AH140")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_no_scheme_low(self):
        m = manifest(activity(link_filter(scheme=None, host=None)))
        hits = by_rule(run_manifest_checks(m), "AH140")
        self.assertEqual([h.severity for h in hits], ["low"])
        self.assertIn("https scheme", hits[0].evidence)

    def test_http_autoverify_is_ah033_not_double(self):
        m = manifest(activity(link_filter(scheme="http")))
        findings = run_manifest_checks(m)
        self.assertEqual(len(by_rule(findings, "AH033")), 1)
        self.assertEqual(by_rule(findings, "AH140"), [])

    def test_custom_scheme_autoverify_is_ah033_not_double(self):
        m = manifest(activity(link_filter(scheme="quicktorch")))
        findings = run_manifest_checks(m)
        self.assertEqual(len(by_rule(findings, "AH033")), 1)
        self.assertEqual(by_rule(findings, "AH140"), [])

    def test_autoverify_false_quiet(self):
        m = manifest(activity(link_filter(auto="false",
                                          default=False)))
        self.assertEqual(by_rule(run_manifest_checks(m), "AH140"), [])

    def test_exported_false_quiet(self):
        m = manifest(activity(link_filter(default=False),
                              exported="false"))
        self.assertEqual(by_rule(run_manifest_checks(m), "AH140"), [])

    def test_same_broken_filter_twice_one_finding(self):
        body = activity(link_filter(default=False)
                        + link_filter(default=False))
        m = manifest(body)
        self.assertEqual(
            len(by_rule(run_manifest_checks(m), "AH140")), 1)


class InertDataTest(unittest.TestCase):
    def test_host_without_scheme_browsable_medium(self):
        filt = ('<intent-filter>'
                '<action android:name="android.intent.action.VIEW"/>'
                '<category android:name='
                '"android.intent.category.DEFAULT"/>'
                '<category android:name='
                '"android.intent.category.BROWSABLE"/>'
                '<data android:host="bank.example"/>'
                '</intent-filter>')
        m = manifest(activity(filt))
        hits = by_rule(run_manifest_checks(m), "AH141")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("host=bank.example", hits[0].evidence)

    def test_path_without_host_low(self):
        filt = ('<intent-filter>'
                '<action android:name="android.intent.action.VIEW"/>'
                '<data android:scheme="https" '
                'android:pathPrefix="/pay"/></intent-filter>')
        m = manifest(activity(filt))
        hits = by_rule(run_manifest_checks(m), "AH141")
        self.assertEqual([h.severity for h in hits], ["low"])
        self.assertIn("pathPrefix=/pay", hits[0].evidence)

    def test_scheme_and_host_in_sibling_data_quiet(self):
        # sibling <data> elements in one filter merge
        filt = ('<intent-filter>'
                '<action android:name="android.intent.action.VIEW"/>'
                '<data android:scheme="https"/>'
                '<data android:host="example.com" '
                'android:pathPrefix="/pay"/></intent-filter>')
        m = manifest(activity(filt))
        self.assertEqual(by_rule(run_manifest_checks(m), "AH141"), [])

    def test_complete_data_quiet(self):
        m = manifest(activity(link_filter(auto="false")))
        self.assertEqual(by_rule(run_manifest_checks(m), "AH141"), [])

    def test_mimetype_only_quiet(self):
        filt = ('<intent-filter>'
                '<action android:name="android.intent.action.VIEW"/>'
                '<category android:name='
                '"android.intent.category.DEFAULT"/>'
                '<data android:mimeType="image/*"/>'
                '</intent-filter>')
        m = manifest(activity(filt))
        self.assertEqual(by_rule(run_manifest_checks(m), "AH141"), [])

    def test_disabled_component_quiet(self):
        filt = ('<intent-filter>'
                '<action android:name="android.intent.action.VIEW"/>'
                '<data android:host="bank.example"/>'
                '</intent-filter>')
        body = ('<activity android:name=".Off" '
                'android:exported="true" android:enabled="false">'
                f'{filt}</activity>')
        m = manifest(body)
        self.assertEqual(by_rule(run_manifest_checks(m), "AH141"), [])


class AuthorityCollisionTest(unittest.TestCase):
    def provider(self, name, authorities, enabled=None):
        extra = (f' android:enabled="{enabled}"'
                 if enabled is not None else "")
        return (f'<provider android:name="{name}" '
                f'android:authorities="{authorities}" '
                f'android:exported="false"{extra}/>')

    def test_two_providers_one_authority(self):
        m = manifest(self.provider(".A", "com.example.app.data")
                     + self.provider(".B", "com.example.app.data"))
        hits = by_rule(run_manifest_checks(m), "AH142")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("com.example.app.data", hits[0].title)

    def test_semicolon_list_collision(self):
        m = manifest(
            self.provider(".A", "com.example.app.a;com.example.app.b")
            + self.provider(".B", "com.example.app.b"))
        self.assertEqual(
            len(by_rule(run_manifest_checks(m), "AH142")), 1)

    def test_distinct_authorities_quiet(self):
        m = manifest(self.provider(".A", "com.example.app.a")
                     + self.provider(".B", "com.example.app.b"))
        self.assertEqual(by_rule(run_manifest_checks(m), "AH142"), [])

    def test_same_provider_twice_quiet(self):
        m = manifest(self.provider(
            ".A", "com.example.app.a;com.example.app.a"))
        self.assertEqual(by_rule(run_manifest_checks(m), "AH142"), [])

    def test_disabled_second_provider_quiet(self):
        m = manifest(self.provider(".A", "com.example.app.data")
                     + self.provider(".B", "com.example.app.data",
                                     enabled="false"))
        self.assertEqual(by_rule(run_manifest_checks(m), "AH142"), [])


class AliasTargetTest(unittest.TestCase):
    def test_missing_target_medium(self):
        body = ('<activity-alias android:name=".Alias" '
                'android:targetActivity=".Gone" '
                'android:exported="true"/>'
                '<activity android:name=".Main" '
                'android:exported="false"/>')
        m = manifest(body)
        hits = by_rule(run_manifest_checks(m), "AH143")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn(".Gone", hits[0].evidence)

    def test_relative_target_resolves_quiet(self):
        body = ('<activity-alias android:name=".Alias" '
                'android:targetActivity=".Main" '
                'android:exported="true"/>'
                '<activity android:name="com.example.app.Main" '
                'android:exported="false"/>')
        m = manifest(body)
        self.assertEqual(by_rule(run_manifest_checks(m), "AH143"), [])

    def test_bare_target_resolves_quiet(self):
        body = ('<activity-alias android:name=".Alias" '
                'android:targetActivity="Main" '
                'android:exported="true"/>'
                '<activity android:name=".Main" '
                'android:exported="false"/>')
        m = manifest(body)
        self.assertEqual(by_rule(run_manifest_checks(m), "AH143"), [])

    def test_target_is_service_not_activity(self):
        body = ('<activity-alias android:name=".Alias" '
                'android:targetActivity=".Sync" '
                'android:exported="true"/>'
                '<service android:name=".Sync" '
                'android:exported="false"/>')
        m = manifest(body)
        self.assertEqual(
            len(by_rule(run_manifest_checks(m), "AH143")), 1)

    def test_disabled_target_low(self):
        body = ('<activity-alias android:name=".Alias" '
                'android:targetActivity=".Main" '
                'android:exported="true"/>'
                '<activity android:name=".Main" '
                'android:exported="false" '
                'android:enabled="false"/>')
        m = manifest(body)
        hits = by_rule(run_manifest_checks(m), "AH143")
        self.assertEqual([h.severity for h in hits], ["low"])


if __name__ == "__main__":
    unittest.main()
