"""0.9.0: deep NSC (AH072-AH075) + backup/data-extraction rules
(AH076-AH079). Before this the backup rules file was never opened
at all and the NSC read stopped at cleartext/user-CA, so an expired
pin-set or a cloud-backup include of auth.db sailed through."""

import base64
import json
import sys
import tempfile
import unittest
import warnings
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from apkhawk import scan_path  # noqa: E402
from apkhawk.checks import run_manifest_checks  # noqa: E402
from apkhawk.models import Manifest  # noqa: E402
from apkhawk.report import to_html, to_sarif  # noqa: E402
from axml_builder import build_axml  # noqa: E402

PIN1 = base64.b64encode(b"A" * 32).decode()
PIN2 = base64.b64encode(b"B" * 32).decode()


def manifest(app_attrs, min_sdk=26, target_sdk=35):
    return build_axml(("manifest", {"package": "com.example.x"}, [
        ("uses-sdk", {"minSdkVersion": min_sdk,
                      "targetSdkVersion": target_sdk}, []),
        ("uses-permission",
         {"name": "android.permission.INTERNET"}, []),
        ("application", app_attrs, []),
    ]))


def scan(entries, app_attrs=None, **kw):
    if app_attrs is None:
        app_attrs = {"allowBackup": False,
                     "networkSecurityConfig": "@xml/nsc"}
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "app.apk"
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with zipfile.ZipFile(path, "w") as zf:
                zf.writestr("AndroidManifest.xml",
                            manifest(app_attrs, **kw))
                for name, blob in entries:
                    zf.writestr(name, blob)
        return scan_path(path)


def by_rule(result, rule):
    return [f for f in result.findings if f.rule_id == rule]


def nsc(body: str) -> bytes:
    return f"<network-security-config>{body}</network-security-config>".encode()


def pin_config(expiration=None, pins=(PIN1, PIN2), digest="SHA-256"):
    exp = f' expiration="{expiration}"' if expiration else ""
    pin_xml = "".join(
        f'<pin digest="{digest}">{p}</pin>' for p in pins)
    return nsc(
        '<domain-config><domain includeSubdomains="true">'
        "api.example.com</domain>"
        f"<pin-set{exp}>{pin_xml}</pin-set></domain-config>")


class PinSetTest(unittest.TestCase):
    def test_expired_pin_set_medium_and_metadata(self):
        result = scan([("res/xml/nsc.xml",
                        pin_config("2020-01-01"))])
        ah072 = by_rule(result, "AH072")
        self.assertEqual([f.severity for f in ah072], ["medium"])
        self.assertIn("api.example.com", ah072[0].detail)
        meta = result.metadata["network_security"]
        self.assertTrue(meta["checked"])
        self.assertEqual(meta["pin_sets"][0]["pins"], 2)
        self.assertTrue(meta["pin_sets"][0]["expired"])
        self.assertEqual(by_rule(result, "AH073"), [])

    def test_expiring_soon_low_far_future_clean(self):
        soon = (datetime.now(timezone.utc).date()
                + timedelta(days=10)).isoformat()
        result = scan([("res/xml/nsc.xml", pin_config(soon))])
        self.assertEqual([f.severity for f in by_rule(result, "AH072")],
                         ["low"])
        result = scan([("res/xml/nsc.xml", pin_config("2099-01-01"))])
        self.assertEqual(by_rule(result, "AH072"), [])
        self.assertEqual(by_rule(result, "AH073"), [])

    def test_unreadable_expiration_low(self):
        result = scan([("res/xml/nsc.xml",
                        pin_config("next-tuesday"))])
        ah072 = by_rule(result, "AH072")
        self.assertEqual([f.severity for f in ah072], ["low"])

    def test_broken_and_empty_pin_set_medium(self):
        for blob in (pin_config(pins=("not-base64!!", PIN2)),
                     pin_config(digest="SHA-1"),
                     pin_config(pins=()),
                     pin_config(pins=(base64.b64encode(b"short").decode(),))):
            result = scan([("res/xml/nsc.xml", blob)])
            ah073 = by_rule(result, "AH073")
            self.assertTrue(ah073 and ah073[0].severity == "medium",
                            blob)

    def test_single_pin_no_backup_low(self):
        result = scan([("res/xml/nsc.xml",
                        pin_config("2099-01-01", pins=(PIN1, PIN1)))])
        ah073 = by_rule(result, "AH073")
        self.assertEqual([f.severity for f in ah073], ["low"])

    def test_pin_set_in_base_config_ignored_by_android(self):
        blob = nsc(f'<base-config><pin-set expiration="2099-01-01">'
                   f'<pin digest="SHA-256">{PIN1}</pin>'
                   f'<pin digest="SHA-256">{PIN2}</pin>'
                   "</pin-set></base-config>")
        result = scan([("res/xml/nsc.xml", blob)])
        ah075 = by_rule(result, "AH075")
        self.assertTrue(ah075 and ah075[0].severity == "medium")

    def test_binary_axml_nsc_domain_and_pin_text(self):
        blob = build_axml(("network-security-config", {}, [
            ("domain-config", {}, [
                ("domain", {"includeSubdomains": True}, [],
                 "api.example.com"),
                ("pin-set", {"expiration": "2020-01-01"}, [
                    ("pin", {"digest": "SHA-256"}, [], PIN1),
                    ("pin", {"digest": "SHA-256"}, [], PIN2),
                ]),
            ]),
        ]))
        result = scan([("res/xml/nsc.xml", blob)])
        self.assertTrue(by_rule(result, "AH072"))

    def test_debug_overrides_pin_and_ca_not_flagged(self):
        blob = nsc(
            "<debug-overrides><trust-anchors>"
            '<certificates src="user" overridePins="true"/>'
            "</trust-anchors></debug-overrides>"
            '<domain-config><domain>api.example.com</domain>'
            '<pin-set expiration="2099-01-01">'
            f'<pin digest="SHA-256">{PIN1}</pin>'
            f'<pin digest="SHA-256">{PIN2}</pin>'
            "</pin-set></domain-config>")
        result = scan([("res/xml/nsc.xml", blob)])
        for rule in ("AH071", "AH072", "AH074"):
            self.assertEqual(by_rule(result, rule), [], rule)
        self.assertTrue(
            result.metadata["network_security"]["debug_overrides"])

    def test_unreferenced_nsc_not_scanned(self):
        result = scan([("res/xml/nsc.xml", pin_config("2020-01-01"))],
                      app_attrs={"allowBackup": False})
        self.assertEqual(by_rule(result, "AH072"), [])
        self.assertFalse(
            result.metadata["network_security"]["referenced"])


class TrustAnchorTest(unittest.TestCase):
    def test_override_pins_user_high_system_medium(self):
        blob = nsc('<base-config><trust-anchors>'
                   '<certificates src="user" overridePins="true"/>'
                   "</trust-anchors></base-config>")
        result = scan([("res/xml/nsc.xml", blob)])
        self.assertEqual([f.severity for f in by_rule(result, "AH074")],
                         ["high"])
        self.assertTrue(by_rule(result, "AH071"))
        self.assertTrue(
            result.metadata["network_security"]["override_pins"])

        blob = nsc('<base-config><trust-anchors>'
                   '<certificates src="system" overridePins="true"/>'
                   "</trust-anchors></base-config>")
        result = scan([("res/xml/nsc.xml", blob)])
        self.assertEqual([f.severity for f in by_rule(result, "AH074")],
                         ["medium"])
        self.assertEqual(by_rule(result, "AH071"), [])

    def test_bundled_ca_low_unknown_src_ah075(self):
        blob = nsc('<domain-config><domain>api.example.com</domain>'
                   "<trust-anchors>"
                   '<certificates src="@raw/my_ca"/>'
                   "</trust-anchors></domain-config>")
        result = scan([("res/xml/nsc.xml", blob)])
        self.assertEqual([f.severity for f in by_rule(result, "AH074")],
                         ["low"])
        self.assertEqual(
            result.metadata["network_security"]["custom_ca"],
            ["@raw/my_ca"])

        blob = nsc('<base-config><trust-anchors>'
                   '<certificates src="everyone"/>'
                   "</trust-anchors></base-config>")
        result = scan([("res/xml/nsc.xml", blob)])
        self.assertTrue(by_rule(result, "AH075"))

    def test_wildcard_and_scheme_domains(self):
        blob = nsc('<domain-config cleartextTrafficPermitted="true">'
                   "<domain>*.example.com</domain></domain-config>")
        result = scan([("res/xml/nsc.xml", blob)])
        ah075 = by_rule(result, "AH075")
        self.assertTrue(ah075 and ah075[0].severity == "medium")
        self.assertTrue(by_rule(result, "AH070"))

        blob = nsc("<domain-config>"
                   "<domain>https://api.example.com</domain>"
                   "</domain-config>")
        result = scan([("res/xml/nsc.xml", blob)])
        ah075 = by_rule(result, "AH075")
        self.assertTrue(ah075 and ah075[0].severity == "low")

    def test_domain_config_no_domain_and_stray_anchors(self):
        blob = nsc('<domain-config cleartextTrafficPermitted="true"/>'
                   "<trust-anchors>"
                   '<certificates src="user"/></trust-anchors>')
        result = scan([("res/xml/nsc.xml", blob)])
        self.assertGreaterEqual(len(by_rule(result, "AH075")), 2)

    def test_cleartext_evidence_names_domain(self):
        blob = nsc('<domain-config cleartextTrafficPermitted="true">'
                   "<domain>legacy.example.com</domain>"
                   "</domain-config>")
        result = scan([("res/xml/nsc.xml", blob)])
        ah070 = by_rule(result, "AH070")
        self.assertIn("legacy.example.com", ah070[0].evidence)


DER_ATTRS = {"allowBackup": True,
             "dataExtractionRules": "@xml/backup_rules",
             "fullBackupContent": "@xml/backup_rules"}


def der(cloud="", transfer=""):
    return (f"<data-extraction-rules><cloud-backup>{cloud}"
            f"</cloud-backup><device-transfer>{transfer}"
            "</device-transfer></data-extraction-rules>").encode()


class BackupRulesTest(unittest.TestCase):
    def test_cloud_sensitive_include_high_transfer_medium(self):
        blob = der(
            cloud='<include domain="database" path="auth.db"/>',
            transfer='<include domain="sharedpref" path="token.xml"/>')
        result = scan([("res/xml/backup_rules.xml", blob)],
                      app_attrs=DER_ATTRS)
        ah076 = by_rule(result, "AH076")
        self.assertEqual({f.severity for f in ah076},
                         {"high", "medium"})
        meta = result.metadata["backup_rules"]
        self.assertTrue(meta["checked"])
        self.assertEqual(meta["sections"]["cloud-backup"]["includes"], 1)
        self.assertEqual(len(meta["sensitive_includes"]), 2)
        self.assertEqual(by_rule(result, "AH079"), [])

    def test_broad_include_and_covering_exclude(self):
        blob = der(cloud='<include domain="sharedpref" path="."/>')
        result = scan([("res/xml/backup_rules.xml", blob)],
                      app_attrs=DER_ATTRS)
        ah076 = by_rule(result, "AH076")
        self.assertEqual([f.severity for f in ah076], ["medium"])

        blob = der(cloud='<include domain="database" path="."/>'
                         '<exclude domain="database" path="."/>')
        result = scan([("res/xml/backup_rules.xml", blob)],
                      app_attrs=DER_ATTRS)
        self.assertEqual(by_rule(result, "AH076"), [])

        # exclude of one file doesn't cover the whole domain
        blob = der(cloud='<include domain="database" path="."/>'
                         '<exclude domain="database" path="auth.db"/>')
        result = scan([("res/xml/backup_rules.xml", blob)],
                      app_attrs=DER_ATTRS)
        self.assertTrue(by_rule(result, "AH076"))

    def test_boring_include_not_flagged(self):
        blob = der(cloud='<include domain="file" path="notes.txt"/>'
                         '<include domain="file" path="shipping.db.txt"/>')
        result = scan([("res/xml/backup_rules.xml", blob)],
                      app_attrs=DER_ATTRS)
        self.assertEqual(by_rule(result, "AH076"), [])

    def test_missing_section_is_ah079(self):
        blob = (b"<data-extraction-rules><cloud-backup>"
                b'<exclude domain="database" path="."/>'
                b"</cloud-backup></data-extraction-rules>")
        result = scan([("res/xml/backup_rules.xml", blob)],
                      app_attrs=DER_ATTRS)
        ah079 = by_rule(result, "AH079")
        self.assertTrue(ah079 and ah079[0].severity == "medium")
        self.assertIn("device-transfer", ah079[0].evidence)

    def test_unknown_domain_exclude_does_nothing(self):
        blob = der(cloud='<exclude domain="databases" path="."/>')
        result = scan([("res/xml/backup_rules.xml", blob)],
                      app_attrs=DER_ATTRS)
        ah079 = by_rule(result, "AH079")
        self.assertTrue(ah079 and ah079[0].severity == "low")

    def test_legacy_full_backup_content_parsed(self):
        blob = (b"<full-backup-content>"
                b'<include domain="sharedpref" path="session.xml"/>'
                b"</full-backup-content>")
        attrs = {"allowBackup": True,
                 "fullBackupContent": "@xml/backup_rules",
                 "dataExtractionRules": "@xml/backup_rules"}
        result = scan([("res/xml/backup_rules.xml", blob)],
                      app_attrs=attrs)
        ah076 = by_rule(result, "AH076")
        self.assertEqual([f.severity for f in ah076], ["medium"])

    def test_missing_backup_file_is_ah080(self):
        result = scan([], app_attrs=DER_ATTRS)
        ah080 = [f for f in by_rule(result, "AH080")
                 if "backup rules" in f.title]
        self.assertTrue(ah080)

    def test_allow_backup_false_rules_inert(self):
        attrs = dict(DER_ATTRS, allowBackup=False)
        blob = der(cloud='<include domain="database" path="auth.db"/>')
        result = scan([("res/xml/backup_rules.xml", blob)],
                      app_attrs=attrs)
        self.assertEqual(by_rule(result, "AH076"), [])
        self.assertFalse(result.metadata["backup_rules"]["active"])

    def test_binary_id_reference_finds_rules_named_ref_scopes(self):
        blob = der(cloud='<include domain="database" path="auth.db"/>')
        attrs = {"allowBackup": True,
                 "dataExtractionRules": "@7f0d0002",
                 "fullBackupContent": "@7f0d0003"}
        result = scan([("res/xml/whatever.xml", blob)],
                      app_attrs=attrs)
        self.assertTrue(by_rule(result, "AH076"))

        # named reference: a different, unused sensitive file is inert
        clean = der(cloud='<exclude domain="database" path="."/>')
        result = scan([("res/xml/backup_rules.xml", clean),
                       ("res/xml/unused.xml", blob)],
                      app_attrs=DER_ATTRS)
        self.assertEqual(by_rule(result, "AH076"), [])

    def test_cloud_encryption_check_off_ah078(self):
        blob = (b"<data-extraction-rules>"
                b'<cloud-backup disableIfNoEncryptionCapabilities="false">'
                b'<exclude domain="database" path="."/></cloud-backup>'
                b"<device-transfer>"
                b'<exclude domain="database" path="."/>'
                b"</device-transfer></data-extraction-rules>")
        result = scan([("res/xml/backup_rules.xml", blob)],
                      app_attrs=DER_ATTRS)
        ah078 = by_rule(result, "AH078")
        self.assertTrue(ah078 and ah078[0].severity == "low")


class BackupManifestTest(unittest.TestCase):
    def findings(self, app, min_sdk=26, target_sdk=35):
        m = Manifest(package="com.example.x", min_sdk=min_sdk,
                     target_sdk=target_sdk, application=app)
        return run_manifest_checks(m)

    def test_ah077_era_coverage_both_ways(self):
        f = self.findings({"allowBackup": True,
                           "fullBackupContent": "@xml/b"})
        ah077 = [x for x in f if x.rule_id == "AH077"]
        self.assertEqual([x.severity for x in ah077], ["medium"])

        f = self.findings({"allowBackup": True,
                           "dataExtractionRules": "@xml/b"})
        ah077 = [x for x in f if x.rule_id == "AH077"]
        self.assertEqual([x.severity for x in ah077], ["low"])

        f = self.findings({"allowBackup": True,
                           "fullBackupContent": "@xml/b",
                           "dataExtractionRules": "@xml/b"})
        self.assertEqual([x for x in f if x.rule_id == "AH077"], [])

        f = self.findings({"allowBackup": False,
                           "fullBackupContent": "@xml/b"})
        self.assertEqual([x for x in f if x.rule_id == "AH077"], [])

    def test_ah078_restore_any_version_and_backup_everything(self):
        f = self.findings({"allowBackup": True,
                           "restoreAnyVersion": True,
                           "fullBackupContent": True,
                           "dataExtractionRules": "@xml/b"})
        ah078 = [x for x in f if x.rule_id == "AH078"]
        self.assertEqual({x.severity for x in ah078},
                         {"low", "medium"})


class OutputIntegrationTest(unittest.TestCase):
    def test_new_rules_reach_score_sarif_html_json(self):
        attrs = {"allowBackup": True,
                 "networkSecurityConfig": "@xml/nsc",
                 "dataExtractionRules": "@xml/backup_rules",
                 "fullBackupContent": "@xml/backup_rules"}
        result = scan(
            [("res/xml/nsc.xml", pin_config("2020-01-01")),
             ("res/xml/backup_rules.xml",
              der(cloud='<include domain="database" path="auth.db"/>'))],
            app_attrs=attrs)
        ids = {f.rule_id for f in result.findings}
        self.assertTrue({"AH072", "AH076"} <= ids)
        self.assertLess(result.score, 100)
        payload = json.loads(json.dumps(result.to_dict()))
        self.assertIn("network_security", payload["metadata"])
        self.assertIn("backup_rules", payload["metadata"])
        sarif = to_sarif(result)
        self.assertIn('"AH072"', sarif)
        self.assertIn('"AH076"', sarif)
        page = to_html(result)
        self.assertIn("AH072", page)
        self.assertIn("AH076", page)


if __name__ == "__main__":
    unittest.main()
