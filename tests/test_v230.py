"""0.23.0: dex shapes for bypass/tunnel/lock/key-export.

Reflection setAccessible + getDeclared* same dex medium AH168,
setAccessible alone low, getDeclared* alone quiet, split
across dexes stays low. VpnService Builder.establish medium /
prepare low AH169. Keyguard dismiss/disable medium AH170,
reenable quiet. PrivateKey/SecretKey.getEncoded medium AH171,
PublicKey.getEncoded quiet. Same name, wrong owner, quiet.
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


FIELD = "Ljava/lang/reflect/Field;"
METHOD = "Ljava/lang/reflect/Method;"
CLASS = "Ljava/lang/Class;"


class ReflectionTest(unittest.TestCase):
    def test_paired_medium(self):
        hits = by_rule(dex_rules(methods=[
            (FIELD, "setAccessible"),
            (CLASS, "getDeclaredField")]), "AH168")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("getDeclaredField", hits[0].evidence)

    def test_set_accessible_alone_low(self):
        hits = by_rule(dex_rules(methods=[
            (METHOD, "setAccessible")]), "AH168")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_declared_alone_quiet(self):
        self.assertEqual(by_rule(dex_rules(methods=[
            (CLASS, "getDeclaredMethod"),
            (CLASS, "getDeclaredConstructor")]), "AH168"), [])

    def test_split_across_dexes_stays_low(self):
        findings = dex_findings({
            "classes.dex": parse_dex(build_dex(
                methods=[(FIELD, "setAccessible")])),
            "classes2.dex": parse_dex(build_dex(
                methods=[(CLASS, "getDeclaredField")])),
        })
        hits = by_rule(findings, "AH168")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_same_name_other_owner_quiet(self):
        self.assertEqual(by_rule(dex_rules(methods=[
            ("Lcom/example/Thing;", "setAccessible"),
            ("Lcom/example/Thing;", "getDeclaredField")]),
            "AH168"), [])


class VpnTest(unittest.TestCase):
    def test_establish_medium(self):
        hits = by_rule(dex_rules(methods=[
            ("Landroid/net/VpnService$Builder;", "establish")]),
            "AH169")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_prepare_low(self):
        hits = by_rule(dex_rules(methods=[
            ("Landroid/net/VpnService;", "prepare")]), "AH169")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_same_name_other_owner_quiet(self):
        self.assertEqual(by_rule(dex_rules(methods=[
            ("Lcom/example/Builder;", "establish"),
            ("Lcom/example/Player;", "prepare")]), "AH169"), [])


class KeyguardTest(unittest.TestCase):
    def test_request_dismiss_medium(self):
        hits = by_rule(dex_rules(methods=[
            ("Landroid/app/KeyguardManager;",
             "requestDismissKeyguard")]), "AH170")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_disable_keyguard_medium(self):
        hits = by_rule(dex_rules(methods=[
            ("Landroid/app/KeyguardManager$KeyguardLock;",
             "disableKeyguard")]), "AH170")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_reenable_quiet(self):
        self.assertEqual(by_rule(dex_rules(methods=[
            ("Landroid/app/KeyguardManager$KeyguardLock;",
             "reenableKeyguard")]), "AH170"), [])


class KeyExportTest(unittest.TestCase):
    def test_private_key_encoded_medium(self):
        hits = by_rule(dex_rules(methods=[
            ("Ljava/security/PrivateKey;", "getEncoded")]),
            "AH171")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_secret_key_encoded_medium(self):
        hits = by_rule(dex_rules(methods=[
            ("Ljavax/crypto/SecretKey;", "getEncoded")]),
            "AH171")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_public_key_encoded_quiet(self):
        self.assertEqual(by_rule(dex_rules(methods=[
            ("Ljava/security/PublicKey;", "getEncoded")]),
            "AH171"), [])

    def test_same_name_other_owner_quiet(self):
        self.assertEqual(by_rule(dex_rules(methods=[
            ("Lcom/example/Blob;", "getEncoded")]), "AH171"), [])


if __name__ == "__main__":
    unittest.main()
