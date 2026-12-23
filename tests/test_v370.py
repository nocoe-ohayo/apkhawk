"""0.37.0: dex paired shapes AH204-AH207.

Intent forwarding (parcelable/serializable extra read + component
launch same dex medium, either half quiet), plaintext credential
storage shape (EditText.getText + SharedPreferences putString
medium, EncryptedSharedPreferences/MasterKey in the dex drops it
to low, halves quiet), DownloadManager (enqueue + request header
or public destination medium, enqueue alone low, header alone
quiet), biometric authenticate with no CryptoObject constructed
in the same dex (medium; with one, quiet). Split-dex halves
never pair -- AH207 is absence-based, so a CryptoObject in the
other dex does not silence it and the finding says so. Wrong
owners stay quiet. New rules join the frida catalog + logcat
signals, evidence-named only.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from apkhawk.dex import dex_findings, parse_dex  # noqa: E402
from apkhawk.dynamic import correlate_logcat, select_hooks  # noqa: E402
from dex_builder import build_dex  # noqa: E402
from test_v310 import result_with  # noqa: E402


def by_rule(findings, rule):
    return [f for f in findings if f.rule_id == rule]


def dex_rules(**kw):
    return dex_findings(
        {"classes.dex": parse_dex(build_dex(**kw))})


def two_dex(a, b):
    return dex_findings({
        "classes.dex": parse_dex(build_dex(**a)),
        "classes2.dex": parse_dex(build_dex(**b)),
    })


INTENT = "Landroid/content/Intent;"
ACTIVITY = "Landroid/app/Activity;"
EDIT = "Landroid/widget/EditText;"
EDITOR = "Landroid/content/SharedPreferences$Editor;"
DL = "Landroid/app/DownloadManager;"
DL_REQ = "Landroid/app/DownloadManager$Request;"
BIO = "Landroidx/biometric/BiometricPrompt;"
BIO_CRYPTO = "Landroidx/biometric/BiometricPrompt$CryptoObject;"


class IntentForwardingTest(unittest.TestCase):
    def test_parcelable_extra_plus_launch_medium(self):
        hits = by_rule(dex_rules(methods=[
            (INTENT, "getParcelableExtra"),
            (ACTIVITY, "startActivity")]), "AH204")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("getParcelableExtra", hits[0].evidence)
        self.assertIn("startActivity", hits[0].evidence)

    def test_serializable_extra_plus_broadcast_medium(self):
        hits = by_rule(dex_rules(methods=[
            (INTENT, "getSerializableExtra"),
            ("Landroid/content/Context;", "sendBroadcast")]),
            "AH204")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_either_half_alone_quiet(self):
        self.assertEqual(by_rule(dex_rules(methods=[
            (INTENT, "getParcelableExtra")]), "AH204"), [])
        self.assertEqual(by_rule(dex_rules(methods=[
            (ACTIVITY, "startActivity"),
            (ACTIVITY, "startService")]), "AH204"), [])

    def test_string_extra_is_not_this_rule(self):
        # a string extra carries no component; that's AH202's
        # half and it needs a WebView load to fire
        findings = dex_rules(methods=[
            (INTENT, "getStringExtra"),
            (ACTIVITY, "startActivity")])
        self.assertEqual(by_rule(findings, "AH204"), [])
        self.assertEqual(by_rule(findings, "AH202"), [])

    def test_wrong_owners_quiet(self):
        self.assertEqual(by_rule(dex_rules(methods=[
            ("Lcom/example/Bundle;", "getParcelableExtra"),
            (ACTIVITY, "startActivity")]), "AH204"), [])
        self.assertEqual(by_rule(dex_rules(methods=[
            (INTENT, "getParcelableExtra"),
            ("Lcom/example/Nav;", "startActivity")]), "AH204"), [])

    def test_subclass_launch_resolves(self):
        hits = by_rule(dex_rules(
            methods=[(INTENT, "getParcelableExtra"),
                     ("Lcom/example/Main;", "startActivity")],
            classes=[("Lcom/example/Main;", ACTIVITY, [])]),
            "AH204")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("via com.example.Main.startActivity",
                      hits[0].evidence)

    def test_split_dex_no_pairing(self):
        findings = two_dex(
            {"methods": [(INTENT, "getParcelableExtra")]},
            {"methods": [(ACTIVITY, "startActivity")]})
        self.assertEqual(by_rule(findings, "AH204"), [])


class PlaintextPrefsTest(unittest.TestCase):
    def test_typed_plus_putstring_medium(self):
        hits = by_rule(dex_rules(methods=[
            (EDIT, "getText"), (EDITOR, "putString")]), "AH205")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("putString", hits[0].evidence)

    def test_encrypted_prefs_downgrades_to_low(self):
        hits = by_rule(dex_rules(methods=[
            (EDIT, "getText"), (EDITOR, "putString"),
            ("Landroidx/security/crypto/"
             "EncryptedSharedPreferences;", "create")]), "AH205")
        self.assertEqual([h.severity for h in hits], ["low"])
        self.assertIn("EncryptedSharedPreferences",
                      hits[0].evidence)

    def test_masterkey_downgrades_to_low(self):
        hits = by_rule(dex_rules(methods=[
            (EDIT, "getText"), (EDITOR, "putString"),
            ("Landroidx/security/crypto/MasterKey$Builder;",
             "<init>")]), "AH205")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_either_half_alone_quiet(self):
        self.assertEqual(by_rule(dex_rules(methods=[
            (EDIT, "getText")]), "AH205"), [])
        self.assertEqual(by_rule(dex_rules(methods=[
            (EDITOR, "putString")]), "AH205"), [])

    def test_textview_gettext_is_not_input(self):
        self.assertEqual(by_rule(dex_rules(methods=[
            ("Landroid/widget/TextView;", "getText"),
            (EDITOR, "putString")]), "AH205"), [])

    def test_split_dex_no_pairing(self):
        findings = two_dex(
            {"methods": [(EDIT, "getText")]},
            {"methods": [(EDITOR, "putString")]})
        self.assertEqual(by_rule(findings, "AH205"), [])


class DownloadManagerTest(unittest.TestCase):
    def test_enqueue_plus_header_medium(self):
        hits = by_rule(dex_rules(methods=[
            (DL, "enqueue"), (DL_REQ, "addRequestHeader")]),
            "AH206")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("addRequestHeader", hits[0].detail)

    def test_enqueue_plus_public_dir_medium(self):
        hits = by_rule(dex_rules(methods=[
            (DL, "enqueue"),
            (DL_REQ, "setDestinationInExternalPublicDir")]),
            "AH206")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("public external", hits[0].detail)

    def test_enqueue_alone_low(self):
        hits = by_rule(dex_rules(methods=[
            (DL, "enqueue")]), "AH206")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_request_half_alone_quiet(self):
        self.assertEqual(by_rule(dex_rules(methods=[
            (DL_REQ, "addRequestHeader"),
            (DL_REQ, "setDestinationInExternalPublicDir")]),
            "AH206"), [])

    def test_wrong_owner_quiet(self):
        self.assertEqual(by_rule(dex_rules(methods=[
            ("Lcom/example/Downloader;", "enqueue"),
            (DL_REQ, "addRequestHeader")]), "AH206"), [])

    def test_split_dex_stays_low(self):
        findings = two_dex(
            {"methods": [(DL, "enqueue")]},
            {"methods": [(DL_REQ, "addRequestHeader")]})
        hits = by_rule(findings, "AH206")
        self.assertEqual([h.severity for h in hits], ["low"])


class BiometricCryptoTest(unittest.TestCase):
    def test_authenticate_no_crypto_medium(self):
        hits = by_rule(dex_rules(methods=[
            (BIO, "authenticate")]), "AH207")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("no CryptoObject", hits[0].detail)

    def test_platform_prompt_medium(self):
        hits = by_rule(dex_rules(methods=[
            ("Landroid/hardware/biometrics/BiometricPrompt;",
             "authenticate")]), "AH207")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_crypto_object_same_dex_quiet(self):
        self.assertEqual(by_rule(dex_rules(methods=[
            (BIO, "authenticate"), (BIO_CRYPTO, "<init>")]),
            "AH207"), [])

    def test_platform_crypto_object_quiet(self):
        self.assertEqual(by_rule(dex_rules(methods=[
            ("Landroid/hardware/biometrics/BiometricPrompt;",
             "authenticate"),
            ("Landroid/hardware/biometrics/"
             "BiometricPrompt$CryptoObject;", "<init>")]),
            "AH207"), [])

    def test_can_authenticate_and_wrong_owner_quiet(self):
        self.assertEqual(by_rule(dex_rules(methods=[
            ("Landroidx/biometric/BiometricManager;",
             "canAuthenticate"),
            ("Lcom/example/Login;", "authenticate")]),
            "AH207"), [])

    def test_crypto_in_other_dex_still_fires(self):
        # absence-based rule: pairing is per-dex, and the
        # finding detail owns up to the other-dex possibility
        findings = two_dex(
            {"methods": [(BIO, "authenticate")]},
            {"methods": [(BIO_CRYPTO, "<init>")]})
        hits = by_rule(findings, "AH207")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("another dex", hits[0].detail)


class DynamicCoverageTest(unittest.TestCase):
    def test_new_rules_hook_from_real_evidence(self):
        findings = dex_rules(methods=[
            (INTENT, "getParcelableExtra"),
            (ACTIVITY, "startActivity"),
            (EDIT, "getText"), (EDITOR, "putString"),
            (DL, "enqueue"), (DL_REQ, "addRequestHeader"),
            (BIO, "authenticate")])
        self.assertEqual(
            sorted(f.rule_id for f in findings),
            ["AH204", "AH205", "AH206", "AH207"])
        targets, unhooked = select_hooks(result_with(*findings))
        self.assertEqual(unhooked, [])
        hooked = {(t.rule_id, t.method) for t in targets}
        for pair in (("AH204", "getParcelableExtra"),
                     ("AH204", "startActivity"),
                     ("AH205", "putString"),
                     ("AH206", "enqueue"),
                     ("AH206", "addRequestHeader"),
                     ("AH207", "authenticate")):
            self.assertIn(pair, hooked)

    def test_new_rules_logcat_signals(self):
        findings = dex_rules(methods=[
            (DL, "enqueue"), (DL_REQ, "addRequestHeader"),
            (BIO, "authenticate")])
        report = correlate_logcat(result_with(*findings), [
            "12-24 10:00:00.000  1234  1234 D App: "
            "DownloadManager enqueue id=42",
            "12-24 10:00:01.000  1234  1234 D BiometricPrompt: "
            "onAuthenticationSucceeded",
        ])
        self.assertEqual(sorted(report["observed"]),
                         ["AH206", "AH207"])


if __name__ == "__main__":
    unittest.main()
