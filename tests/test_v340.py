"""0.34.0: dex paired shapes AH200-AH203.

Predictable random (SHA1PRNG string + SecureRandom.getInstance
same dex medium, setSeed alone low), zip extraction (entry
source + file-write sink same dex medium, source alone low,
sink alone quiet), intent-fed WebView (both halves medium,
either alone quiet), call-state + recorder (paired medium,
call-state alone low, recording alone is AH153 only).
Split-dex halves never pair. Wrong owners stay quiet.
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


def two_dex(a, b):
    return dex_findings({
        "classes.dex": parse_dex(build_dex(**a)),
        "classes2.dex": parse_dex(build_dex(**b)),
    })


SR = "Ljava/security/SecureRandom;"
ZIP_IN = "Ljava/util/zip/ZipInputStream;"
FOS = "Ljava/io/FileOutputStream;"
WV = "Landroid/webkit/WebView;"
INTENT = "Landroid/content/Intent;"
TM = "Landroid/telephony/TelephonyManager;"
MR = "Landroid/media/MediaRecorder;"


class PredictableRandomTest(unittest.TestCase):
    def test_sha1prng_pairing_medium(self):
        hits = by_rule(dex_rules(
            methods=[(SR, "getInstance")],
            strings=["SHA1PRNG"]), "AH200")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("SHA1PRNG", hits[0].evidence)

    def test_sha1prng_no_ah093_double_fire(self):
        findings = dex_rules(
            methods=[(SR, "getInstance")], strings=["SHA1PRNG"])
        self.assertEqual(by_rule(findings, "AH093"), [])

    def test_set_seed_alone_low(self):
        hits = by_rule(dex_rules(methods=[(SR, "setSeed")]),
                       "AH200")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_sha1prng_string_alone_quiet(self):
        self.assertEqual(by_rule(dex_rules(
            strings=["SHA1PRNG"]), "AH200"), [])

    def test_plain_random_quiet(self):
        self.assertEqual(by_rule(dex_rules(methods=[
            ("Ljava/util/Random;", "setSeed"),
            ("Ljava/util/Random;", "nextInt"),
            (SR, "nextBytes"),
        ]), "AH200"), [])

    def test_split_dex_no_pairing(self):
        findings = two_dex(
            {"strings": ["SHA1PRNG"]},
            {"methods": [(SR, "getInstance")]})
        self.assertEqual(by_rule(findings, "AH200"), [])


class ZipExtractionTest(unittest.TestCase):
    def test_entry_plus_write_medium(self):
        hits = by_rule(dex_rules(methods=[
            (ZIP_IN, "getNextEntry"), (FOS, "<init>")]), "AH201")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("getNextEntry", hits[0].evidence)
        self.assertIn("FileOutputStream", hits[0].evidence)

    def test_entry_alone_low(self):
        hits = by_rule(dex_rules(
            methods=[(ZIP_IN, "getNextEntry")]), "AH201")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_write_alone_quiet(self):
        self.assertEqual(by_rule(dex_rules(methods=[
            (FOS, "<init>"),
            ("Ljava/nio/file/Files;", "copy"),
        ]), "AH201"), [])

    def test_zipfile_plus_files_write_medium(self):
        hits = by_rule(dex_rules(methods=[
            ("Ljava/util/zip/ZipFile;", "getInputStream"),
            ("Ljava/nio/file/Files;", "write"),
        ]), "AH201")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_split_dex_stays_low(self):
        hits = by_rule(two_dex(
            {"methods": [(ZIP_IN, "getNextEntry")]},
            {"methods": [(FOS, "<init>")]}), "AH201")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_wrong_owner_quiet(self):
        self.assertEqual(by_rule(dex_rules(methods=[
            ("Lcom/example/ZipInputStream;", "getNextEntry"),
            (FOS, "<init>"),
        ]), "AH201"), [])


class IntentWebViewTest(unittest.TestCase):
    def test_load_plus_extra_medium(self):
        hits = by_rule(dex_rules(methods=[
            (WV, "loadUrl"), (INTENT, "getStringExtra")]),
            "AH202")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("loadUrl", hits[0].evidence)
        self.assertIn("getStringExtra", hits[0].evidence)

    def test_load_alone_quiet(self):
        self.assertEqual(by_rule(dex_rules(
            methods=[(WV, "loadUrl")]), "AH202"), [])

    def test_intent_read_alone_quiet(self):
        self.assertEqual(by_rule(dex_rules(methods=[
            (INTENT, "getData"),
            ("Landroid/app/Activity;", "getIntent"),
        ]), "AH202"), [])

    def test_subclass_webview_resolves(self):
        hits = by_rule(dex_rules(
            methods=[("Lcom/example/MyWebView;", "loadUrl"),
                     (INTENT, "getDataString")],
            classes=[("Lcom/example/MyWebView;", WV, [])]),
            "AH202")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("via", hits[0].evidence)

    def test_split_dex_quiet(self):
        self.assertEqual(by_rule(two_dex(
            {"methods": [(WV, "loadUrl")]},
            {"methods": [(INTENT, "getStringExtra")]}),
            "AH202"), [])


class CallRecordingTest(unittest.TestCase):
    def test_listen_plus_record_medium(self):
        hits = by_rule(dex_rules(methods=[
            (TM, "listen"), (MR, "start")]), "AH203")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_listen_alone_low(self):
        hits = by_rule(dex_rules(
            methods=[(TM, "registerTelephonyCallback")]),
            "AH203")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_record_alone_no_ah203(self):
        findings = dex_rules(methods=[(MR, "start")])
        self.assertEqual(by_rule(findings, "AH203"), [])
        self.assertEqual(len(by_rule(findings, "AH153")), 1)

    def test_split_dex_stays_low(self):
        hits = by_rule(two_dex(
            {"methods": [(TM, "listen")]},
            {"methods": [(MR, "start")]}), "AH203")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_wrong_owner_listen_quiet(self):
        self.assertEqual(by_rule(dex_rules(methods=[
            ("Lcom/example/TelephonyManager;", "listen"),
            (MR, "start"),
        ]), "AH203"), [])


if __name__ == "__main__":
    unittest.main()
