"""DEX API-reference scan (AH090-AH096).

The fixtures are real dex files built by dex_builder, so these test
the actual id-table parsing — including the false-positive controls
that are the whole point of parsing instead of grepping: a string
that says "exec" is not Runtime.exec, and an app class named
Runtime is not java.lang.Runtime.
"""

import struct
import sys
import tempfile
import unittest
import warnings
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from apkhawk import scan_path  # noqa: E402
from apkhawk.dex import DexError, dex_findings, parse_dex  # noqa: E402
from axml_builder import build_axml  # noqa: E402
from dex_builder import build_dex  # noqa: E402

CLEAN_MANIFEST = (
    "manifest",
    {"package": "com.example.clean", "versionCode": 1,
     "versionName": "1.0"},
    [
        ("uses-sdk", {"minSdkVersion": 26, "targetSdkVersion": 34}, []),
        ("application",
         {"label": "Clean", "allowBackup": False,
          "networkSecurityConfig": "@7f0d0001"},
         [("activity", {"name": ".MainActivity", "exported": True}, [])]),
    ],
)


def rules(findings):
    return {f.rule_id: f for f in findings}


def scan_apk(entries, **kwargs):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "app.apk"
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with zipfile.ZipFile(path, "w") as zf:
                zf.writestr("AndroidManifest.xml",
                            build_axml(CLEAN_MANIFEST))
                for name, blob in entries:
                    zf.writestr(name, blob)
        return scan_path(path, **kwargs)


class ParseDexTest(unittest.TestCase):
    def test_refs_extracted(self):
        blob = build_dex(
            methods=[("Ljava/lang/Runtime;", "exec"),
                     ("Lcom/example/App;", "run")],
            fields=[("Lorg/apache/http/conn/ssl/SSLSocketFactory;",
                     "ALLOW_ALL_HOSTNAME_VERIFIER")],
            types=["Landroid/webkit/WebView;"],
            strings=["hello"],
            classes=[("Lcom/example/MyTrustManager;",
                      "Ljava/lang/Object;",
                      ["Ljavax/net/ssl/X509TrustManager;"])])
        refs = parse_dex(blob)
        self.assertIn(("Ljava/lang/Runtime;", "exec"), refs.methods)
        self.assertIn(
            ("Lorg/apache/http/conn/ssl/SSLSocketFactory;",
             "ALLOW_ALL_HOSTNAME_VERIFIER"), refs.fields)
        # only rule-interesting type descriptors are retained now;
        # the total still shows up in type_count
        self.assertGreaterEqual(refs.type_count, 3)
        self.assertEqual(
            refs.implements["Lcom/example/MyTrustManager;"],
            {"Ljavax/net/ssl/X509TrustManager;"})

    def test_bad_magic_and_truncation(self):
        with self.assertRaises(DexError):
            parse_dex(b"not a dex at all" + b"\x00" * 200)
        blob = build_dex(methods=[("Ljava/lang/Runtime;", "exec")])
        with self.assertRaises(DexError):
            parse_dex(blob[:60])           # short header
        with self.assertRaises(DexError):
            parse_dex(blob[:-10])          # header file_size lies

    def test_crafted_huge_table_rejected_not_allocated(self):
        blob = bytearray(build_dex())
        # string_ids_size = 0xFFFFFFFF: bounds check must reject it
        struct.pack_into("<I", blob, 56, 0xFFFFFFFF)
        with self.assertRaises(DexError):
            parse_dex(bytes(blob))

    def test_string_offset_out_of_bounds(self):
        blob = bytearray(build_dex(strings=["x"]))
        struct.pack_into("<I", blob, 112, 0xFFFFFFF0)  # first string_id
        with self.assertRaises(DexError):
            parse_dex(bytes(blob))


class DexRulesTest(unittest.TestCase):
    def findings(self, **kwargs):
        return rules(dex_findings({"classes.dex": parse_dex(
            build_dex(**kwargs))}))

    def test_exec_fires(self):
        found = self.findings(
            methods=[("Ljava/lang/Runtime;", "exec")])
        self.assertEqual(found["AH090"].severity, "medium")
        self.assertIn("java.lang.Runtime.exec", found["AH090"].evidence)
        self.assertIn("classes.dex", found["AH090"].evidence)

    def test_string_mention_is_not_a_reference(self):
        # Grepping would fire on all of these; parsing must not.
        found = self.findings(strings=[
            "exec", "Ljava/lang/Runtime;", "Runtime.exec",
            "addJavascriptInterface", "DexClassLoader"])
        self.assertEqual(found, {})

    def test_same_name_wrong_owner_is_not_a_reference(self):
        found = self.findings(methods=[
            ("Lcom/example/Runtime;", "exec"),
            ("Lcom/example/WebView;", "addJavascriptInterface"),
            ("Lcom/example/SslErrorHandler;", "proceed"),
        ])
        self.assertEqual(found, {})

    def test_dynamic_loading(self):
        found = self.findings(methods=[
            ("Ldalvik/system/DexClassLoader;", "<init>")])
        self.assertEqual(found["AH091"].severity, "medium")
        found = self.findings(methods=[
            ("Ldalvik/system/PathClassLoader;", "<init>")])
        self.assertEqual(found["AH091"].severity, "low")

    def test_webview_bridge_severity_follows_js(self):
        bridge = [("Landroid/webkit/WebView;", "addJavascriptInterface")]
        found = self.findings(methods=bridge)
        self.assertEqual(found["AH092"].severity, "low")
        found = self.findings(methods=bridge + [
            ("Landroid/webkit/WebSettings;", "setJavaScriptEnabled")])
        self.assertEqual(found["AH092"].severity, "medium")

    def test_javascript_enabled_alone_is_clean(self):
        found = self.findings(methods=[
            ("Landroid/webkit/WebSettings;", "setJavaScriptEnabled")])
        self.assertNotIn("AH092", found)

    def test_webview_file_url_access(self):
        found = self.findings(methods=[
            ("Landroid/webkit/WebSettings;",
             "setAllowUniversalAccessFromFileURLs")])
        self.assertEqual(found["AH092"].severity, "medium")

    def test_weak_cipher_needs_getinstance_in_same_dex(self):
        cipher = [("Ljavax/crypto/Cipher;", "getInstance")]
        found = self.findings(methods=cipher, strings=["DES"])
        self.assertEqual(found["AH093"].severity, "medium")
        # string alone, no Cipher reference: not evidence
        self.assertNotIn("AH093", self.findings(strings=["DES"]))
        # Cipher alone, no weak string: fine
        self.assertNotIn("AH093", self.findings(
            methods=cipher, strings=["AES/GCM/NoPadding"]))

    def test_ecb_and_bare_aes_but_not_rsa_ecb(self):
        cipher = [("Ljavax/crypto/Cipher;", "getInstance")]
        for algo in ("AES/ECB/PKCS5Padding", "AES", "RC4",
                     "DESede/CBC/PKCS5Padding"):
            found = self.findings(methods=cipher, strings=[algo])
            self.assertIn("AH093", found, algo)
        # RSA/ECB/PKCS1Padding is the standard RSA name, not weak ECB
        found = self.findings(
            methods=cipher, strings=["RSA/ECB/PKCS1Padding"])
        self.assertNotIn("AH093", found)

    def test_weak_digest_is_low(self):
        found = self.findings(
            methods=[("Ljava/security/MessageDigest;", "getInstance")],
            strings=["MD5"])
        self.assertEqual(found["AH093"].severity, "low")
        # MD5 string next to Cipher (not MessageDigest) is not AH093
        found = self.findings(
            methods=[("Ljavax/crypto/Cipher;", "getInstance")],
            strings=["MD5"])
        self.assertNotIn("AH093", found)

    def test_tls_proceed_and_allow_all_are_high(self):
        found = self.findings(methods=[
            ("Landroid/webkit/SslErrorHandler;", "proceed")])
        self.assertEqual(found["AH094"].severity, "high")
        found = self.findings(fields=[
            ("Lorg/apache/http/conn/ssl/SSLSocketFactory;",
             "ALLOW_ALL_HOSTNAME_VERIFIER")])
        self.assertEqual(found["AH094"].severity, "high")

    def test_custom_trustmanager_impl_is_low_type_ref_is_clean(self):
        # Implementing it in this dex: low, go read it.
        found = self.findings(classes=[
            ("Lcom/example/MyTrustManager;", "Ljava/lang/Object;",
             ["Ljavax/net/ssl/X509TrustManager;"])])
        self.assertEqual(found["AH094"].severity, "low")
        self.assertIn("MyTrustManager", found["AH094"].evidence)
        # Merely referencing the type (every OkHttp app does, via
        # proto tables) must not fire.
        found = self.findings(types=[
            "Ljavax/net/ssl/X509TrustManager;",
            "Ljavax/net/ssl/HostnameVerifier;"])
        self.assertNotIn("AH094", found)

    def test_okhttp_hostname_verifier_impl_is_clean(self):
        # OkHttp ships this in every app that uses it; flagging it
        # made AH094 fire on real-world APKs for no reason.
        found = self.findings(classes=[
            ("Lokhttp3/internal/tls/OkHostnameVerifier;",
             "Ljava/lang/Object;",
             ["Ljavax/net/ssl/HostnameVerifier;"])])
        self.assertNotIn("AH094", found)

    def test_device_ids_and_deserialization(self):
        found = self.findings(methods=[
            ("Landroid/telephony/TelephonyManager;", "getImei"),
            ("Ljava/io/ObjectInputStream;", "readObject")])
        self.assertEqual(found["AH095"].severity, "medium")
        self.assertIn("getImei", found["AH095"].evidence)
        self.assertEqual(found["AH096"].severity, "medium")

    def test_one_finding_per_rule_across_dex_files(self):
        per_file = {
            "classes.dex": parse_dex(build_dex(methods=[
                ("Ljava/lang/Runtime;", "exec")])),
            "classes2.dex": parse_dex(build_dex(methods=[
                ("Ljava/lang/ProcessBuilder;", "start")])),
        }
        found = [f for f in dex_findings(per_file)
                 if f.rule_id == "AH090"]
        self.assertEqual(len(found), 1)
        self.assertIn("classes.dex", found[0].evidence)
        self.assertIn("classes2.dex", found[0].evidence)


class DexScanIntegrationTest(unittest.TestCase):
    def test_apk_scan_includes_dex_findings_and_metadata(self):
        result = scan_apk([("classes.dex", build_dex(methods=[
            ("Ljava/lang/Runtime;", "exec")]))])
        found = rules(result.findings)
        self.assertIn("AH090", found)
        self.assertEqual(result.metadata["dex_api"]["parsed"],
                         ["classes.dex"])
        self.assertGreaterEqual(
            result.metadata["dex_api"]["method_refs"], 1)

    def test_assets_payload_dex_is_scanned(self):
        result = scan_apk([
            ("classes.dex", build_dex()),
            ("assets/payload.dex", build_dex(methods=[
                ("Ldalvik/system/DexClassLoader;", "<init>")])),
        ])
        self.assertIn("AH091", rules(result.findings))

    def test_duplicate_dex_copies_both_scanned_once_reported(self):
        dirty = build_dex(methods=[("Ljava/lang/Runtime;", "exec")])
        result = scan_apk([("classes.dex", dirty),
                           ("classes.dex", build_dex())])
        hits = [f for f in result.findings if f.rule_id == "AH090"]
        self.assertEqual(len(hits), 1)

    def test_corrupt_dex_is_ah080_not_silence(self):
        blob = bytearray(build_dex())
        struct.pack_into("<I", blob, 56, 0xFFFFFFFF)
        result = scan_apk([("classes.dex", bytes(blob))])
        hits = [f for f in result.findings
                if f.rule_id == "AH080" and "dex" in f.title]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].severity, "medium")

    def test_non_dex_entry_is_ah080_info(self):
        result = scan_apk([("classes.dex", b"packed payload, honest")])
        hits = [f for f in result.findings
                if f.rule_id == "AH080" and "not a dex" in f.title]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].severity, "info")

    def test_no_dex_flag_skips_scan(self):
        result = scan_apk(
            [("classes.dex", build_dex(methods=[
                ("Ljava/lang/Runtime;", "exec")]))],
            scan_dex=False)
        self.assertNotIn("AH090", rules(result.findings))
        self.assertNotIn("dex_api", result.metadata)

    def test_clean_dex_no_dex_findings(self):
        result = scan_apk([("classes.dex", build_dex(
            methods=[("Landroid/app/Activity;", "onCreate")],
            strings=["AES/GCM/NoPadding", "SHA-256"]))])
        dex_rules = [f for f in result.findings
                     if f.rule_id in {f"AH09{i}" for i in range(7)}]
        self.assertEqual(dex_rules, [])


if __name__ == "__main__":
    unittest.main()
