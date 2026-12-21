"""Round-8 regressions.

Dex interface-list blowup, lying string length prefixes, weak
crypto beyond Cipher/MessageDigest, UTF-16 DOCTYPE entity bomb,
duplicate permission definitions, cleartext vs NSC precedence,
generic-secret names/symbol values, zip-in-zip-in-zip, fake
signing (v4-only, garbage cert/RSA, duplicate pairs), missing
referenced NSC, loopback cleartext, bare-host TLDs, JWT chunk
straddle, UTF-16 secret in CJK text, diff duplicate components.
"""

import base64
import io
import json
import struct
import sys
import tempfile
import time
import unittest
import warnings
import zipfile
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from apkhawk import scan_path  # noqa: E402
from apkhawk.axml import AxmlError, parse_plain_xml, parse_xml_bytes  # noqa: E402
from apkhawk.checks import run_manifest_checks  # noqa: E402
from apkhawk.dex import DexError, dex_findings, parse_dex  # noqa: E402
from apkhawk.diff import diff_results  # noqa: E402
from apkhawk.manifest import manifest_from_tree  # noqa: E402
from apkhawk.models import Component, Manifest, ScanResult  # noqa: E402
from apkhawk.report import to_html  # noqa: E402
from axml_builder import build_axml  # noqa: E402
from dex_builder import build_dex  # noqa: E402

ANDROID = "http://schemas.android.com/apk/res/android"
CLEAN_MANIFEST = build_axml(("manifest", {"package": "com.example.x"}, [
    ("uses-sdk", {"minSdkVersion": 34, "targetSdkVersion": 34}, []),
    ("application", {"allowBackup": False}, []),
]))


def make_apk(tmp, entries, manifest=CLEAN_MANIFEST):
    path = Path(tmp) / "app.apk"
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        with zipfile.ZipFile(path, "w") as zf:
            zf.writestr("AndroidManifest.xml", manifest)
            for name, blob in entries:
                zf.writestr(name, blob)
    return path


def scan_entries(entries, manifest=CLEAN_MANIFEST, **kwargs):
    with tempfile.TemporaryDirectory() as tmp:
        return scan_path(make_apk(tmp, entries, manifest), **kwargs)


def by_rule(result, rule):
    return [f for f in result.findings if f.rule_id == rule]


def manifest_xml(body="", perms="", app_attrs=""):
    return (f'<manifest xmlns:android="{ANDROID}" package="com.example.x">'
            f'<uses-sdk android:minSdkVersion="26" '
            f'android:targetSdkVersion="34"/>{perms}'
            f'<application android:allowBackup="false" {app_attrs}>'
            f'{body}</application></manifest>')


def findings_for(xml):
    m = manifest_from_tree(parse_xml_bytes(xml.encode()))
    return run_manifest_checks(m)


def dex_rules(blob):
    return dex_findings({"classes.dex": parse_dex(blob)})


class DexHardeningTest(unittest.TestCase):
    def test_shared_huge_interface_list_is_not_a_blowup(self):
        # 2000 classes all pointing at one 400k-entry interface
        # list in a <1MB dex used to walk 800M entries.
        blob = bytearray(build_dex(classes=[
            (f"Lcom/x/C{i};", "Ljava/lang/Object;", [])
            for i in range(2000)]))
        fields = struct.unpack_from("<20I", blob, 32)
        class_defs_size, class_defs_off = fields[16], fields[17]
        iface_off = len(blob)
        blob += struct.pack("<I", 400_000) + b"\x00\x00" * 400_000
        for i in range(class_defs_size):
            struct.pack_into("<I", blob, class_defs_off + 32 * i + 12,
                             iface_off)
        struct.pack_into("<I", blob, 32, len(blob))
        struct.pack_into("<I", blob, 8,
                         zlib.adler32(bytes(blob[12:])) & 0xFFFFFFFF)
        start = time.time()
        with self.assertRaises(DexError):
            parse_dex(bytes(blob))
        self.assertLess(time.time() - start, 5)

    def test_inflated_string_length_prefix_does_not_hide_name(self):
        # "exec" with a utf16_len prefix claiming 4097 chars used
        # to decode as "" (over the name cap) and AH090 vanished.
        blob = bytearray(build_dex(
            methods=[("Ljava/lang/Runtime;", "exec")]))
        at = blob.index(b"\x04exec\x00")
        # Splice in a 2-byte uleb128 (4097) in place of the
        # 1-byte prefix, shifting the tail by one byte; fix the
        # string_ids offsets that point past the splice and the
        # header file_size. (No interface lists in this dex, so
        # string data is the only thing back there.)
        blob = blob[:at] + b"\x81\x20" + blob[at + 1:]
        fields = struct.unpack_from("<20I", blob, 32)
        string_ids_size, string_ids_off = fields[6], fields[7]
        for i in range(string_ids_size):
            off = struct.unpack_from(
                "<I", blob, string_ids_off + 4 * i)[0]
            if off > at:
                struct.pack_into("<I", blob, string_ids_off + 4 * i,
                                 off + 1)
        struct.pack_into("<I", blob, 32, len(blob))
        struct.pack_into("<I", blob, 8,
                         zlib.adler32(bytes(blob[12:])) & 0xFFFFFFFF)
        self.assertIn("AH090",
                      {f.rule_id for f in dex_rules(bytes(blob))})

    def test_weak_crypto_beyond_cipher_and_digest(self):
        cases = [
            ("Ljava/security/MessageDigest;", "SHA"),
            ("Ljava/security/MessageDigest;", "MD2"),
            ("Ljavax/crypto/Mac;", "HmacMD5"),
            ("Ljavax/crypto/Mac;", "HmacSHA1"),
            ("Ljavax/crypto/SecretKeyFactory;", "PBEWithMD5AndDES"),
            ("Ljavax/crypto/KeyGenerator;", "DES"),
            ("Ljavax/crypto/Cipher;", "Blowfish"),
        ]
        for owner, algo in cases:
            with self.subTest(owner=owner, algo=algo):
                findings = dex_rules(build_dex(
                    methods=[(owner, "getInstance")], strings=[algo]))
                self.assertIn("AH093", {f.rule_id for f in findings})

    def test_keygenerator_aes_is_not_weak(self):
        findings = dex_rules(build_dex(
            methods=[("Ljavax/crypto/KeyGenerator;", "getInstance")],
            strings=["AES"]))
        self.assertNotIn("AH093", {f.rule_id for f in findings})

    def test_pbkdf2_is_not_flagged_as_pbe(self):
        findings = dex_rules(build_dex(
            methods=[("Ljavax/crypto/SecretKeyFactory;",
                      "getInstance")],
            strings=["PBKDF2WithHmacSHA1"]))
        self.assertNotIn("AH093", {f.rule_id for f in findings})

    def test_base_dex_class_loader_and_native_load(self):
        findings = dex_rules(build_dex(methods=[
            ("Ldalvik/system/BaseDexClassLoader;", "<init>")]))
        self.assertIn("AH091", {f.rule_id for f in findings})
        findings = dex_rules(build_dex(methods=[
            ("Ljava/lang/System;", "load")]))
        ah091 = [f for f in findings if f.rule_id == "AH091"]
        self.assertTrue(ah091 and ah091[0].severity == "low")

    def test_webview_allow_file_access_is_low(self):
        findings = dex_rules(build_dex(methods=[
            ("Landroid/webkit/WebSettings;", "setAllowFileAccess")]))
        ah092 = [f for f in findings if f.rule_id == "AH092"]
        self.assertTrue(ah092 and ah092[0].severity == "low")

    def test_device_id_icc_and_voicemail(self):
        findings = dex_rules(build_dex(methods=[
            ("Landroid/telephony/SubscriptionInfo;", "getIccId")]))
        self.assertIn("AH095", {f.rule_id for f in findings})


class AxmlTest(unittest.TestCase):
    def test_utf16_doctype_entity_bomb_refused(self):
        xml = ('<?xml version="1.0" encoding="UTF-16"?>'
               '<!DOCTYPE manifest [<!ENTITY a "xxxxxxxxxx">'
               '<!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">]>'
               '<manifest package="com.x"><application '
               f'xmlns:android="{ANDROID}" android:label="&b;"/>'
               '</manifest>')
        with self.assertRaises(AxmlError):
            parse_plain_xml(xml.encode("utf-16"))

    def test_doctype_in_comment_is_not_a_doctype(self):
        root = parse_plain_xml(
            b'<manifest package="com.x">'
            b'<!-- <!DOCTYPE foo> is not used here -->'
            b'<application/></manifest>')
        self.assertEqual(root.name, "manifest")

    def test_second_string_pool_refused(self):
        # build_axml emits one pool; splice a second copy of the
        # pool chunk after it.
        blob = build_axml(("manifest", {"package": "com.x"}, [
            ("application", {"allowBackup": False}, [])]))
        pool_type, header_size, chunk_size = struct.unpack_from(
            "<HHI", blob, 8)
        self.assertEqual(pool_type, 0x0001)
        pool = blob[8:8 + chunk_size]
        doubled = blob[:8 + chunk_size] + pool + blob[8 + chunk_size:]
        doubled = bytearray(doubled)
        struct.pack_into("<I", doubled, 4, len(doubled))
        with self.assertRaises(AxmlError):
            parse_xml_bytes(bytes(doubled))


class ManifestChecksTest(unittest.TestCase):
    def test_duplicate_permission_definition_weakest_wins(self):
        xml = manifest_xml(
            body='<service android:name=".S" android:exported="true" '
                 'android:permission="com.x.GUARD"/>')
        xml = xml.replace(
            "<application",
            '<permission android:name="com.x.GUARD" '
            'android:protectionLevel="normal"/>'
            '<permission android:name="com.x.GUARD" '
            'android:protectionLevel="signature"/><application')
        ids = {f.rule_id for f in findings_for(xml)}
        self.assertIn("AH032", ids)

    def test_missing_dangerous_permissions_counted(self):
        perms = "".join(
            f'<uses-permission android:name="android.permission.{p}"/>'
            for p in ("ACCESS_COARSE_LOCATION", "READ_PHONE_STATE",
                      "READ_CALENDAR", "WRITE_CONTACTS",
                      "READ_MEDIA_VIDEO", "BLUETOOTH_CONNECT"))
        findings = findings_for(manifest_xml(perms=perms))
        self.assertIn("AH021", {f.rule_id for f in findings})

    def test_cleartext_attribute_with_nsc_is_low_not_high(self):
        xml = manifest_xml(app_attrs=(
            'android:usesCleartextTraffic="true" '
            'android:networkSecurityConfig="@xml/nsc"'))
        ah004 = [f for f in findings_for(xml) if f.rule_id == "AH004"]
        self.assertTrue(ah004 and ah004[0].severity == "low")

    def test_full_backup_content_false_is_not_flagged(self):
        xml = manifest_xml().replace(
            'android:allowBackup="false"',
            'android:allowBackup="true" '
            'android:fullBackupContent="false"')
        self.assertNotIn("AH003",
                         {f.rule_id for f in findings_for(xml)})


class SecretScanTest(unittest.TestCase):
    def test_generic_secret_names_and_symbol_values(self):
        for content in (
                'auth_token = "aB3xY9kLmN2pQrStUv"',
                'token = "aB3xY9kLmN2pQrStUv"',
                'private_key = "aB3xY9kLmN2pQrStUv"',
                'password = "Tr0ub4dor&3xK9!mQ"',
                'api_key = "aB3xY9kL-mN2p_QrStUv.Wx"'):
            with self.subTest(content=content):
                result = scan_entries(
                    [("assets/c.txt", content.encode())])
                self.assertTrue(by_rule(result, "AH055"))

    def test_generic_secret_non_secrets_stay_out(self):
        for content in (
                'api_key = "https://api.example.com/v1"',
                'secret = "com.example.SomeClassName"',
                'password = "Enter your password"'):
            with self.subTest(content=content):
                result = scan_entries(
                    [("assets/c.txt", content.encode())])
                self.assertFalse(by_rule(result, "AH055"))

    def test_zip_in_zip_in_zip_secret_found(self):
        secret = b"sk_live_" + b"aB3xY9kLmN2pQrStUvWx"
        blob = secret
        for name in ("a.txt", "inner.zip", "mid.zip"):
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as zf:
                zf.writestr(name, blob)
            blob = buf.getvalue()
        result = scan_entries([("assets/outer.zip", blob)])
        self.assertTrue(by_rule(result, "AH057"))

    def test_too_deeply_nested_zip_is_reported_not_silent(self):
        blob = b"hello"
        for name in ("a.txt", "1.zip", "2.zip", "3.zip", "4.zip"):
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as zf:
                zf.writestr(name, blob)
            blob = buf.getvalue()
        result = scan_entries([("assets/outer.zip", blob)])
        self.assertTrue([f for f in by_rule(result, "AH080")
                         if "unreadable" in f.title])

    def test_long_jwt_straddling_chunk_boundary(self):
        header = base64.urlsafe_b64encode(
            json.dumps({"alg": "HS256"}).encode()).rstrip(b"=")
        payload = base64.urlsafe_b64encode(json.dumps(
            {"sub": "1", "pad": "A" * 9000}).encode()).rstrip(b"=")
        jwt = header + b"." + payload + b"." + b"s" * 43
        pad = 1024 * 1024 - 10000
        result = scan_entries(
            [("assets/a.txt", b"x" * pad + b" " + jwt + b" ")])
        self.assertTrue(by_rule(result, "AH058"))

    def test_utf16_secret_in_cjk_text(self):
        text = ("这是一个中文配置文件包含很多中文内容用于测试。" * 200
                + ' api_key = "aB3xY9kLmN2pQrStUvWx" '
                + "中文内容继续填充。" * 200)
        for encoding in ("utf-16-le", "utf-16-be"):
            with self.subTest(encoding=encoding):
                result = scan_entries(
                    [("assets/a.txt", text.encode(encoding))])
                self.assertTrue(by_rule(result, "AH055"))


def _der_seq(payload):
    if len(payload) < 128:
        return b"\x30" + bytes([len(payload)]) + payload
    return b"\x30\x81" + bytes([len(payload)]) + payload


def _len_prefixed(blob):
    return struct.pack("<I", len(blob)) + blob


def _signer_value(cert):
    certs = _len_prefixed(cert)
    signed = _len_prefixed(b"") + _len_prefixed(certs) \
        + _len_prefixed(b"")
    signer = _len_prefixed(signed) + _len_prefixed(b"") \
        + _len_prefixed(b"")
    return _len_prefixed(signer)


def _with_sigblock(pairs, entries=()):
    with tempfile.TemporaryDirectory() as tmp:
        path = make_apk(Path(tmp), list(entries))
        data = path.read_bytes()
        eocd = data.rfind(b"PK\x05\x06")
        _cd_size, cd_off = struct.unpack_from("<II", data, eocd + 12)
        pair_blob = b"".join(
            struct.pack("<QI", 4 + len(v), pid) + v
            for pid, v in pairs)
        block_size = len(pair_blob) + 24
        block = (struct.pack("<Q", block_size) + pair_blob
                 + struct.pack("<Q", block_size)
                 + b"APK Sig Block 42")
        out = bytearray(data[:cd_off] + block + data[cd_off:])
        struct.pack_into("<I", out, eocd + len(block) + 16,
                         cd_off + len(block))
        path.write_bytes(bytes(out))
        return scan_path(path)


class SigningTest(unittest.TestCase):
    V2 = 0x7109871A
    V4 = 0x42726577

    def test_v4_pair_alone_is_not_signing(self):
        result = _with_sigblock([(self.V4, b"junkjunk")])
        self.assertFalse(
            result.metadata["signing"]["v2_or_newer_block"])
        self.assertTrue(by_rule(result, "AH062"))

    def test_garbage_cert_is_not_signing(self):
        for cert in (b"X", b"A" * 100):
            result = _with_sigblock(
                [(self.V2, _signer_value(cert))])
            self.assertFalse(
                result.metadata["signing"]["v2_or_newer_block"])
            self.assertTrue(by_rule(result, "AH062"))

    def test_duplicate_v2_pair_is_malformed(self):
        good = _signer_value(_der_seq(_der_seq(b"cert")))
        result = _with_sigblock(
            [(self.V2, good), (self.V2, b"junk")])
        self.assertFalse(
            result.metadata["signing"]["v2_or_newer_block"])
        self.assertIn("v2",
                      result.metadata["signing"]["malformed_schemes"])

    def test_garbage_rsa_is_not_v1_signing(self):
        result = scan_entries([
            ("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\n\r\n"),
            ("META-INF/CERT.SF", b"Signature-Version: 1.0\r\n\r\n"),
            ("META-INF/CERT.RSA", b"not a pkcs7 at all, just text"),
        ])
        self.assertNotIn("AH061", {f.rule_id for f in result.findings})
        self.assertTrue(by_rule(result, "AH062"))

    def test_rsa_without_sf_is_not_v1_signing(self):
        oid = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02"
        result = scan_entries([
            ("META-INF/CERT.RSA", _der_seq(oid + b"cert")),
        ])
        self.assertNotIn("AH061", {f.rule_id for f in result.findings})
        self.assertTrue(by_rule(result, "AH062"))


class NetworkConfigTest(unittest.TestCase):
    def _manifest(self, ref="@xml/nsc"):
        return build_axml(("manifest", {"package": "com.example.x"}, [
            ("uses-sdk", {"minSdkVersion": 34,
                          "targetSdkVersion": 34}, []),
            ("application", {"allowBackup": False,
                             "networkSecurityConfig": ref}, []),
        ]))

    def test_referenced_nsc_missing_is_ah080(self):
        result = scan_entries([], manifest=self._manifest())
        self.assertTrue([f for f in by_rule(result, "AH080")
                         if "not found" in f.title])

    def test_loopback_cleartext_is_low_real_domain_still_high(self):
        nsc = (b"<network-security-config>"
               b'<domain-config cleartextTrafficPermitted="true">'
               b"<domain>localhost</domain></domain-config>"
               b"</network-security-config>")
        result = scan_entries([("res/xml/nsc.xml", nsc)],
                              manifest=self._manifest())
        ah070 = by_rule(result, "AH070")
        self.assertTrue(ah070 and ah070[0].severity == "low")

        nsc2 = (b"<network-security-config>"
                b'<domain-config cleartextTrafficPermitted="true">'
                b"<domain>localhost</domain></domain-config>"
                b'<domain-config cleartextTrafficPermitted="true">'
                b"<domain>api.example.com</domain></domain-config>"
                b"</network-security-config>")
        result = scan_entries([("res/xml/nsc.xml", nsc2)],
                              manifest=self._manifest())
        severities = {f.severity for f in by_rule(result, "AH070")}
        self.assertIn("high", severities)

    def test_android_platform_nsc_reference_ignored(self):
        result = scan_entries(
            [], manifest=self._manifest("@android:xml/nsc"))
        self.assertFalse(by_rule(result, "AH080"))


class EndpointTest(unittest.TestCase):
    def test_bare_host_more_tlds(self):
        result = scan_entries(
            [("assets/c.txt",
              b"api.example.tech:8443/v1 api.example.store:443 "
              b"api.example.edu:8443 api.example.gov:8443 "
              b"assets.example.net:8443/static")],
            include_endpoints=True)
        endpoints = {e["endpoint"] for e in result.endpoints}
        self.assertIn("api.example.tech:8443/v1", endpoints)
        self.assertIn("api.example.store:443", endpoints)
        self.assertIn("api.example.edu:8443", endpoints)
        self.assertIn("assets.example.net:8443/static", endpoints)

    def test_userinfo_url_normalized_for_dedupe(self):
        result = scan_entries(
            [("assets/c.txt",
              b"HTTP://user:Passw0rd@EXAMPLE.com:80/a?b=2&a=1 "
              b"http://user:Passw0rd@example.com/a?a=1&b=2")],
            include_endpoints=True)
        endpoints = [e["endpoint"] for e in result.endpoints]
        self.assertEqual(len(endpoints), 1)
        self.assertNotIn("Passw0rd", endpoints[0])


class DiffAndReportTest(unittest.TestCase):
    def test_diff_duplicate_components_not_overwritten(self):
        def res(comps):
            m = Manifest(package="com.x")
            m.components = comps
            return ScanResult(target="x", manifest=m)

        old = res([Component("service", ".S",
                             attrs={"exported": False}),
                   Component("service", ".S",
                             attrs={"exported": True})])
        new = res([Component("service", ".S",
                             attrs={"exported": False}),
                   Component("service", ".S",
                             attrs={"exported": False})])
        changed = diff_results(old, new)["components"]["changed"]
        self.assertEqual(len(changed), 1)
        self.assertEqual(len(changed[0]["before"]), 2)

    def test_html_report_strips_bidi(self):
        m = Manifest(package="com.x\u202egnp.exe")
        result = ScanResult(target="x.apk", manifest=m)
        self.assertNotIn("\u202e", to_html(result))


if __name__ == "__main__":
    unittest.main()
