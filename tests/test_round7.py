"""Round-7 regressions.

CDATA/dex-string blowups, subclass-owned dex refs, indirect TLS
impls, ALLOW_ALL on an app class, fake v2 signing block, unreferenced
network config, second <application> hiding the first, targetSdk
defaulting to minSdk, duplicate/maxSdk permissions, BIND service
without its action, baseline count/cross-package, SARIF/JSON
injection leftovers, nested zip by magic, uppercase .DEX.
"""

import io
import json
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
from apkhawk.axml import AxmlError, parse_binary_axml, parse_xml_bytes  # noqa: E402
from apkhawk.checks import run_manifest_checks  # noqa: E402
from apkhawk.dex import DexError, dex_findings, parse_dex  # noqa: E402
from apkhawk.diff import apply_baseline, fingerprint, load_baseline  # noqa: E402
from apkhawk.manifest import manifest_from_tree  # noqa: E402
from apkhawk.models import Finding, Manifest, ScanResult  # noqa: E402
from apkhawk.report import clean, to_json, to_sarif  # noqa: E402
from axml_builder import _chunk, build_axml  # noqa: E402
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


def manifest_findings(xml):
    m = manifest_from_tree(parse_xml_bytes(xml.encode()))
    return m, run_manifest_checks(m)


class AxmlHardeningTest(unittest.TestCase):
    def _pool(self, strings):
        offsets, blob = [], b""
        for s in strings:
            offsets.append(len(blob))
            enc = s.encode()

            def length(n):
                return bytes([n]) if n < 0x80 else \
                    bytes([0x80 | (n >> 8), n & 0xFF])
            blob += length(len(s)) + length(len(enc)) + enc + b"\x00"
        while len(blob) % 4:
            blob += b"\x00"
        header = struct.pack("<IIIII", len(strings), 0, 0x100,
                             28 + 4 * len(strings), 0)
        return _chunk(0x0001, 28, header
                      + b"".join(struct.pack("<I", o) for o in offsets)
                      + blob)

    def _start(self, idx):
        return _chunk(0x0102, 16, struct.pack(
            "<IIIIHHHHHH", 0, 0xFFFFFFFF, 0xFFFFFFFF, idx,
            20, 20, 0, 0xFFFF, 0xFFFF, 0xFFFF))

    def _end(self, idx):
        return _chunk(0x0103, 16,
                      struct.pack("<IIII", 0, 0xFFFFFFFF, 0xFFFFFFFF, idx))

    def test_cdata_referencing_one_long_string_is_capped(self):
        big = "A" * 60000
        cdata = _chunk(0x0104, 16, struct.pack("<III", 0, 0xFFFFFFFF, 2)
                       + struct.pack("<HBBI", 8, 0, 3, 2))
        chunks = (self._pool(["manifest", "application", big])
                  + self._start(0) + self._start(1)
                  + cdata * 5000 + self._end(1) + self._end(0))
        doc = struct.pack("<HHI", 3, 8, 8 + len(chunks)) + chunks
        self.assertLess(len(doc), 300_000)
        with self.assertRaises(AxmlError):
            parse_binary_axml(doc)

    def test_mismatched_and_second_root_rejected(self):
        chunks = (self._pool(["manifest", "application"])
                  + self._start(0) + self._end(1))
        doc = struct.pack("<HHI", 3, 8, 8 + len(chunks)) + chunks
        with self.assertRaises(AxmlError):
            parse_binary_axml(doc)
        chunks = (self._pool(["manifest"])
                  + self._start(0) + self._end(0)
                  + self._start(0) + self._end(0))
        doc = struct.pack("<HHI", 3, 8, 8 + len(chunks)) + chunks
        with self.assertRaises(AxmlError):
            parse_binary_axml(doc)

    def test_plain_xml_entity_expansion_refused(self):
        xml = (b'<?xml version="1.0"?><!DOCTYPE manifest '
               b'[<!ENTITY a "xxxxxxxxxx">]>'
               b'<manifest package="com.x"/>')
        with self.assertRaises(AxmlError):
            parse_xml_bytes(xml)

    def test_namespaced_fake_application_does_not_shadow(self):
        _m, findings = manifest_findings(
            f'<manifest xmlns:android="{ANDROID}" '
            'xmlns:evil="http://evil" package="com.x">'
            '<evil:application android:allowBackup="false"/>'
            '<application android:debuggable="true" '
            'android:allowBackup="false"/></manifest>')
        self.assertIn("AH001", {f.rule_id for f in findings})


class ManifestSemanticsTest(unittest.TestCase):
    def test_second_application_cannot_hide_first(self):
        m, findings = manifest_findings(
            f'<manifest xmlns:android="{ANDROID}" package="com.x">'
            '<application android:allowBackup="false"/>'
            '<application android:debuggable="true" '
            'android:allowBackup="false">'
            '<service android:name=".S" android:exported="true"/>'
            '</application></manifest>')
        ids = {f.rule_id for f in findings}
        self.assertIn("AH001", ids)
        self.assertIn("AH032", ids)
        self.assertEqual([c.name for c in m.components], [".S"])

    def test_guarded_first_application_does_not_cover_second(self):
        _m, findings = manifest_findings(
            f'<manifest xmlns:android="{ANDROID}" package="com.x">'
            '<permission android:name="com.x.GUARD" '
            'android:protectionLevel="signature"/>'
            '<application android:allowBackup="false" '
            'android:permission="com.x.GUARD">'
            '<service android:name=".Guarded" android:exported="true"/>'
            '</application>'
            '<application android:allowBackup="false">'
            '<service android:name=".Open" android:exported="true"/>'
            '</application></manifest>')
        hits = [f for f in findings if f.rule_id == "AH032"]
        self.assertEqual(len(hits), 1)
        self.assertIn(".Open", hits[0].title)

    def test_target_defaults_to_min(self):
        m, findings = manifest_findings(
            f'<manifest xmlns:android="{ANDROID}" package="com.x">'
            '<uses-sdk android:minSdkVersion="34"/>'
            '<application android:allowBackup="false">'
            '<service android:name=".S"><intent-filter>'
            '<action android:name="com.x.Y"/></intent-filter></service>'
            '<provider android:name=".P" android:authorities="com.x.p"/>'
            '</application></manifest>')
        self.assertEqual(m.target_sdk, 34)
        ids = {f.rule_id for f in findings}
        self.assertNotIn("AH032", ids)   # no implicit exporting on 34
        self.assertNotIn("AH030", ids)   # provider not exported by default

    def test_duplicate_permission_counts_once(self):
        _m, findings = manifest_findings(
            f'<manifest xmlns:android="{ANDROID}" package="com.x">'
            '<uses-sdk android:minSdkVersion="34"/>'
            + '<uses-permission '
              'android:name="android.permission.CAMERA"/>' * 5
            + '<application android:allowBackup="false"/></manifest>')
        self.assertNotIn("AH021", {f.rule_id for f in findings})

    def test_permission_past_max_sdk_is_not_flagged(self):
        _m, findings = manifest_findings(
            f'<manifest xmlns:android="{ANDROID}" package="com.x">'
            '<uses-sdk android:minSdkVersion="34" '
            'android:targetSdkVersion="34"/>'
            '<uses-permission '
            'android:name="android.permission.REQUEST_INSTALL_PACKAGES" '
            'android:maxSdkVersion="28"/>'
            '<application android:allowBackup="false"/></manifest>')
        self.assertNotIn("AH020", {f.rule_id for f in findings})

    def test_bind_service_without_action_is_not_accessibility(self):
        _m, findings = manifest_findings(
            f'<manifest xmlns:android="{ANDROID}" package="com.x">'
            '<application android:allowBackup="false">'
            '<service android:name=".A" android:exported="true" '
            'android:permission='
            '"android.permission.BIND_ACCESSIBILITY_SERVICE"/>'
            '</application></manifest>')
        self.assertNotIn("AH020", {f.rule_id for f in findings})

    def test_leanback_launcher_not_flagged(self):
        _m, findings = manifest_findings(
            f'<manifest xmlns:android="{ANDROID}" package="com.x">'
            '<application android:allowBackup="false">'
            '<activity android:name=".Home" android:exported="true">'
            '<intent-filter>'
            '<action android:name="android.intent.action.MAIN"/>'
            '<category android:name='
            '"android.intent.category.LEANBACK_LAUNCHER"/>'
            '</intent-filter></activity>'
            '</application></manifest>')
        self.assertNotIn("AH032", {f.rule_id for f in findings})


class DexHierarchyTest(unittest.TestCase):
    def findings(self, **kwargs):
        return {f.rule_id: f for f in dex_findings(
            {"classes.dex": parse_dex(build_dex(**kwargs))})}

    def test_subclass_owned_bridge_resolves(self):
        found = self.findings(
            methods=[("Lcom/x/MyWebView;", "addJavascriptInterface"),
                     ("Landroid/webkit/WebSettings;",
                      "setJavaScriptEnabled")],
            classes=[("Lcom/x/MyWebView;",
                      "Landroid/webkit/WebView;", [])])
        self.assertEqual(found["AH092"].severity, "medium")
        self.assertIn("via com.x.MyWebView", found["AH092"].evidence)

    def test_unrelated_same_name_still_clean(self):
        found = self.findings(
            methods=[("Lcom/x/NotWebView;", "addJavascriptInterface")],
            classes=[("Lcom/x/NotWebView;", "Ljava/lang/Object;", [])])
        self.assertNotIn("AH092", found)

    def test_indirect_tls_impl_via_superclass_and_subinterface(self):
        found = self.findings(classes=[
            ("Lcom/x/TM;", "Ljava/lang/Object;", ["Lcom/x/MyTM;"]),
            # interface declaration, not an implementation
            ("Lcom/x/MyTM;", "Ljava/lang/Object;",
             ["Ljavax/net/ssl/X509TrustManager;"], 0x601),
            ("Lcom/x/Sub;", "Lcom/x/Base;", []),
            ("Lcom/x/Base;", "Ljava/lang/Object;",
             ["Ljavax/net/ssl/HostnameVerifier;"]),
        ])
        self.assertEqual(found["AH094"].severity, "low")
        self.assertIn("com.x.TM implements", found["AH094"].evidence)
        self.assertIn("com.x.Sub implements", found["AH094"].evidence)
        self.assertNotIn("com.x.MyTM implements",
                         found["AH094"].evidence)

    def test_allow_all_on_app_class_is_low_not_high(self):
        found = self.findings(
            fields=[("Lcom/x/Constants;",
                     "ALLOW_ALL_HOSTNAME_VERIFIER")])
        self.assertEqual(found["AH094"].severity, "low")

    def test_string_ids_sharing_one_long_string_do_not_blow_up(self):
        # 50k string ids, all pointing at one 8000-char string, all
        # referenced as types: used to decode/retain 50k copies.
        n = 50_000
        string_ids_off = 112
        type_ids_off = string_ids_off + 4 * n
        data_off = type_ids_off + 4 * n

        def uleb(v):
            out = bytearray()
            while True:
                b = v & 0x7F
                v >>= 7
                if v:
                    out.append(b | 0x80)
                else:
                    out.append(b)
                    return bytes(out)
        sdata = uleb(8000) + b"A" * 8000 + b"\x00"
        header = bytearray(112)
        header[0:8] = b"dex\n035\x00"
        struct.pack_into("<20I", header, 32,
                         data_off + len(sdata), 112, 0x12345678,
                         0, 0, 0, n, string_ids_off, n, type_ids_off,
                         0, 0, 0, 0, 0, 0, 0, 0, len(sdata), data_off)
        blob = (bytes(header)
                + struct.pack(f"<{n}I", *([data_off] * n))
                + struct.pack(f"<{n}I", *range(n)) + sdata)
        refs = parse_dex(blob)
        self.assertEqual(refs.type_count, n)
        self.assertEqual(refs.types, set())

    def test_implausible_table_size_rejected(self):
        blob = bytearray(build_dex())
        struct.pack_into("<I", blob, 88, 5_000_000)  # method_ids_size
        with self.assertRaises(DexError):
            parse_dex(bytes(blob))

    def test_checksum_mismatch_is_info_finding(self):
        blob = bytearray(build_dex(
            methods=[("Ljava/lang/Runtime;", "exec")]))
        blob[12] ^= 0xFF   # signature byte: Adler-32 no longer matches
        result = scan_entries([("classes.dex", bytes(blob))])
        hits = [f for f in by_rule(result, "AH080")
                if "checksum" in f.title]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].severity, "info")
        self.assertTrue(by_rule(result, "AH090"))


class SigningAndNscTest(unittest.TestCase):
    def _with_sigblock(self, pairs):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("AndroidManifest.xml", CLEAN_MANIFEST)
        data = buf.getvalue()
        eocd = data.rfind(b"PK\x05\x06")
        cd_off = struct.unpack_from("<I", data, eocd + 16)[0]
        pair_blob = b"".join(
            struct.pack("<QI", 4 + len(v), pid) + v for pid, v in pairs)
        block_size = len(pair_blob) + 24
        block = (struct.pack("<Q", block_size) + pair_blob
                 + struct.pack("<Q", block_size) + b"APK Sig Block 42")
        out = data[:cd_off] + block + data[cd_off:]
        eocd = out.rfind(b"PK\x05\x06")
        out = (out[:eocd + 16]
               + struct.pack("<I", cd_off + len(block)) + out[eocd + 20:])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "app.apk"
            path.write_bytes(out)
            return scan_path(path)

    def test_empty_v2_pair_is_not_signing(self):
        result = self._with_sigblock([(0x7109871A, b"")])
        self.assertFalse(result.metadata["signing"]["v2_or_newer_block"])
        self.assertTrue(by_rule(result, "AH062"))
        self.assertTrue([f for f in by_rule(result, "AH080")
                         if "malformed signing" in f.title])

    def test_empty_v1_signature_file_is_not_signing(self):
        result = scan_entries([("META-INF/CERT.RSA", b"")])
        self.assertTrue(by_rule(result, "AH062"))
        self.assertNotIn("AH061", {f.rule_id for f in result.findings})

    def test_unreferenced_nsc_is_inactive(self):
        nsc = (b'<network-security-config>'
               b'<base-config cleartextTrafficPermitted="true">'
               b'<trust-anchors><certificates src="user"/>'
               b'</trust-anchors></base-config>'
               b'</network-security-config>')
        result = scan_entries([("res/xml/nsc.xml", nsc)])
        ids = {f.rule_id for f in result.findings}
        self.assertNotIn("AH070", ids)
        self.assertNotIn("AH071", ids)

    def test_referenced_nsc_by_name_only_scans_that_file(self):
        manifest = build_axml(("manifest", {"package": "com.example.x"}, [
            ("application",
             {"allowBackup": False,
              "networkSecurityConfig": "@xml/real_config"}, []),
        ]))
        bad = (b'<network-security-config>'
               b'<base-config cleartextTrafficPermitted="true"/>'
               b'</network-security-config>')
        good = b'<network-security-config><base-config/></network-security-config>'
        result = scan_entries(
            [("res/xml/other.xml", bad), ("res/xml/real_config.xml", good)],
            manifest=manifest)
        self.assertNotIn("AH070", {f.rule_id for f in result.findings})
        result = scan_entries(
            [("res/xml/other.xml", good), ("res/xml/real_config.xml", bad)],
            manifest=manifest)
        self.assertIn("AH070", {f.rule_id for f in result.findings})


class BaselineAndReportTest(unittest.TestCase):
    def test_one_baseline_entry_suppresses_one_occurrence(self):
        f = Finding("AH050", "high", "Possible aws in a.txt", "d",
                    "a.txt: AKIA***", "fix")
        result = ScanResult(
            target="b.apk", manifest=Manifest(package="com.other"),
            findings=[f, Finding("AH050", "high",
                                 "Possible aws in a.txt", "d",
                                 "a.txt: AKIA***", "fix")])
        base = json.dumps({"package": "com.x", "findings": [
            {**f.to_dict(), "fingerprint": fingerprint(f)}]})
        self.assertEqual(apply_baseline(result, load_baseline(base)), 1)
        self.assertEqual(len(result.findings), 1)

    def test_stored_fingerprint_of_other_finding_not_trusted(self):
        known = Finding("AH001", "critical", "App is debuggable", "d",
                        "application/@debuggable=true", "fix")
        other = Finding("AH004", "high", "Cleartext", "d", "x", "fix")
        base = json.dumps({"findings": [
            {**other.to_dict(), "fingerprint": fingerprint(known)}]})
        result = ScanResult(target="b.apk",
                            manifest=Manifest(package="com.x"),
                            findings=[known, other])
        apply_baseline(result, load_baseline(base))
        self.assertEqual([f.rule_id for f in result.findings], ["AH001"])

    def test_sarif_and_json_injection_leftovers(self):
        secret_name = "sk_" + "live_" + "1234567890abcdefghij"
        result = ScanResult(
            target="a/../../etc/passwd.apk",
            manifest=Manifest(package="com.x\u202egnp",
                              application={secret_name: "v"}),
            findings=[Finding(
                "AH032", "high",
                "Exported \x1b[31mred\n::error:: forged \u202e title",
                "detail \x07", "ev\nline2", "fix")])
        sarif = json.loads(to_sarif(result))
        run = sarif["runs"][0]
        uri = run["results"][0]["locations"][0]["physicalLocation"][
            "artifactLocation"]["uri"]
        self.assertEqual(uri, "etc/passwd.apk")
        rule_name = run["tool"]["driver"]["rules"][0]["name"]
        self.assertNotIn("\n", rule_name)
        self.assertNotIn("\x1b", rule_name)
        self.assertNotIn("\u202e", rule_name)
        self.assertNotIn(secret_name, to_json(result))
        self.assertEqual(clean("com.x\u202egnp.exe"), "com.xgnp.exe")


class EntryScanTest(unittest.TestCase):
    def test_nested_zip_found_by_magic_not_suffix(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("a.txt", "sk_" + "live_" + "1234567890abcdefghij")
        result = scan_entries([("assets/payload.bin", buf.getvalue())])
        self.assertTrue(by_rule(result, "AH057"))

    def test_uppercase_dex_http_hosts(self):
        dex = build_dex(
            methods=[("Ljava/lang/Runtime;", "exec")],
            strings=["http://evil.example.com/x"])
        result = scan_entries([("assets/PAYLOAD.DEX", dex)])
        self.assertTrue(by_rule(result, "AH090"))
        self.assertTrue(by_rule(result, "AH056"))


if __name__ == "__main__":
    unittest.main()
