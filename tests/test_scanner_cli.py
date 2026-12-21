import io
import json
import sys
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from apkhawk import scan_path  # noqa: E402
from apkhawk.cli import main  # noqa: E402
from axml_builder import build_axml  # noqa: E402

FAKE_AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"[:16]

MANIFEST_TREE = (
    "manifest",
    {"package": "com.example.fake", "versionCode": 1, "versionName": "1.0"},
    [
        ("uses-sdk", {"minSdkVersion": 26, "targetSdkVersion": 34}, []),
        ("uses-permission", {"name": "android.permission.INTERNET"}, []),
        (
            "application",
            {"label": "Fake", "allowBackup": False,
             "networkSecurityConfig": "@7f0d0001"},
            [("activity", {"name": ".MainActivity", "exported": True}, [])],
        ),
    ],
)

NETWORK_CONFIG = b"""<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
    <base-config cleartextTrafficPermitted="true">
        <trust-anchors>
            <certificates src="user" />
        </trust-anchors>
    </base-config>
</network-security-config>
"""


def make_apk(directory: Path) -> Path:
    apk = directory / "fake.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", build_axml(MANIFEST_TREE))
        zf.writestr("classes.dex", b"dex\n035\x00" + FAKE_AWS_KEY.encode()
                    + b" http://api.example.com/v1 http://schemas.android.com/apk/res/android")
        zf.writestr("res/xml/network_security_config.xml", NETWORK_CONFIG)
        zf.writestr("lib/arm64-v8a/libnative.so", b"\x7fELF fake")
        # v1 set: MANIFEST.MF + CERT.SF + PKCS#7-shaped CERT.RSA
        # carrying the debug cert text.
        pkcs7_body = (b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02"
                      b"... Android Debug ...")
        zf.writestr("META-INF/MANIFEST.MF",
                    b"Manifest-Version: 1.0\r\n\r\n")
        zf.writestr("META-INF/CERT.SF",
                    b"Signature-Version: 1.0\r\n\r\n")
        zf.writestr("META-INF/CERT.RSA",
                    b"\x30" + bytes([len(pkcs7_body)]) + pkcs7_body)
    return apk


class ApkScanTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.apk = make_apk(Path(cls.tmp.name))
        cls.result = scan_path(cls.apk)
        cls.ids = {f.rule_id for f in cls.result.findings}

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_binary_manifest_inside_apk(self):
        self.assertEqual(self.result.manifest.package, "com.example.fake")
        self.assertEqual(self.result.manifest.target_sdk, 34)

    def test_metadata(self):
        meta = self.result.metadata
        self.assertEqual(meta["dex_files"], ["classes.dex"])
        self.assertEqual(meta["native_libraries"], {"arm64-v8a": ["libnative.so"]})
        self.assertEqual(len(meta["sha256"]), 64)

    def test_network_config_findings(self):
        self.assertIn("AH070", self.ids)  # cleartext permitted
        self.assertIn("AH071", self.ids)  # trusts user CAs

    def test_secret_found_but_redacted(self):
        self.assertIn("AH050", self.ids)
        blob = json.dumps(self.result.to_dict())
        self.assertNotIn(FAKE_AWS_KEY, blob)
        self.assertIn("AKIA***", blob)

    def test_http_endpoint_and_debug_cert(self):
        self.assertIn("AH056", self.ids)
        self.assertIn("AH060", self.ids)
        http = next(f for f in self.result.findings if f.rule_id == "AH056")
        self.assertIn("api.example.com", http.evidence)
        self.assertNotIn("schemas.android.com", http.evidence)

    def test_nsc_debug_overrides_not_flagged(self):
        debug_nsc = b"""<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
    <debug-overrides>
        <trust-anchors><certificates src="user" /></trust-anchors>
    </debug-overrides>
</network-security-config>
"""
        with tempfile.TemporaryDirectory() as td:
            apk = Path(td) / "dbg.apk"
            with zipfile.ZipFile(apk, "w") as zf:
                zf.writestr("AndroidManifest.xml", build_axml(MANIFEST_TREE))
                zf.writestr("res/xml/network_security_config.xml", debug_nsc)
            ids = {f.rule_id for f in scan_path(apk).findings}
            self.assertNotIn("AH071", ids)

    def test_no_secrets_flag(self):
        result = scan_path(self.apk, scan_secrets=False)
        self.assertNotIn("AH050", {f.rule_id for f in result.findings})


class CliTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.apk = make_apk(Path(cls.tmp.name))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def run_cli(self, *args):
        out = io.StringIO()
        with redirect_stdout(out):
            code = main([str(self.apk), *args])
        return code, out.getvalue()

    def test_json_output(self):
        code, out = self.run_cli("--format", "json")
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(payload["manifest"]["package"], "com.example.fake")
        self.assertIn("score", payload)

    def test_sarif_output(self):
        code, out = self.run_cli("--format", "sarif")
        payload = json.loads(out)
        self.assertEqual(payload["version"], "2.1.0")
        self.assertTrue(payload["runs"][0]["results"])

    def test_markdown_output(self):
        code, out = self.run_cli("--format", "markdown")
        self.assertIn("# APKHawk report", out)

    def test_fail_on_high_exits_1(self):
        code, _ = self.run_cli("--fail-on", "high")
        self.assertEqual(code, 1)

    def test_min_severity_does_not_bypass_fail_on_or_inflate_score(self):
        # hiding everything below critical must not let --fail-on high
        # pass, and the reported score must stay the full-findings score
        code, out = self.run_cli("--min-severity", "critical",
                                 "--fail-on", "high", "--format", "json")
        self.assertEqual(code, 1)
        payload = json.loads(out)
        full = scan_path(self.apk)
        self.assertEqual(payload["score"], full.score)
        self.assertEqual(payload["summary"], full.counts())
        self.assertGreater(payload["hidden_findings"], 0)

    def test_aab_friendly_error(self):
        with tempfile.TemporaryDirectory() as td:
            aab = Path(td) / "app.aab"
            with zipfile.ZipFile(aab, "w") as zf:
                zf.writestr("base/manifest/AndroidManifest.xml", b"\x00protobuf")
            with self.assertRaises(ValueError) as ctx:
                scan_path(aab)
            self.assertIn("App Bundle", str(ctx.exception))
            self.assertEqual(main([str(aab)]), 2)

    def test_missing_file_exits_2(self):
        self.assertEqual(main(["/nonexistent/nope.apk"]), 2)


if __name__ == "__main__":
    unittest.main()
