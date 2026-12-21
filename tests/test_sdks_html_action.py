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
from apkhawk.report import to_html  # noqa: E402
from apkhawk.sdks import detect_sdks, load_fingerprints  # noqa: E402
from axml_builder import build_axml  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]

# meta-data child: apkhawk's manifest parser ignores it, but the key
# lands in the AXML string pool where the SDK detector looks.
MANIFEST_TREE = (
    "manifest",
    {"package": "com.example.withsdks", "versionCode": 1, "versionName": "1.0"},
    [
        ("uses-sdk", {"minSdkVersion": 26, "targetSdkVersion": 34}, []),
        ("application", {"label": "Fake", "allowBackup": False}, [
            ("activity", {"name": ".MainActivity", "exported": True}, []),
            ("meta-data", {"name": "UMENG_APPKEY", "value": "abc123"}, []),
            ("meta-data", {"name": "UMENG_MESSAGE_SECRET", "value": "s3cret"}, []),
        ]),
    ],
)

DEX = (
    b"dex\n035\x00"
    b"Lcom/umeng/analytics/MobclickAgent;\x00"
    b"Lcom/umeng/message/PushAgent;\x00"
    b"com.kwaishou.SomeClass\x00"          # must NOT hit com.kwad.sdk
    b"com.umeng.analytics\x00"             # bare package string, no class
)


def make_apk(directory: Path) -> Path:
    apk = directory / "sdks.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", build_axml(MANIFEST_TREE))
        zf.writestr("classes.dex", DEX)
        zf.writestr("lib/arm64-v8a/libAMapSDK_MAP_v7_9_0.so", b"\x7fELF fake")
        zf.writestr("lib/arm64-v8a/libsqlite.so", b"\x7fELF fake")
    return apk


class SdkDetectionTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.apk = make_apk(Path(cls.tmp.name))
        cls.result = scan_path(cls.apk, include_sdks=True)
        cls.by_id = {s["id"]: s for s in cls.result.sdks}

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_embedded_dataset_loads(self):
        fingerprints, source = load_fingerprints()
        self.assertGreaterEqual(len(fingerprints), 50)
        self.assertIn("cn-sdk-atlas", source)

    def test_umeng_detected_high_confidence(self):
        self.assertIn("umeng-analytics", self.by_id)
        self.assertEqual(self.by_id["umeng-analytics"]["confidence"], "high")
        self.assertIn("umeng-push", self.by_id)

    def test_amap_glob_so_detected(self):
        amap = [s for s in self.result.sdks if "amap" in s["id"]]
        self.assertTrue(amap, self.result.sdks)
        evidence = " ".join(e for s in amap for e in s["evidence"])
        self.assertIn("libAMapSDK_MAP_v7_9_0.so", evidence)

    def test_generic_so_and_substring_do_not_match(self):
        self.assertNotIn("rongcloud", self.by_id)  # libsqlite is generic
        self.assertNotIn("kuaishou-ads", self.by_id)

    def test_no_sdks_by_default(self):
        self.assertEqual(scan_path(self.apk).sdks, [])

    def test_shared_meta_key_only_is_low_confidence(self):
        matches = detect_sdks(set(), {"JPUSH_APPKEY"}, set())
        self.assertTrue(matches)
        self.assertTrue(all(m.confidence == "low" for m in matches))

    def test_cli_sdks_json_and_text(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = main([str(self.apk), "--sdks", "--format", "json"])
        self.assertEqual(code, 0)
        payload = json.loads(out.getvalue())
        self.assertTrue(payload["sdks"])
        self.assertIn("cn-sdk-atlas", payload["sdk_source"])

        out = io.StringIO()
        with redirect_stdout(out):
            main([str(self.apk), "--sdks"])
        self.assertIn("Bundled Chinese SDKs", out.getvalue())
        self.assertIn("友盟", out.getvalue())


class HtmlReportTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.apk = make_apk(Path(cls.tmp.name))
        cls.result = scan_path(cls.apk, include_sdks=True)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_html_standalone_and_complete(self):
        page = to_html(self.result)
        self.assertTrue(page.startswith("<!DOCTYPE html>"))
        self.assertIn("Content-Security-Policy", page)
        self.assertNotIn("<script", page)
        self.assertIn("Bundled Chinese SDKs", page)
        self.assertIn(f"{self.result.score}/100", page)

    def test_html_escapes_attacker_strings(self):
        self.result.manifest.package = '"><script>alert(1)</script>'
        page = to_html(self.result)
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;", page)

    def test_cli_html_format(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = main([str(self.apk), "--format", "html"])
        self.assertEqual(code, 0)
        self.assertIn("<!DOCTYPE html>", out.getvalue())


class ActionYmlTest(unittest.TestCase):
    def test_action_yml_shape(self):
        text = (ROOT / "action.yml").read_text(encoding="utf-8")
        for needle in ("using: \"composite\"", "apk-path:",
                       "github/codeql-action/upload-sarif@v3",
                       "security-events", "fail-on:", "upload-sarif:"):
            self.assertIn(needle, text)
        # scan must capture the exit code instead of dying before upload
        self.assertIn("exit-code", text)


if __name__ == "__main__":
    unittest.main()
