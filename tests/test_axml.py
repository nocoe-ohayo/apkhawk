import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from apkhawk.axml import parse_binary_axml, parse_xml_bytes  # noqa: E402
from axml_builder import build_axml  # noqa: E402

TREE = (
    "manifest",
    {"package": "com.example.binary", "versionCode": 42, "versionName": "1.2"},
    [
        ("uses-sdk", {"minSdkVersion": 24, "targetSdkVersion": 34}, []),
        ("uses-permission", {"name": "android.permission.INTERNET"}, []),
        (
            "application",
            {"label": "Binary", "debuggable": True, "allowBackup": False},
            [
                (
                    "activity",
                    {"name": ".MainActivity", "exported": True},
                    [
                        (
                            "intent-filter",
                            {},
                            [
                                ("action", {"name": "android.intent.action.MAIN"}, []),
                                ("category", {"name": "android.intent.category.LAUNCHER"}, []),
                            ],
                        )
                    ],
                )
            ],
        ),
    ],
)


class BinaryAxmlTest(unittest.TestCase):
    def test_parses_elements_and_typed_values(self):
        root = parse_binary_axml(build_axml(TREE))
        self.assertEqual(root.name, "manifest")
        self.assertEqual(root.attrs["package"], "com.example.binary")
        self.assertEqual(root.attrs["versionCode"], 42)
        app = root.first("application")
        self.assertIs(app.attrs["debuggable"], True)
        self.assertIs(app.attrs["allowBackup"], False)
        activity = app.first("activity")
        self.assertEqual(
            activity.first("intent-filter").first("action").attrs["name"],
            "android.intent.action.MAIN",
        )

    def test_sniffing_picks_binary_parser(self):
        root = parse_xml_bytes(build_axml(TREE))
        self.assertEqual(root.attrs["package"], "com.example.binary")

    def test_plain_xml_with_namespaces(self):
        xml = b"""<manifest xmlns:android="http://schemas.android.com/apk/res/android"
            package="com.example.plain">
            <application android:debuggable="true" />
        </manifest>"""
        root = parse_xml_bytes(xml)
        self.assertEqual(root.first("application").attrs["debuggable"], "true")

    def test_garbage_raises(self):
        with self.assertRaises(Exception):
            parse_xml_bytes(b"this is not xml at all")


if __name__ == "__main__":
    unittest.main()
