"""0.21.0: Mach-O load commands, powerful entitlements, zip names.

MH_ALLOW_STACK_EXECUTION per slice (AH160). LC_RPATH / dylib
paths graded AH161: relative and tmp/shared are medium,
absolute non-system low, @rpath + @executable_path/Frameworks
and an extension's ../../Frameworks climb quiet. Powerful
profile entitlements AH162 (critical alerts, family controls,
vpn/packet-tunnel, wildcard keychain; normal keychain group
quiet). Zip entry traversal names AH163 in both APK and IPA,
dot-containing filenames quiet.
"""

import plistlib
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from apkhawk import scan_path  # noqa: E402
from axml_builder import build_axml  # noqa: E402


def by_rule(findings, rule):
    return [f for f in findings if f.rule_id == rule]


def _cmd(cmd, path, name_off):
    raw = path.encode() + b"\x00"
    size = name_off + len(raw)
    size += (-size) % 8
    blob = struct.pack("<III", cmd, size, name_off)
    blob += b"\x00" * (name_off - len(blob)) + raw
    return blob + b"\x00" * (size - len(blob))


def macho(flags=0x200000, rpaths=(), dylibs=()):
    cmds = b"".join(_cmd(0x8000001C, p, 12) for p in rpaths)
    cmds += b"".join(_cmd(0x0C, p, 24) for p in dylibs)
    ncmds = len(rpaths) + len(dylibs)
    header = struct.pack(
        "<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2,
        ncmds, len(cmds), flags, 0)
    return header + cmds


def scan_ipa(exe=None, profile=None, extra_entries=()):
    plist = {"CFBundleIdentifier": "com.example.app",
             "CFBundleName": "App",
             "CFBundleExecutable": "App",
             "MinimumOSVersion": "16.0"}
    with tempfile.TemporaryDirectory() as td:
        ipa = Path(td) / "app.ipa"
        with zipfile.ZipFile(ipa, "w") as zf:
            zf.writestr("Payload/App.app/Info.plist",
                        plistlib.dumps(plist,
                                       fmt=plistlib.FMT_BINARY))
            zf.writestr("Payload/App.app/App",
                        exe if exe is not None else macho())
            zf.writestr(
                "Payload/App.app/_CodeSignature/CodeResources",
                b"<plist/>")
            if profile is not None:
                blob = (b"\x30\x82junk" + plistlib.dumps(profile)
                        + b"trailing")
                zf.writestr(
                    "Payload/App.app/embedded.mobileprovision",
                    blob)
            for name in extra_entries:
                zf.writestr(name, b"x")
        return scan_path(ipa)


def profile_with(entitlements):
    return {"Name": "dev", "Entitlements": entitlements}


class StackExecTest(unittest.TestCase):
    def test_stack_exec_medium(self):
        result = scan_ipa(exe=macho(flags=0x200000 | 0x20000))
        hits = by_rule(result.findings, "AH160")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("arm64", hits[0].evidence)
        # PIE still on, so AH110 stays quiet
        self.assertEqual(by_rule(result.findings, "AH110"), [])

    def test_pie_only_quiet(self):
        result = scan_ipa(exe=macho())
        self.assertEqual(by_rule(result.findings, "AH160"), [])


class LoadPathTest(unittest.TestCase):
    def test_normal_paths_quiet(self):
        result = scan_ipa(exe=macho(
            rpaths=("@executable_path/Frameworks",
                    "@executable_path/../../Frameworks"),
            dylibs=("@rpath/Foo.framework/Foo",
                    "/usr/lib/libSystem.B.dylib",
                    "/System/Library/Frameworks/UIKit.framework"
                    "/UIKit")))
        self.assertEqual(by_rule(result.findings, "AH161"), [])

    def test_relative_rpath_medium(self):
        result = scan_ipa(exe=macho(rpaths=("relative/lib",)))
        hits = by_rule(result.findings, "AH161")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("relative/lib", hits[0].evidence)

    def test_tmp_dylib_medium(self):
        result = scan_ipa(exe=macho(
            dylibs=("/tmp/evil.dylib",)))
        hits = by_rule(result.findings, "AH161")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_absolute_non_system_low(self):
        result = scan_ipa(exe=macho(
            dylibs=("/opt/homebrew/lib/libfoo.dylib",)))
        hits = by_rule(result.findings, "AH161")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_deep_climb_medium(self):
        result = scan_ipa(exe=macho(
            rpaths=("@executable_path/../../../etc",)))
        hits = by_rule(result.findings, "AH161")
        self.assertEqual([h.severity for h in hits], ["medium"])


class EntitlementTest(unittest.TestCase):
    def test_critical_alerts_medium(self):
        result = scan_ipa(profile=profile_with({
            "application-identifier": "TEAM123.com.example.app",
            "com.apple.developer.usernotifications"
            ".critical-alerts": True}))
        hits = by_rule(result.findings, "AH162")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("critical-alerts", hits[0].evidence)

    def test_packet_tunnel_medium(self):
        result = scan_ipa(profile=profile_with({
            "com.apple.developer.networking.networkextension":
                ["packet-tunnel-provider"]}))
        hits = by_rule(result.findings, "AH162")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_wildcard_keychain_medium(self):
        result = scan_ipa(profile=profile_with({
            "keychain-access-groups": ["TEAM123.*"]}))
        hits = by_rule(result.findings, "AH162")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_normal_entitlements_quiet(self):
        result = scan_ipa(profile=profile_with({
            "application-identifier": "TEAM123.com.example.app",
            "keychain-access-groups":
                ["TEAM123.com.example.app"],
            "aps-environment": "production"}))
        self.assertEqual(by_rule(result.findings, "AH162"), [])


class TraversalNameTest(unittest.TestCase):
    def test_ipa_traversal_medium(self):
        result = scan_ipa(extra_entries=(
            "Payload/App.app/../../evil.txt",))
        hits = by_rule(result.findings, "AH163")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_dotted_names_quiet(self):
        result = scan_ipa(extra_entries=(
            "Payload/App.app/foo..bar.txt",
            "Payload/App.app/.../x.txt"))
        self.assertEqual(by_rule(result.findings, "AH163"), [])

    def test_apk_traversal_medium(self):
        tree = ("manifest",
                {"package": "com.example.app", "versionCode": 1},
                [("uses-sdk", {"minSdkVersion": 26,
                               "targetSdkVersion": 35}, []),
                 ("application",
                  {"label": "App", "allowBackup": False},
                  [("activity",
                    {"name": ".Main", "exported": False},
                    [])])])
        with tempfile.TemporaryDirectory() as td:
            apk = Path(td) / "app.apk"
            with zipfile.ZipFile(apk, "w") as zf:
                zf.writestr("AndroidManifest.xml",
                            build_axml(tree))
                zf.writestr("../evil.so", b"x")
                zf.writestr("assets/foo..bar.txt", b"x")
            result = scan_path(apk)
        hits = by_rule(result.findings, "AH163")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("../evil.so", hits[0].evidence)
        self.assertNotIn("foo..bar", hits[0].evidence)


if __name__ == "__main__":
    unittest.main()
