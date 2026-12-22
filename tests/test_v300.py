"""0.30.0: iOS scheme/bonjour/simulator/network-extension.

Claiming system URL scheme (https/tel/mailto...) medium
AH196, custom scheme stays AH106 only. Broad Bonjour
infrastructure types or 8+ services low AH197, own service
quiet. Simulator DTPlatformName/DTSDKName/supported
platforms medium AH198, iphoneos/macosx quiet. Network
extension point identifier medium AH199, share extension
quiet.
"""

import plistlib
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from apkhawk import scan_path  # noqa: E402


def by_rule(findings, rule):
    return [f for f in findings if f.rule_id == rule]


def macho():
    header = struct.pack(
        "<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2,
        0, 0, 0x200000, 0)
    return header


def scan_ipa(plist_extra=None, extension_plist=None):
    plist = {"CFBundleIdentifier": "com.example.app",
             "CFBundleName": "App",
             "CFBundleExecutable": "App",
             "MinimumOSVersion": "16.0"}
    if plist_extra:
        plist.update(plist_extra)
    with tempfile.TemporaryDirectory() as td:
        ipa = Path(td) / "app.ipa"
        with zipfile.ZipFile(ipa, "w") as zf:
            zf.writestr("Payload/App.app/Info.plist",
                        plistlib.dumps(plist,
                                       fmt=plistlib.FMT_BINARY))
            zf.writestr("Payload/App.app/App", macho())
            zf.writestr(
                "Payload/App.app/_CodeSignature/CodeResources",
                b"<plist/>")
            if extension_plist is not None:
                base = "Payload/App.app/PlugIns/Ext.appex/"
                zf.writestr(base + "Info.plist",
                            plistlib.dumps(
                                extension_plist,
                                fmt=plistlib.FMT_BINARY))
                zf.writestr(base + "Ext", macho())
                zf.writestr(
                    base + "_CodeSignature/CodeResources",
                    b"<plist/>")
        return scan_path(ipa)


def url_types(*schemes):
    return {"CFBundleURLTypes": [
        {"CFBundleURLSchemes": list(schemes)}]}


class SystemSchemeTest(unittest.TestCase):
    def test_https_claim_medium(self):
        hits = by_rule(scan_ipa(
            url_types("https")).findings, "AH196")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_tel_and_mailto_medium(self):
        hits = by_rule(scan_ipa(
            url_types("tel", "mailto", "myapp")).findings,
            "AH196")
        self.assertEqual(len(hits), 1)
        self.assertIn("tel://", hits[0].evidence)

    def test_custom_scheme_quiet(self):
        result = scan_ipa(url_types("myapp"))
        self.assertEqual(by_rule(result.findings, "AH196"), [])
        self.assertEqual(
            len(by_rule(result.findings, "AH106")), 1)


class BonjourTest(unittest.TestCase):
    def test_infra_service_low(self):
        hits = by_rule(scan_ipa(
            {"NSBonjourServices": ["_ssh._tcp", "_myapp._tcp"]}
        ).findings, "AH197")
        self.assertEqual([h.severity for h in hits], ["low"])
        self.assertIn("_ssh._tcp", hits[0].evidence)

    def test_long_list_low(self):
        hits = by_rule(scan_ipa(
            {"NSBonjourServices": [
                f"_svc{i}._tcp" for i in range(8)]}
        ).findings, "AH197")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_own_service_quiet(self):
        self.assertEqual(by_rule(scan_ipa(
            {"NSBonjourServices": ["_myapp._tcp",
                                   "_googlecast._tcp"]}
        ).findings, "AH197"), [])


class SimulatorMetadataTest(unittest.TestCase):
    def test_dt_platform_medium(self):
        hits = by_rule(scan_ipa(
            {"DTPlatformName": "iphonesimulator"}
        ).findings, "AH198")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_supported_platforms_medium(self):
        hits = by_rule(scan_ipa(
            {"CFBundleSupportedPlatforms": ["iPhoneSimulator"]}
        ).findings, "AH198")
        self.assertEqual(len(hits), 1)

    def test_iphoneos_and_macosx_quiet(self):
        self.assertEqual(by_rule(scan_ipa(
            {"DTPlatformName": "iphoneos",
             "DTSDKName": "iphoneos17.0",
             "CFBundleSupportedPlatforms": ["iPhoneOS"]}
        ).findings, "AH198"), [])
        self.assertEqual(by_rule(scan_ipa(
            {"DTPlatformName": "macosx"}).findings, "AH198"), [])


class NetworkExtensionTest(unittest.TestCase):
    def _ext(self, point):
        return {"CFBundleIdentifier": "com.example.app.ext",
                "CFBundleName": "Ext",
                "CFBundleExecutable": "Ext",
                "NSExtension": {
                    "NSExtensionPointIdentifier": point}}

    def test_packet_tunnel_medium(self):
        hits = by_rule(scan_ipa(extension_plist=self._ext(
            "com.apple.networkextension.packet-tunnel")
        ).findings, "AH199")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("packet-tunnel", hits[0].evidence)

    def test_dns_proxy_medium(self):
        hits = by_rule(scan_ipa(extension_plist=self._ext(
            "com.apple.networkextension.dns-proxy")
        ).findings, "AH199")
        self.assertEqual(len(hits), 1)

    def test_share_extension_quiet(self):
        self.assertEqual(by_rule(scan_ipa(
            extension_plist=self._ext(
                "com.apple.share-services")).findings,
            "AH199"), [])


if __name__ == "__main__":
    unittest.main()
