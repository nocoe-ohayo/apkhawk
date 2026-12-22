"""0.24.0: iOS provenance / privacy surface.

Explicit cryptid=0 low AH172 (cryptid=1 and no encryption
command quiet). Always-on location usage keys medium AH173
(WhenInUse-only quiet). Broad document UTI public.data/item/
content low AH174 (specific UTI quiet). LSApplicationQueries
Schemes probing jailbreak/social/payment schemes or a long
list low AH175 (one partner scheme quiet).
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


def macho(cryptid=None):
    cmds = b""
    ncmds = 0
    if cryptid is not None:
        # LC_ENCRYPTION_INFO_64: cmd, size, cryptoff, cryptsize,
        # cryptid, pad
        cmds = struct.pack("<IIIIII", 0x2C, 24, 0, 4096,
                           cryptid, 0)
        ncmds = 1
    header = struct.pack(
        "<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2,
        ncmds, len(cmds), 0x200000, 0)
    return header + cmds


def scan_ipa(exe=None, plist_extra=None):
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
            zf.writestr("Payload/App.app/App",
                        exe if exe is not None else macho())
            zf.writestr(
                "Payload/App.app/_CodeSignature/CodeResources",
                b"<plist/>")
        return scan_path(ipa)


class CryptidTest(unittest.TestCase):
    def test_cryptid_zero_low(self):
        hits = by_rule(scan_ipa(exe=macho(cryptid=0)).findings,
                       "AH172")
        self.assertEqual([h.severity for h in hits], ["low"])
        self.assertIn("arm64", hits[0].evidence)

    def test_cryptid_one_quiet(self):
        self.assertEqual(by_rule(
            scan_ipa(exe=macho(cryptid=1)).findings, "AH172"), [])

    def test_no_encryption_command_quiet(self):
        self.assertEqual(by_rule(
            scan_ipa(exe=macho()).findings, "AH172"), [])


class AlwaysLocationTest(unittest.TestCase):
    def test_always_and_when_in_use_medium(self):
        hits = by_rule(scan_ipa(plist_extra={
            "NSLocationAlwaysAndWhenInUseUsageDescription":
                "track you"}).findings, "AH173")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_legacy_always_medium(self):
        hits = by_rule(scan_ipa(plist_extra={
            "NSLocationAlwaysUsageDescription": "track you",
            "NSLocationWhenInUseUsageDescription": "nearby",
        }).findings, "AH173")
        self.assertEqual(len(hits), 1)

    def test_when_in_use_only_quiet(self):
        self.assertEqual(by_rule(scan_ipa(plist_extra={
            "NSLocationWhenInUseUsageDescription": "nearby",
        }).findings, "AH173"), [])


class DocumentTypeTest(unittest.TestCase):
    def test_public_data_low(self):
        hits = by_rule(scan_ipa(plist_extra={
            "CFBundleDocumentTypes": [{
                "CFBundleTypeName": "Anything",
                "LSItemContentTypes": ["public.data"],
            }]}).findings, "AH174")
        self.assertEqual([h.severity for h in hits], ["low"])
        self.assertIn("public.data", hits[0].evidence)

    def test_specific_uti_quiet(self):
        self.assertEqual(by_rule(scan_ipa(plist_extra={
            "CFBundleDocumentTypes": [{
                "CFBundleTypeName": "PDF",
                "LSItemContentTypes": ["com.adobe.pdf"],
            }]}).findings, "AH174"), [])

    def test_no_document_types_quiet(self):
        self.assertEqual(by_rule(scan_ipa().findings, "AH174"),
                         [])


class QuerySchemesTest(unittest.TestCase):
    def test_jailbreak_probe_low(self):
        hits = by_rule(scan_ipa(plist_extra={
            "LSApplicationQueriesSchemes": ["cydia", "myapp"],
        }).findings, "AH175")
        self.assertEqual([h.severity for h in hits], ["low"])
        self.assertIn("cydia", hits[0].evidence)

    def test_long_list_low(self):
        hits = by_rule(scan_ipa(plist_extra={
            "LSApplicationQueriesSchemes":
                [f"partner{i}" for i in range(10)],
        }).findings, "AH175")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_one_partner_scheme_quiet(self):
        self.assertEqual(by_rule(scan_ipa(plist_extra={
            "LSApplicationQueriesSchemes": ["partnerapp"],
        }).findings, "AH175"), [])


if __name__ == "__main__":
    unittest.main()
