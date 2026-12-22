"""0.26.0: Mach-O segments / platform / code signature.

W+X or writable __TEXT segment medium AH180 (normal r-x/rw-
quiet). Simulator/macOS LC_BUILD_VERSION slice medium AH181
(ios/watchos quiet). Ad-hoc CodeDirectory medium AH182
(linker-signed low, normal flags quiet). Embedded entitlements
from LC_CODE_SIGNATURE superblob AH183: get-task-allow high,
powerful/aps-development medium, clean entitlements quiet —
and profile copies stop double-counting once embedded read.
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


def segment(name, initprot, maxprot=None, sections=()):
    raw_name = name.encode().ljust(16, b"\x00")
    cmdsize = 72 + 80 * len(sections)
    cmd = struct.pack("<II16sQQQQiiII", 0x19, cmdsize, raw_name,
                      0, 0x4000, 0, 0x4000,
                      initprot if maxprot is None else maxprot,
                      initprot, len(sections), 0)
    for sect in sections:
        cmd += sect.encode().ljust(16, b"\x00") \
            + raw_name + b"\x00" * 48
    assert len(cmd) == cmdsize
    return cmd


def build_version(platform, minos=(16 << 16)):
    return struct.pack("<IIIIII", 0x32, 24, platform, minos,
                       17 << 16, 0)


def superblob(flags=0, entitlements=None, ident=b"com.example.app"):
    cd = bytearray(64)
    struct.pack_into(">IIIIII", cd, 0, 0xFADE0C02, 64 + len(ident) + 1,
                     0x20400, flags, 0, 64)
    cd += ident + b"\x00"
    blobs = [(0, bytes(cd))]
    if entitlements is not None:
        xml = plistlib.dumps(entitlements, fmt=plistlib.FMT_XML)
        blobs.append((5, struct.pack(">II", 0xFADE7171,
                                     8 + len(xml)) + xml))
    header = 12 + 8 * len(blobs)
    offsets, pos = [], header
    for _slot, blob in blobs:
        offsets.append(pos)
        pos += len(blob)
    out = struct.pack(">III", 0xFADE0CC0, pos, len(blobs))
    for (slot, _blob), off in zip(blobs, offsets):
        out += struct.pack(">II", slot, off)
    for _slot, blob in blobs:
        out += blob
    return out


def macho(cmds=(), sig=None, pad_to=0):
    """sig: superblob bytes appended after header+commands
    (and padding), LC_CODE_SIGNATURE pointing at it."""
    cmds = list(cmds)
    if sig is not None:
        cmds.append(b"\x00" * 16)   # placeholder, fixed size
    body = b"".join(cmds)
    header = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0,
                         2, len(cmds), len(body), 0x200000, 0)
    exe = header + body
    if pad_to > len(exe):
        exe += b"\x00" * (pad_to - len(exe))
    if sig is not None:
        sig_cmd = struct.pack("<IIII", 0x1D, 16, len(exe),
                              len(sig))
        exe = exe[:len(header) + len(body) - 16] + sig_cmd \
            + exe[len(header) + len(body):] + sig
    return exe


def scan_ipa(exe, profile=None):
    plist = {"CFBundleIdentifier": "com.example.app",
             "CFBundleName": "App",
             "CFBundleExecutable": "App",
             "MinimumOSVersion": "16.0"}
    with tempfile.TemporaryDirectory() as td:
        ipa = Path(td) / "app.ipa"
        with zipfile.ZipFile(ipa, "w",
                             zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("Payload/App.app/Info.plist",
                        plistlib.dumps(plist,
                                       fmt=plistlib.FMT_BINARY))
            zf.writestr("Payload/App.app/App", exe)
            zf.writestr(
                "Payload/App.app/_CodeSignature/CodeResources",
                b"<plist/>")
            if profile is not None:
                zf.writestr(
                    "Payload/App.app/embedded.mobileprovision",
                    profile)
        return scan_path(ipa)


def profile_blob(entitlements):
    doc = {"Name": "dev", "Entitlements": entitlements}
    return b"CMS" + plistlib.dumps(doc, fmt=plistlib.FMT_XML) \
        + b"CMS"


class SegmentTest(unittest.TestCase):
    def test_wx_segment_medium(self):
        result = scan_ipa(macho([
            segment("__TEXT", 0x5, sections=["__text"]),
            segment("__DATA", 0x7)]))
        hits = by_rule(result.findings, "AH180")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("__DATA", hits[0].evidence)

    def test_writable_text_medium(self):
        result = scan_ipa(macho([segment("__TEXT", 0x3)]))
        self.assertEqual(
            [h.severity for h in by_rule(result.findings,
                                         "AH180")],
            ["medium"])

    def test_normal_segments_quiet(self):
        result = scan_ipa(macho([
            segment("__TEXT", 0x5, sections=["__text", "__cstring"]),
            segment("__DATA", 0x3),
            segment("__LINKEDIT", 0x1)]))
        self.assertEqual(by_rule(result.findings, "AH180"), [])
        slices = result.metadata["macho"]["slices"]
        self.assertEqual(slices[0]["segments"][0]["sections"],
                         ["__text", "__cstring"])


class PlatformTest(unittest.TestCase):
    def test_simulator_medium(self):
        result = scan_ipa(macho([build_version(7)]))
        hits = by_rule(result.findings, "AH181")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("ios-simulator", hits[0].evidence)

    def test_macos_medium(self):
        result = scan_ipa(macho([build_version(1)]))
        self.assertEqual(len(by_rule(result.findings, "AH181")), 1)

    def test_ios_and_watchos_quiet(self):
        for platform in (2, 4, 6, 11):
            result = scan_ipa(macho([build_version(platform)]))
            self.assertEqual(by_rule(result.findings, "AH181"),
                             [], platform)


class CodeSignatureTest(unittest.TestCase):
    def test_adhoc_medium(self):
        result = scan_ipa(macho(sig=superblob(flags=0x2)))
        hits = by_rule(result.findings, "AH182")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_linker_signed_low(self):
        result = scan_ipa(macho(sig=superblob(flags=0x20000)))
        self.assertEqual(
            [h.severity for h in by_rule(result.findings,
                                         "AH182")],
            ["low"])

    def test_normal_signature_quiet(self):
        result = scan_ipa(macho(sig=superblob(
            flags=0x10000,
            entitlements={"application-identifier":
                          "TEAM.com.example.app"})))
        self.assertEqual(by_rule(result.findings, "AH182"), [])
        self.assertEqual(by_rule(result.findings, "AH183"), [])
        info = result.metadata["macho"]["slices"][0][
            "code_signature_info"]
        self.assertEqual(info["ident"], "com.example.app")
        self.assertTrue(info["hardened_runtime"])

    def test_embedded_get_task_allow_high(self):
        result = scan_ipa(macho(sig=superblob(entitlements={
            "get-task-allow": True,
            "application-identifier": "TEAM.com.example.app"})))
        hits = by_rule(result.findings, "AH183")
        self.assertEqual([h.severity for h in hits], ["high"])
        self.assertIn("get-task-allow", hits[0].evidence)

    def test_embedded_powerful_medium(self):
        result = scan_ipa(macho(sig=superblob(entitlements={
            "com.apple.developer.family-controls": True,
            "aps-environment": "development"})))
        hits = by_rule(result.findings, "AH183")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("family-controls", hits[0].evidence)
        self.assertIn("aps-environment", hits[0].evidence)

    def test_signature_past_header_window(self):
        # signature at EOF of a >16 MiB executable: head window
        # never sees it, read_at seek has to
        exe = macho(sig=superblob(flags=0x2),
                    pad_to=17 * 1024 * 1024)
        result = scan_ipa(exe)
        self.assertEqual(
            [h.severity for h in by_rule(result.findings,
                                         "AH182")],
            ["medium"])

    def test_profile_not_double_counted(self):
        profile = profile_blob({
            "get-task-allow": True,
            "application-identifier": "TEAM.com.example.app"})
        result = scan_ipa(
            macho(sig=superblob(entitlements={
                "get-task-allow": True,
                "application-identifier":
                    "TEAM.com.example.app"})),
            profile=profile)
        self.assertEqual(len(by_rule(result.findings, "AH183")), 1)
        self.assertEqual(by_rule(result.findings, "AH103"), [])
        # profile presence itself still graded
        self.assertEqual(len(by_rule(result.findings, "AH108")), 1)

    def test_profile_kept_without_embedded(self):
        profile = profile_blob({
            "get-task-allow": True,
            "application-identifier": "TEAM.com.example.app"})
        result = scan_ipa(macho(), profile=profile)
        self.assertEqual(len(by_rule(result.findings, "AH103")), 1)
        self.assertEqual(by_rule(result.findings, "AH183"), [])


if __name__ == "__main__":
    unittest.main()
