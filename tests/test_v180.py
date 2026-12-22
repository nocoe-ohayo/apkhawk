"""0.18.0: dynamic table deeper, plus two ipa mismatches.

ELF DT_RPATH/DT_RUNPATH + DT_NEEDED actually decoded (AH148:
relative/empty/shared-storage search path, dependency loaded
by relative path; $ORIGIN and absolute system paths quiet) and
unbounded libc imports from a fully-read .dynsym (AH149: gets
medium, strcpy & friends low, _chk variants quiet). iOS:
provisioning profile issued for a different bundle id (AH150,
wildcard app-ids quiet, extension profiles not compared) and
empty privacy usage descriptions (AH151).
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
from apkhawk.elf import parse_elf  # noqa: E402
from axml_builder import build_axml  # noqa: E402


def by_rule(findings, rule):
    return [f for f in findings if f.rule_id == rule]


def make_elf(*, symbols=("__stack_chk_fail",), needed=(),
             rpaths=()):
    """64-bit ELF: PT_LOAD + PT_DYNAMIC + RELRO + GNU_STACK,
    DT_HASH/.dynsym/.dynstr after the phdrs, vaddr == offset.
    Same layout as test_v150's builder, plus DT_NEEDED/RPATH."""
    pre = "<"
    ehsize, phsize, phnum = 64, 56, 4
    phoff = ehsize
    body_off = phoff + phnum * phsize

    strtab = b"\x00"
    offsets = {}

    def intern(text):
        nonlocal strtab
        if text not in offsets:
            offsets[text] = len(strtab)
            strtab += text.encode() + b"\x00"
        return offsets[text]

    for name in symbols:
        intern(name)
    for name in needed:
        intern(name)
    for path in rpaths:
        intern(path)

    # STRTAB SYMTAB STRSZ SYMENT HASH BIND_NOW + needed/rpaths + NULL
    dyn_count = 6 + len(needed) + len(rpaths) + 1
    dyn_size = dyn_count * 16
    hash_off = body_off + dyn_size
    hash_blob = struct.pack(pre + "II", 1, len(symbols) + 1)
    hash_blob += b"\x00" * (4 + 4 * (len(symbols) + 1))
    symtab_off = hash_off + len(hash_blob)
    symtab = b"\x00" * 24
    for name in symbols:
        symtab += struct.pack(pre + "IBBHQQ", offsets[name],
                              0x12, 0, 0, 0, 0)
    strtab_off = symtab_off + len(symtab)
    total = strtab_off + len(strtab)

    dyn_entries = [(5, strtab_off), (6, symtab_off),
                   (10, len(strtab)), (11, 24), (4, hash_off),
                   (24, 0)]
    dyn_entries += [(1, offsets[n]) for n in needed]
    dyn_entries += [(29, offsets[p]) for p in rpaths]
    dyn_entries.append((0, 0))
    dynamic = b"".join(struct.pack(pre + "qQ", tag, value)
                       for tag, value in dyn_entries)
    assert len(dynamic) == dyn_size

    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    ehdr = ident + struct.pack(
        pre + "HHIQQQIHHHHHH", 3, 183, 1, 0, phoff, 0, 0,
        ehsize, phsize, phnum, 0, 0, 0)

    def phdr(p_type, flags, offset, filesz, align=16384):
        return struct.pack(pre + "IIQQQQQQ", p_type, flags,
                           offset, offset, offset, filesz,
                           filesz, align)

    phdrs = phdr(1, 5, 0, total)
    phdrs += phdr(2, 6, body_off, dyn_size, 8)
    phdrs += phdr(0x6474E552, 4, body_off, dyn_size, 1)
    phdrs += phdr(0x6474E551, 6, 0, 0, 16)
    blob = ehdr + phdrs + dynamic + hash_blob + symtab + strtab
    assert len(blob) == total
    return blob


def manifest_blob():
    tree = ("manifest",
            {"package": "com.example.app", "versionCode": 1},
            [("uses-sdk", {"minSdkVersion": 26,
                           "targetSdkVersion": 35}, []),
             ("application", {"label": "App", "allowBackup": False},
              [("activity", {"name": ".Main", "exported": False},
                [])])])
    return build_axml(tree)


def scan_lib(blob):
    with tempfile.TemporaryDirectory() as td:
        apk = Path(td) / "app.apk"
        with zipfile.ZipFile(apk, "w") as zf:
            zf.writestr("AndroidManifest.xml", manifest_blob())
            zf.writestr("lib/arm64-v8a/libx.so", blob)
        return scan_path(apk)


class DynamicStringParseTest(unittest.TestCase):
    def test_needed_and_rpath_decoded(self):
        elf = parse_elf(make_elf(
            needed=("libfoo.so", "libc.so"),
            rpaths=("$ORIGIN",)))
        self.assertEqual(elf.dynamic.needed,
                         ("libfoo.so", "libc.so"))
        self.assertEqual(elf.dynamic.rpaths, ("$ORIGIN",))

    def test_unsafe_imports_decoded(self):
        elf = parse_elf(make_elf(
            symbols=("strcpy", "__strcpy_chk", "memcpy")))
        self.assertEqual(elf.dynamic.unsafe_imports, ("strcpy",))


class RpathTest(unittest.TestCase):
    def test_origin_and_system_quiet(self):
        result = scan_lib(make_elf(
            needed=("libfoo.so", "/system/lib64/libc.so"),
            rpaths=("$ORIGIN:/system/lib64",)))
        self.assertEqual(by_rule(result.findings, "AH148"), [])
        self.assertEqual(
            result.metadata["native_hardening"]["rpath"], [])

    def test_relative_rpath_medium(self):
        result = scan_lib(make_elf(rpaths=("relative/lib",)))
        hits = by_rule(result.findings, "AH148")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("relative/lib", hits[0].evidence)
        self.assertEqual(
            result.metadata["native_hardening"]["rpath"],
            ["lib/arm64-v8a/libx.so"])

    def test_shared_storage_rpath_medium(self):
        hits = by_rule(scan_lib(make_elf(
            rpaths=("/sdcard/libs",))).findings, "AH148")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_empty_entry_is_cwd(self):
        hits = by_rule(scan_lib(make_elf(
            rpaths=(":/system/lib64",))).findings, "AH148")
        self.assertEqual(len(hits), 1)
        self.assertIn("cwd", hits[0].evidence)

    def test_needed_by_relative_path_medium(self):
        hits = by_rule(scan_lib(make_elf(
            needed=("../libfoo.so",))).findings, "AH148")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("DT_NEEDED", hits[0].evidence)

    def test_no_rpath_quiet(self):
        result = scan_lib(make_elf(needed=("libc.so",)))
        self.assertEqual(by_rule(result.findings, "AH148"), [])


class UnsafeImportTest(unittest.TestCase):
    def test_strcpy_sprintf_low(self):
        result = scan_lib(make_elf(
            symbols=("__stack_chk_fail", "strcpy", "sprintf")))
        hits = by_rule(result.findings, "AH149")
        self.assertEqual([h.severity for h in hits], ["low"])
        self.assertIn("strcpy", hits[0].evidence)
        self.assertEqual(
            result.metadata["native_hardening"]["unsafe_imports"],
            ["lib/arm64-v8a/libx.so"])

    def test_gets_medium(self):
        hits = by_rule(scan_lib(make_elf(
            symbols=("gets",))).findings, "AH149")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_chk_variants_quiet(self):
        result = scan_lib(make_elf(symbols=(
            "__stack_chk_fail", "__strcpy_chk", "__sprintf_chk",
            "memcpy", "memset")))
        self.assertEqual(by_rule(result.findings, "AH149"), [])


def scan_ipa(plist_extra=None, profile=None,
             profile_path="Payload/App.app/embedded.mobileprovision"):
    plist = {"CFBundleIdentifier": "com.example.app",
             "CFBundleName": "App",
             "CFBundleExecutable": "App",
             "MinimumOSVersion": "16.0",
             **(plist_extra or {})}
    exe = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0,
                      2, 0, 0, 0x200000, 0)
    with tempfile.TemporaryDirectory() as td:
        ipa = Path(td) / "app.ipa"
        with zipfile.ZipFile(ipa, "w") as zf:
            zf.writestr("Payload/App.app/Info.plist",
                        plistlib.dumps(plist,
                                       fmt=plistlib.FMT_BINARY))
            zf.writestr("Payload/App.app/App", exe)
            zf.writestr(
                "Payload/App.app/_CodeSignature/CodeResources",
                b"<plist/>")
            if profile is not None:
                blob = (b"\x30\x82junk"
                        + plistlib.dumps(profile)
                        + b"trailing")
                zf.writestr(profile_path, blob)
        return scan_path(ipa)


def profile_for(app_id):
    return {"Name": "dev",
            "Entitlements": {"application-identifier": app_id}}


class ProfileBundleMismatchTest(unittest.TestCase):
    def test_other_bundle_medium(self):
        result = scan_ipa(
            profile=profile_for("TEAM123.com.example.other"))
        hits = by_rule(result.findings, "AH150")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("com.example.other", hits[0].evidence)
        # AH108 (profile present) still fires alongside
        self.assertEqual(len(by_rule(result.findings, "AH108")), 1)

    def test_exact_bundle_quiet(self):
        result = scan_ipa(
            profile=profile_for("TEAM123.com.example.app"))
        self.assertEqual(by_rule(result.findings, "AH150"), [])

    def test_wildcard_bundle_quiet(self):
        for app_id in ("TEAM123.*", "TEAM123.com.example.*"):
            result = scan_ipa(profile=profile_for(app_id))
            self.assertEqual(by_rule(result.findings, "AH150"),
                             [], app_id)

    def test_extension_profile_not_compared(self):
        result = scan_ipa(
            profile=profile_for("TEAM123.com.example.app.share"),
            profile_path=("Payload/App.app/PlugIns/Share.appex/"
                          "embedded.mobileprovision"))
        self.assertEqual(by_rule(result.findings, "AH150"), [])


class EmptyUsageDescriptionTest(unittest.TestCase):
    def test_empty_camera_description_low(self):
        result = scan_ipa(plist_extra={
            "NSCameraUsageDescription": "",
            "NSLocationWhenInUseUsageDescription": "find shops"})
        hits = by_rule(result.findings, "AH151")
        self.assertEqual([h.severity for h in hits], ["low"])
        self.assertIn("NSCameraUsageDescription", hits[0].title)
        self.assertNotIn("NSLocationWhenInUse",
                         hits[0].evidence)
        # inventory still lists both keys
        self.assertEqual(len(by_rule(result.findings, "AH107")), 1)

    def test_whitespace_only_counts_empty(self):
        result = scan_ipa(plist_extra={
            "NSMicrophoneUsageDescription": "   "})
        self.assertEqual(
            len(by_rule(result.findings, "AH151")), 1)

    def test_real_descriptions_quiet(self):
        result = scan_ipa(plist_extra={
            "NSCameraUsageDescription": "scan codes"})
        self.assertEqual(by_rule(result.findings, "AH151"), [])


if __name__ == "__main__":
    unittest.main()
