"""0.15.0: dynamic section actually read, plus two stowaways.

ELF PT_DYNAMIC/.dynsym (AH135 text relocations, AH136 partial
RELRO, AH137 no stack canary) — the checksec bits AH116-AH118
used to say it couldn't claim. iOS sensitive UIBackgroundModes
(AH138). Embedded payload archives in the APK (AH139). Quiet
shapes: BIND_NOW full RELRO, canary present, dynamic tables past
the read prefix (not checked != not hardened), fetch/push
background modes, normal classes.dex + lib/<abi> layout.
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


def make_elf_dynamic(*, bind_now=True, textrel=False,
                     symbols=("__stack_chk_fail", "__memcpy_chk"),
                     relro=True, gnu_hash=False, bits=64):
    """Minimal ELF with PT_LOAD + PT_DYNAMIC (+ RELRO/GNU_STACK),
    a DT_HASH (or DT_GNU_HASH), .dynsym and .dynstr laid out after
    the phdrs. vaddr == offset everywhere (first LOAD at 0)."""
    pre = "<"
    ehsize = 64 if bits == 64 else 52
    phsize = 56 if bits == 64 else 32
    phnum = 4 if relro else 3
    phoff = ehsize
    body_off = phoff + phnum * phsize

    strtab = b"\x00"
    name_offsets = {}
    for name in symbols:
        name_offsets[name] = len(strtab)
        strtab += name.encode() + b"\x00"

    # layout: dynamic, hash, symtab, strtab
    dyn_entries = []
    # placeholder count: STRTAB SYMTAB STRSZ SYMENT HASH + extras + NULL
    extra = (1 if bind_now else 0) + (1 if textrel else 0)
    dyn_count = 5 + extra + 1
    dyn_size = dyn_count * (16 if bits == 64 else 8)
    hash_off = body_off + dyn_size
    if gnu_hash:
        # nbuckets=1, symoffset=1, bloom_size=1, shift=0,
        # bloom word, bucket[0]=1, chain for symbols 1..n
        word = 8 if bits == 64 else 4
        chain = [0x10] * max(0, len(symbols) - 1) + [0x11]
        hash_blob = struct.pack(pre + "IIII", 1, 1, 1, 0)
        hash_blob += b"\x00" * word
        hash_blob += struct.pack(pre + "I", 1)
        hash_blob += b"".join(struct.pack(pre + "I", c)
                               for c in chain)
    else:
        # nbucket, nchain (= symbol count incl. null symbol)
        hash_blob = struct.pack(pre + "II", 1, len(symbols) + 1)
        hash_blob += b"\x00" * (4 + 4 * (len(symbols) + 1))
    symtab_off = hash_off + len(hash_blob)
    syment = 24 if bits == 64 else 16
    symtab = b"\x00" * syment  # null symbol
    for name in symbols:
        if bits == 64:
            symtab += struct.pack(pre + "IBBHQQ",
                                  name_offsets[name], 0x12, 0, 0,
                                  0, 0)
        else:
            symtab += struct.pack(pre + "IIIBBH",
                                  name_offsets[name], 0, 0,
                                  0x12, 0, 0)
    strtab_off = symtab_off + len(symtab)
    total = strtab_off + len(strtab)

    dyn_entries = [(5, strtab_off), (6, symtab_off),
                   (10, len(strtab)), (11, syment),
                   (0x6FFFFEF5 if gnu_hash else 4, hash_off)]
    if bind_now:
        dyn_entries.append((24, 0))          # DT_BIND_NOW
    if textrel:
        dyn_entries.append((22, 0))          # DT_TEXTREL
    dyn_entries.append((0, 0))
    dynamic = b""
    for tag, value in dyn_entries:
        if bits == 64:
            dynamic += struct.pack(pre + "qQ", tag, value)
        else:
            dynamic += struct.pack(pre + "iI", tag, value)
    assert len(dynamic) == dyn_size

    ident = b"\x7fELF" + bytes([2 if bits == 64 else 1, 1, 1, 0]) \
        + b"\x00" * 8
    if bits == 64:
        ehdr = ident + struct.pack(
            pre + "HHIQQQIHHHHHH", 3, 183, 1, 0, phoff, 0, 0,
            ehsize, phsize, phnum, 0, 0, 0)
    else:
        ehdr = ident + struct.pack(
            pre + "HHIIIIIHHHHHH", 3, 40, 1, 0, phoff, 0, 0,
            ehsize, phsize, phnum, 0, 0, 0)

    def phdr(p_type, flags, offset, filesz, align=16384):
        if bits == 64:
            return struct.pack(pre + "IIQQQQQQ", p_type, flags,
                               offset, offset, offset, filesz,
                               filesz, align)
        return struct.pack(pre + "IIIIIIII", p_type, offset,
                           offset, offset, filesz, filesz, flags,
                           align)

    phdrs = phdr(1, 5, 0, total)                       # PT_LOAD R+X
    phdrs += phdr(2, 6, body_off, dyn_size, 8)         # PT_DYNAMIC
    if relro:
        phdrs += phdr(0x6474E552, 4, body_off, dyn_size, 1)
    phdrs += phdr(0x6474E551, 6, 0, 0, 16)             # GNU_STACK RW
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


def scan_apk(entries):
    with tempfile.TemporaryDirectory() as td:
        apk = Path(td) / "app.apk"
        with zipfile.ZipFile(apk, "w") as zf:
            zf.writestr("AndroidManifest.xml", manifest_blob())
            for name, blob in entries.items():
                zf.writestr(name, blob)
        return scan_path(apk)


def scan_lib(blob, name="lib/arm64-v8a/libx.so"):
    return scan_apk({name: blob})


class DynamicParseTest(unittest.TestCase):
    def test_full_relro_canary(self):
        elf = parse_elf(make_elf_dynamic())
        self.assertTrue(elf.dynamic.parsed)
        self.assertTrue(elf.dynamic.bind_now)
        self.assertFalse(elf.dynamic.textrel)
        self.assertTrue(elf.dynamic.canary)
        self.assertEqual(elf.dynamic.fortify_imports, 1)

    def test_no_bind_now_no_canary_textrel(self):
        elf = parse_elf(make_elf_dynamic(
            bind_now=False, textrel=True, symbols=("malloc",)))
        self.assertFalse(elf.dynamic.bind_now)
        self.assertTrue(elf.dynamic.textrel)
        self.assertFalse(elf.dynamic.canary)

    def test_gnu_hash_symbol_count(self):
        elf = parse_elf(make_elf_dynamic(gnu_hash=True))
        self.assertTrue(elf.dynamic.canary)

    def test_32bit_dynamic(self):
        elf = parse_elf(make_elf_dynamic(bits=32))
        self.assertTrue(elf.dynamic.parsed)
        self.assertTrue(elf.dynamic.canary)

    def test_truncated_prefix_not_claimed(self):
        blob = make_elf_dynamic(bind_now=False, symbols=())
        # phdrs complete (64 + 4*56), dynamic body cut off
        elf = parse_elf(blob[:300])
        self.assertFalse(elf.dynamic.parsed)
        self.assertIsNone(elf.dynamic.canary)


class HardeningScanTest(unittest.TestCase):
    def test_clean_lib_quiet(self):
        result = scan_lib(make_elf_dynamic())
        for rule in ("AH135", "AH136", "AH137"):
            self.assertEqual(by_rule(result.findings, rule), [], rule)
        meta = result.metadata["native_hardening"]
        self.assertEqual(meta["partial_relro"], [])
        self.assertEqual(meta["no_canary"], [])

    def test_textrel_medium(self):
        result = scan_lib(make_elf_dynamic(textrel=True))
        hits = by_rule(result.findings, "AH135")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertEqual(
            result.metadata["native_hardening"]["textrel"],
            ["lib/arm64-v8a/libx.so"])

    def test_partial_relro_low(self):
        result = scan_lib(make_elf_dynamic(bind_now=False))
        hits = by_rule(result.findings, "AH136")
        self.assertEqual([h.severity for h in hits], ["low"])
        # RELRO segment exists, so AH117 must not also fire
        self.assertEqual(by_rule(result.findings, "AH117"), [])

    def test_no_relro_is_ah117_not_ah136(self):
        result = scan_lib(make_elf_dynamic(
            bind_now=False, relro=False))
        self.assertEqual(len(by_rule(result.findings, "AH117")), 1)
        self.assertEqual(by_rule(result.findings, "AH136"), [])

    def test_no_canary_low(self):
        result = scan_lib(make_elf_dynamic(symbols=("malloc",)))
        hits = by_rule(result.findings, "AH137")
        self.assertEqual([h.severity for h in hits], ["low"])
        self.assertIn("__stack_chk_fail", hits[0].evidence)


class BackgroundModeTest(unittest.TestCase):
    def scan_ipa(self, modes):
        plist = {"CFBundleIdentifier": "com.example.app",
                 "CFBundleName": "App",
                 "CFBundleExecutable": "App",
                 "MinimumOSVersion": "16.0",
                 "UIBackgroundModes": modes}
        # minimal PIE mach-o header
        exe = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0,
                          2, 0, 0, 0x200000, 0)
        with tempfile.TemporaryDirectory() as td:
            ipa = Path(td) / "app.ipa"
            with zipfile.ZipFile(ipa, "w") as zf:
                zf.writestr("Payload/App.app/Info.plist",
                            plistlib.dumps(
                                plist, fmt=plistlib.FMT_BINARY))
                zf.writestr("Payload/App.app/App", exe)
                zf.writestr(
                    "Payload/App.app/_CodeSignature/CodeResources",
                    b"<plist/>")
            return scan_path(ipa)

    def test_location_audio_medium(self):
        result = self.scan_ipa(["location", "audio", "fetch"])
        hits = by_rule(result.findings, "AH138")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("location", hits[0].title)

    def test_voip_low(self):
        hits = by_rule(self.scan_ipa(["voip"]).findings, "AH138")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_fetch_push_quiet(self):
        result = self.scan_ipa(["fetch", "remote-notification"])
        self.assertEqual(by_rule(result.findings, "AH138"), [])

    def test_non_list_quiet(self):
        result = self.scan_ipa("location")
        self.assertEqual(by_rule(result.findings, "AH138"), [])


class EmbeddedPayloadTest(unittest.TestCase):
    def test_assets_apk_medium(self):
        result = scan_apk({"assets/payload.apk": b"PK\x03\x04junk"})
        hits = by_rule(result.findings, "AH139")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("assets/payload.apk", hits[0].evidence)
        self.assertEqual(result.metadata["embedded_payloads"],
                         ["assets/payload.apk"])

    def test_assets_dex_and_jar(self):
        result = scan_apk({"assets/x.dex": b"dex\n035\x00",
                           "res/raw/plugin.jar": b"PK\x03\x04"})
        hits = by_rule(result.findings, "AH139")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertEqual(len(result.metadata["embedded_payloads"]), 2)

    def test_so_outside_lib_low(self):
        result = scan_apk({"assets/libx.so": b"\x7fELFjunk"})
        hits = by_rule(result.findings, "AH139")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_normal_layout_quiet(self):
        result = scan_apk({
            "classes.dex": b"dex\n035\x00",
            "classes2.dex": b"dex\n035\x00",
            "lib/arm64-v8a/libx.so": make_elf_dynamic(),
            "assets/config.json": b"{}"})
        self.assertEqual(by_rule(result.findings, "AH139"), [])
        self.assertEqual(result.metadata["embedded_payloads"], [])


if __name__ == "__main__":
    unittest.main()
