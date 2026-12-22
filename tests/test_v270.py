"""0.27.0: ELF property / relocations / GOT geometry.

PT_GNU_PROPERTY present but BTI/PAC (arm64) or IBT/SHSTK
(x86_64) bits missing low AH184; absent segment quiet.
Relocation target in executable PT_LOAD medium AH185 (RW
target quiet). BIND_NOW + RELRO but DT_PLTGOT outside RELRO
medium AH186 (inside quiet). Broken PT_LOAD geometry medium
AH187. Defined strcpy no longer counts as unsafe import.
"""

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


def property_note(machine, features):
    pr_type = 0xC0000000 if machine == 183 else 0xC0000002
    desc = struct.pack("<III", pr_type, 4, features) + b"\x00" * 4
    return struct.pack("<III", 4, len(desc), 5) + b"GNU\x00" + desc


def make_so(*, machine=183, features=3, with_property=True,
            reloc_target=0x10010, pltgot_inside=True,
            symbols=(("__stack_chk_fail", 0),),
            extra_load=None):
    """64-bit LE .so: R+X load over the file, RW bss load at
    0x10000, dynamic+hash+symtab+strtab+rela+property body.
    vaddr == offset in the first load."""
    # body layout first (sizes known), phnum decides body_off
    strtab = b"\x00"
    name_offsets = {}
    for name, _shndx in symbols:
        name_offsets[name] = len(strtab)
        strtab += name.encode() + b"\x00"
    dyn_count = 11
    dyn_size = dyn_count * 16
    hash_blob = struct.pack("<II", 1, len(symbols) + 1) \
        + b"\x00" * (4 + 4 * (len(symbols) + 1))
    symtab = b"\x00" * 24
    for name, shndx in symbols:
        symtab += struct.pack("<IBBHQQ", name_offsets[name],
                              0x12, 0, shndx, 0, 0)
    rela = struct.pack("<QQq", reloc_target, 0x403, 0)
    note = property_note(machine, features) \
        if with_property else b""
    phnum = 5 + (1 if with_property else 0) \
        + (1 if extra_load else 0)
    body_off = 64 + phnum * 56
    dyn_off = body_off
    hash_off = dyn_off + dyn_size
    symtab_off = hash_off + len(hash_blob)
    strtab_off = symtab_off + len(symtab)
    rela_off = strtab_off + len(strtab)
    note_off = rela_off + len(rela)
    total = note_off + len(note)
    pltgot = dyn_off + 8 if pltgot_inside else 0x10000
    dyn_entries = [(5, strtab_off), (6, symtab_off),
                   (10, len(strtab)), (11, 24), (4, hash_off),
                   (24, 0), (3, pltgot), (7, rela_off),
                   (8, len(rela)), (9, 24), (0, 0)]
    dynamic = b"".join(struct.pack("<qQ", tag, value)
                       for tag, value in dyn_entries)
    assert len(dynamic) == dyn_size

    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    ehdr = ident + struct.pack(
        "<HHIQQQIHHHHHH", 3, machine, 1, 0, 64, 0, 0,
        64, 56, phnum, 0, 0, 0)

    def phdr(p_type, flags, offset, vaddr, filesz, memsz=None,
             align=16384):
        return struct.pack(
            "<IIQQQQQQ", p_type, flags, offset, vaddr, vaddr,
            filesz, filesz if memsz is None else memsz, align)

    phdrs = phdr(1, 5, 0, 0, total)                    # LOAD R+X
    phdrs += phdr(1, 6, 0, 0x10000, 0, memsz=0x1000,
                  align=0x1000)                        # LOAD RW bss
    phdrs += phdr(2, 6, dyn_off, dyn_off, dyn_size, align=8)
    phdrs += phdr(0x6474E552, 4, dyn_off, dyn_off, dyn_size,
                  align=1)                             # RELRO
    phdrs += phdr(0x6474E551, 6, 0, 0, 0, align=16)   # GNU_STACK
    if with_property:
        phdrs += phdr(0x6474E553, 4, note_off, note_off,
                      len(note), align=8)              # PROPERTY
    if extra_load:
        phdrs += extra_load
    blob = ehdr + phdrs + dynamic + hash_blob + symtab \
        + strtab + rela + note
    assert len(blob) == total
    return blob


def scan_lib(blob):
    tree = ("manifest",
            {"package": "com.example.app", "versionCode": 1},
            [("uses-sdk", {"minSdkVersion": 26,
                           "targetSdkVersion": 35}, []),
             ("application",
              {"label": "App", "allowBackup": False},
              [("activity", {"name": ".Main",
                             "exported": False}, [])])])
    with tempfile.TemporaryDirectory() as td:
        apk = Path(td) / "app.apk"
        with zipfile.ZipFile(apk, "w") as zf:
            zf.writestr("AndroidManifest.xml", build_axml(tree))
            zf.writestr("lib/arm64-v8a/libx.so", blob)
        return scan_path(apk)


class BranchProtectionTest(unittest.TestCase):
    def test_bti_pac_present_quiet(self):
        result = scan_lib(make_so(features=3))
        self.assertEqual(by_rule(result.findings, "AH184"), [])

    def test_missing_pac_low(self):
        result = scan_lib(make_so(features=1))
        hits = by_rule(result.findings, "AH184")
        self.assertEqual([h.severity for h in hits], ["low"])
        self.assertIn("PAC", hits[0].evidence)

    def test_no_feature_bits_low(self):
        result = scan_lib(make_so(features=0))
        self.assertEqual(len(by_rule(result.findings, "AH184")), 1)

    def test_absent_property_segment_quiet(self):
        result = scan_lib(make_so(with_property=False))
        self.assertEqual(by_rule(result.findings, "AH184"), [])

    def test_x86_ibt_shstk(self):
        elf = parse_elf(make_so(machine=62, features=1))
        self.assertTrue(elf.gnu_property_parsed)
        self.assertEqual(elf.gnu_features, 1)
        result = scan_lib(make_so(machine=62, features=1))
        hits = by_rule(result.findings, "AH184")
        self.assertEqual(len(hits), 1)
        self.assertIn("SHSTK", hits[0].evidence)


class TextRelocationTest(unittest.TestCase):
    def test_reloc_into_exec_load_medium(self):
        result = scan_lib(make_so(reloc_target=0x200))
        hits = by_rule(result.findings, "AH185")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("0x200", hits[0].evidence)

    def test_reloc_into_rw_load_quiet(self):
        result = scan_lib(make_so(reloc_target=0x10010))
        self.assertEqual(by_rule(result.findings, "AH185"), [])


class GotOutsideRelroTest(unittest.TestCase):
    def test_pltgot_outside_medium(self):
        result = scan_lib(make_so(pltgot_inside=False))
        hits = by_rule(result.findings, "AH186")
        self.assertEqual([h.severity for h in hits], ["medium"])
        # full RELRO on paper: AH136 must not also fire
        self.assertEqual(by_rule(result.findings, "AH136"), [])

    def test_pltgot_inside_quiet(self):
        result = scan_lib(make_so(pltgot_inside=True))
        self.assertEqual(by_rule(result.findings, "AH186"), [])


class LoadGeometryTest(unittest.TestCase):
    def _extra(self, offset, vaddr, filesz, memsz, align):
        return struct.pack("<IIQQQQQQ", 1, 4, offset, vaddr,
                           vaddr, filesz, memsz, align)

    def test_filesz_over_memsz_medium(self):
        result = scan_lib(make_so(extra_load=self._extra(
            0, 0x20000, 0x200, 0x100, 0x1000)))
        hits = by_rule(result.findings, "AH187")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("filesz", hits[0].evidence)

    def test_past_eof_medium(self):
        result = scan_lib(make_so(extra_load=self._extra(
            0x8000, 0x20000, 0x100, 0x100, 0x1000)))
        hits = by_rule(result.findings, "AH187")
        self.assertEqual(len(hits), 1)
        self.assertIn("past EOF", hits[0].evidence)

    def test_incongruent_medium(self):
        result = scan_lib(make_so(extra_load=self._extra(
            0x100, 0x20000, 0x10, 0x10, 0x1000)))
        hits = by_rule(result.findings, "AH187")
        self.assertEqual(len(hits), 1)
        self.assertIn("congruent", hits[0].evidence)

    def test_good_geometry_quiet(self):
        result = scan_lib(make_so())
        self.assertEqual(by_rule(result.findings, "AH187"), [])


class DefinedSymbolTest(unittest.TestCase):
    def test_defined_strcpy_not_import(self):
        result = scan_lib(make_so(symbols=(
            ("__stack_chk_fail", 0), ("strcpy", 1))))
        self.assertEqual(by_rule(result.findings, "AH149"), [])

    def test_undefined_strcpy_still_import(self):
        result = scan_lib(make_so(symbols=(
            ("__stack_chk_fail", 0), ("strcpy", 0))))
        self.assertEqual(len(by_rule(result.findings, "AH149")), 1)


if __name__ == "__main__":
    unittest.main()
