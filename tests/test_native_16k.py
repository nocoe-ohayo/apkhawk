"""16 KB page-size readiness: AH113 (ELF PT_LOAD p_align), AH114
(stored .so zip offset), AH115 (couldn't check). Fixtures are
synthetic ELF bytes built with struct — 32/64-bit, LE/BE, good,
bad and malformed — zipped into APKs with a binary manifest."""

import json
import struct
import sys
import tempfile
import unittest
import warnings
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from apkhawk import scan_path  # noqa: E402
from apkhawk.elf import ElfError, parse_elf  # noqa: E402
from apkhawk.report import to_json, to_sarif  # noqa: E402
from axml_builder import build_axml  # noqa: E402

GOOD = ((0, 0, 16384), (16384, 16384, 16384))
BAD_4K = ((0, 0, 4096), (4096, 4096, 4096))


def make_elf(bits=64, endian="little", loads=GOOD, machine=183,
             phoff=None, phentsize=None, phnum=None, pad_after=64):
    """loads: (p_offset, p_vaddr, p_align) per PT_LOAD segment."""
    pre = "<" if endian == "little" else ">"
    ehsize = 64 if bits == 64 else 52
    phsize = 56 if bits == 64 else 32
    phoff = ehsize if phoff is None else phoff
    phentsize = phsize if phentsize is None else phentsize
    phnum = len(loads) if phnum is None else phnum
    ident = b"\x7fELF" + bytes([2 if bits == 64 else 1,
                                1 if endian == "little" else 2,
                                1, 0]) + b"\x00" * 8
    if bits == 64:
        ehdr = ident + struct.pack(
            pre + "HHIQQQIHHHHHH", 3, machine, 1, 0, phoff, 0, 0,
            ehsize, phentsize, phnum, 0, 0, 0)
    else:
        ehdr = ident + struct.pack(
            pre + "HHIIIIIHHHHHH", 3, machine, 1, 0, phoff, 0, 0,
            ehsize, phentsize, phnum, 0, 0, 0)
    phdrs = b""
    for offset, vaddr, align in loads:
        if bits == 64:
            phdrs += struct.pack(pre + "IIQQQQQQ", 1, 5, offset,
                                 vaddr, vaddr, 0x100, 0x100, align)
        else:
            phdrs += struct.pack(pre + "IIIIIIII", 1, offset, vaddr,
                                 vaddr, 0x100, 0x100, 5, align)
    blob = ehdr + b"\x00" * max(0, phoff - len(ehdr)) + phdrs
    return blob + b"\x00" * pad_after


def manifest_blob(target=35, extract=False):
    tree = (
        "manifest",
        {"package": "com.example.fake", "versionCode": 1,
         "versionName": "1.0"},
        [
            ("uses-sdk", {"minSdkVersion": 26,
                          "targetSdkVersion": target}, []),
            ("application",
             {"label": "Fake", "allowBackup": False,
              "extractNativeLibs": extract},
             [("activity", {"name": ".MainActivity",
                            "exported": False}, [])]),
        ],
    )
    return build_axml(tree)


def make_apk(directory, libs, *, target=35, extract=False,
             stored=True, align_offset=None):
    """libs: {entry name: bytes}. align_offset: pad the first lib's
    local-header extra field so its data starts at that modulo
    16384 (0 = 16 KB aligned, 4096 = old 4 KB zipalign style)."""
    apk = Path(directory) / "fake.apk"
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")  # duplicate-name fixture
        with zipfile.ZipFile(apk, "w") as zf:
            zf.writestr("AndroidManifest.xml",
                        manifest_blob(target, extract))
            for name, blob in libs.items():
                info = zipfile.ZipInfo(name)
                info.compress_type = (zipfile.ZIP_STORED if stored
                                      else zipfile.ZIP_DEFLATED)
                if align_offset is not None:
                    here = zf.fp.tell()
                    base = here + 30 + len(name.encode()) + 4
                    pad = (align_offset - base) % 16384
                    info.extra = struct.pack("<HH", 0xFFFF, pad) \
                        + b"\x00" * pad
                    align_offset = None  # first lib only
                zf.writestr(info, blob)
    return apk


def by_rule(result, rule):
    return [f for f in result.findings if f.rule_id == rule]


def data_offset(apk, name):
    """Ground truth from the raw local header, not via the scanner."""
    with zipfile.ZipFile(apk) as zf:
        info = zf.getinfo(name)
    raw = Path(apk).read_bytes()
    name_len, extra_len = struct.unpack_from(
        "<HH", raw, info.header_offset + 26)
    return info.header_offset + 30 + name_len + extra_len


class ElfParseTest(unittest.TestCase):
    def test_64_le_good(self):
        elf = parse_elf(make_elf())
        self.assertEqual((elf.bits, elf.endian), (64, "little"))
        self.assertEqual([s.align for s in elf.loads], [16384, 16384])
        self.assertTrue(all(s.page_16k_ok for s in elf.loads))

    def test_64_be_bad(self):
        elf = parse_elf(make_elf(endian="big", loads=BAD_4K))
        self.assertEqual(elf.endian, "big")
        self.assertFalse(any(s.page_16k_ok for s in elf.loads))

    def test_32_le_and_be(self):
        for endian in ("little", "big"):
            elf = parse_elf(make_elf(bits=32, endian=endian,
                                     loads=BAD_4K, machine=40))
            self.assertEqual(elf.bits, 32)
            self.assertEqual([s.align for s in elf.loads], [4096, 4096])

    def test_align_edge_cases(self):
        cases = [
            ((0, 0, 32768), True),      # bigger page, fine
            ((16384, 16384, 16384), True),
            ((4096, 0, 16384), False),  # align ok, congruence not
            ((0, 0, 24576), False),     # not a power of two
            ((0, 0, 0), False),         # no constraint promised
            ((0, 0, 1), False),
            ((0, 0, 8192), False),
        ]
        for load, ok in cases:
            elf = parse_elf(make_elf(loads=(load,)))
            self.assertEqual(elf.loads[0].page_16k_ok, ok, load)

    def test_malformed_never_crashes(self):
        good = make_elf()
        broken = [
            b"", b"\x7fELF", b"not an elf at all, just text......",
            good[:20],                                   # truncated
            b"\x7fELF" + bytes([9, 1]) + good[6:],       # EI_CLASS
            b"\x7fELF" + bytes([2, 9]) + good[6:],       # EI_DATA
            good[:32] + struct.pack("<Q", 10 ** 6) + good[40:],  # phoff past EOF
            make_elf(phnum=60000),                       # table past EOF
            make_elf(phnum=0xFFFF),                      # PN_XNUM
            make_elf(phentsize=8),                       # too small
            make_elf(phnum=0),                           # no phdrs
            good[:64 + 20],                              # phdr cut off
        ]
        for blob in broken:
            with self.assertRaises(ElfError, msg=blob[:16]):
                parse_elf(blob)


class NativeScanTest(unittest.TestCase):
    def scan(self, libs, **kw):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        apk = make_apk(tmp.name, libs, **kw)
        return apk, scan_path(apk)

    def test_good_lib_stored_aligned_is_ready(self):
        apk, result = self.scan(
            {"lib/arm64-v8a/libok.so": make_elf()},
            align_offset=0)
        self.assertEqual(data_offset(apk, "lib/arm64-v8a/libok.so")
                         % 16384, 0)
        for rule in ("AH113", "AH114", "AH115"):
            self.assertEqual(by_rule(result, rule), [])
        meta = result.metadata["page_size_16k"]
        self.assertEqual(meta["checked_64bit"], 1)
        self.assertEqual(meta["stored_offset_checked"], 1)
        self.assertIs(meta["ready"], True)

    def test_bad_align_target35_is_high(self):
        _, result = self.scan(
            {"lib/arm64-v8a/libold.so": make_elf(loads=BAD_4K)},
            stored=False)
        found = by_rule(result, "AH113")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, "high")
        self.assertIn("p_align=4096", found[0].evidence)
        self.assertEqual(by_rule(result, "AH114"), [])  # compressed
        self.assertIs(result.metadata["page_size_16k"]["ready"], False)

    def test_bad_align_old_target_is_medium(self):
        _, result = self.scan(
            {"lib/arm64-v8a/libold.so": make_elf(loads=BAD_4K)},
            target=34, stored=False)
        self.assertEqual(by_rule(result, "AH113")[0].severity, "medium")

    def test_big_align_but_not_congruent(self):
        _, result = self.scan(
            {"lib/arm64-v8a/libodd.so":
             make_elf(loads=((4096, 0, 16384),))},
            stored=False)
        found = by_rule(result, "AH113")
        self.assertEqual(len(found), 1)
        self.assertIn("congruent", found[0].detail)

    def test_stored_offset_4k_aligned_is_not_16k(self):
        apk, result = self.scan(
            {"lib/arm64-v8a/libok.so": make_elf()},
            align_offset=4096)
        self.assertEqual(data_offset(apk, "lib/arm64-v8a/libok.so")
                         % 16384, 4096)
        found = by_rule(result, "AH114")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, "high")
        self.assertIn("offset % 16384 = 4096", found[0].evidence)
        self.assertEqual(by_rule(result, "AH113"), [])
        self.assertIs(result.metadata["page_size_16k"]["ready"], False)

    def test_extract_native_libs_skips_offset_check(self):
        _, result = self.scan(
            {"lib/arm64-v8a/libok.so": make_elf()},
            extract=True, align_offset=4096)
        self.assertEqual(by_rule(result, "AH114"), [])
        meta = result.metadata["page_size_16k"]
        self.assertEqual(meta["stored_skipped_extract_native_libs"], 1)
        self.assertIs(meta["ready"], True)

    def test_32bit_lib_skipped_entirely(self):
        _, result = self.scan(
            {"lib/armeabi-v7a/libold.so":
             make_elf(bits=32, loads=BAD_4K, machine=40)},
            align_offset=4096)
        for rule in ("AH113", "AH114", "AH115"):
            self.assertEqual(by_rule(result, rule), [])
        meta = result.metadata["page_size_16k"]
        self.assertEqual(meta["skipped_32bit"], 1)
        self.assertIsNone(meta["ready"])  # nothing 64-bit to judge

    def test_bitness_from_elf_header_not_folder(self):
        _, result = self.scan(
            {"lib/arm64-v8a/libactually32.so":
             make_elf(bits=32, loads=BAD_4K, machine=40),
             "lib/armeabi-v7a/libactually64.so":
             make_elf(loads=BAD_4K)},
            stored=False)
        found = by_rule(result, "AH113")
        self.assertEqual(len(found), 1)
        self.assertIn("libactually64.so", found[0].evidence)

    def test_unreadable_libs_are_ah115_info(self):
        _, result = self.scan(
            {"lib/arm64-v8a/libjunk.so": b"hello, not elf" * 8,
             "lib/arm64-v8a/libcut.so": make_elf()[:40],
             "lib/arm64-v8a/libnoload.so":
             make_elf(loads=((0, 0, 16384),))[:64]
             + struct.pack("<IIQQQQQQ", 2, 5, 0, 0, 0, 0, 0, 16384)},
            stored=False)
        found = by_rule(result, "AH115")
        self.assertEqual(len(found), 3)
        self.assertTrue(all(f.severity == "info" for f in found))
        meta = result.metadata["page_size_16k"]
        self.assertEqual(meta["unreadable"], 3)
        self.assertIsNone(meta["ready"])

    def test_mixed_libs(self):
        _, result = self.scan(
            {"lib/arm64-v8a/libok.so": make_elf(),
             "lib/x86_64/libold.so": make_elf(loads=BAD_4K, machine=62),
             "lib/armeabi-v7a/libold.so":
             make_elf(bits=32, loads=BAD_4K, machine=40)},
            stored=False)
        self.assertEqual(len(by_rule(result, "AH113")), 1)
        meta = result.metadata["page_size_16k"]
        self.assertEqual(
            (meta["checked_64bit"], meta["skipped_32bit"]), (2, 1))
        self.assertIs(meta["ready"], False)

    def test_duplicate_bad_lib_reported_once(self):
        blob = make_elf(loads=BAD_4K)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        apk = Path(tmp.name) / "dup.apk"
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with zipfile.ZipFile(apk, "w") as zf:
                zf.writestr("AndroidManifest.xml", manifest_blob())
                zf.writestr("lib/arm64-v8a/libold.so", blob)
                zf.writestr("lib/arm64-v8a/libold.so", blob)
        result = scan_path(apk)
        self.assertEqual(len(by_rule(result, "AH113")), 1)

    def test_so_outside_lib_dir_still_checked(self):
        _, result = self.scan(
            {"assets/libdropped.so": make_elf(loads=BAD_4K)},
            stored=False)
        self.assertEqual(len(by_rule(result, "AH113")), 1)

    def test_no_native_libs_no_noise(self):
        _, result = self.scan({})
        for rule in ("AH113", "AH114", "AH115"):
            self.assertEqual(by_rule(result, rule), [])
        meta = result.metadata["page_size_16k"]
        self.assertEqual(meta["checked_64bit"], 0)
        self.assertIsNone(meta["ready"])

    def test_phdr_table_not_at_offset_64(self):
        _, result = self.scan(
            {"lib/arm64-v8a/libold.so":
             make_elf(loads=BAD_4K, phoff=512)},
            stored=False)
        self.assertEqual(len(by_rule(result, "AH113")), 1)

    def test_big_deflated_lib(self):
        blob = make_elf(loads=BAD_4K, pad_after=300_000)
        _, result = self.scan(
            {"lib/arm64-v8a/libbig.so": blob}, stored=False)
        self.assertEqual(len(by_rule(result, "AH113")), 1)

    def test_json_and_sarif_carry_it(self):
        _, result = self.scan(
            {"lib/arm64-v8a/libold.so": make_elf(loads=BAD_4K)},
            stored=False)
        payload = json.loads(to_json(result))
        self.assertIs(payload["metadata"]["page_size_16k"]["ready"],
                      False)
        sarif = json.loads(to_sarif(result))
        rules = {r["id"] for r in
                 sarif["runs"][0]["tool"]["driver"]["rules"]}
        self.assertIn("AH113", rules)


class SketchyDemoTest(unittest.TestCase):
    def test_sketchy_apk_demo_trips_ah113_ah114(self):
        import importlib.util
        script = (Path(__file__).resolve().parents[1]
                  / "examples" / "make_sketchy_apk.py")
        spec = importlib.util.spec_from_file_location(
            "make_sketchy_apk", script)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as tmp:
            apk = module.build(Path(tmp) / "sketchy.apk")
            result = scan_path(apk)
        self.assertEqual(by_rule(result, "AH113")[0].severity, "high")
        self.assertEqual(by_rule(result, "AH114")[0].severity, "high")
        self.assertEqual(result.score, 0)


if __name__ == "__main__":
    unittest.main()
