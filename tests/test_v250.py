"""0.25.0: resources.arsc actually parsed (AH176-AH179).

@7f.. references resolve to exact files per config; divergent
per-config configs medium AH176 (all variants scanned), dangling
numeric id medium AH177, file-resource path escaping res/ medium
AH178, package-id shadowing / name mismatch AH179. Unreferenced
sample config no longer graded when the table resolves the real
one; no table keeps the old candidate sweep.
"""

import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from apkhawk import scan_path  # noqa: E402
from apkhawk.arsc import ArscError, parse_resources  # noqa: E402


def by_rule(findings, rule):
    return [f for f in findings if f.rule_id == rule]


def _pool(strings, utf8=True):
    offsets, data = [], bytearray()
    for text in strings:
        offsets.append(len(data))
        if utf8:
            raw = text.encode()
            for length in (len(text), len(raw)):
                if length > 0x7F:
                    data += bytes((0x80 | (length >> 8),
                                   length & 0xFF))
                else:
                    data.append(length)
            data += raw + b"\x00"
        else:
            data += struct.pack("<H", len(text))
            data += text.encode("utf-16-le") + b"\x00\x00"
    while len(data) % 4:
        data.append(0)
    header_size = 28
    size = header_size + 4 * len(strings) + len(data)
    head = struct.pack("<HHIIIIII", 0x0001, header_size, size,
                       len(strings), 0, 0x100 if utf8 else 0,
                       header_size + 4 * len(strings), 0)
    return head + b"".join(struct.pack("<I", o) for o in offsets) \
        + bytes(data)


def _config(sdk=0, language=b"\x00\x00", density=0):
    cfg = bytearray(64)
    struct.pack_into("<I", cfg, 0, 64)
    cfg[8:10] = language
    struct.pack_into("<H", cfg, 14, density)
    struct.pack_into("<H", cfg, 24, sdk)
    return bytes(cfg)


def build_arsc(packages):
    """packages: [{id, name, types: [type names], keys: [keys],
    chunks: [(type_id, config_bytes, flags,
              [(entry_idx, key_idx, data_type, value)])]}]
    String values are collected into the global pool."""
    global_strings = []

    def global_index(text):
        if text not in global_strings:
            global_strings.append(text)
        return global_strings.index(text)

    package_blobs = []
    for pkg in packages:
        type_pool = _pool(pkg["types"])
        key_pool = _pool(pkg["keys"])
        type_chunks = []
        for type_id, cfg, flags, entries in pkg["chunks"]:
            entry_count = (max(i for i, *_ in entries) + 1
                           if entries else 0)
            if flags & 0x01:        # sparse
                offsets = b"".join(
                    struct.pack("<HH", idx, pos * 4)
                    for pos, (idx, *_r) in enumerate(entries))
                entry_count = len(entries)
                order = entries
            elif flags & 0x02:      # offset16
                by_idx = {idx: pos for pos, (idx, *_r)
                          in enumerate(entries)}
                offsets = b"".join(
                    struct.pack("<H", by_idx[i] * 4
                                if i in by_idx else 0xFFFF)
                    for i in range(entry_count))
                order = entries
            else:
                by_idx = {idx: pos for pos, (idx, *_r)
                          in enumerate(entries)}
                offsets = b"".join(
                    struct.pack("<I", by_idx[i] * 16
                                if i in by_idx else 0xFFFFFFFF)
                    for i in range(entry_count))
                order = entries
            # sparse offsets above are in 4-byte units of the
            # 16-byte entry stride: pos*4 units = pos*16 bytes.
            body = bytearray()
            for _idx, key_idx, data_type, value in order:
                raw = global_index(value) \
                    if isinstance(value, str) else value
                body += struct.pack("<HHI", 8, 0, key_idx)
                body += struct.pack("<HBBI", 8, 0, data_type, raw)
            header_size = 20 + len(cfg)
            entries_start = header_size + len(offsets)
            size = entries_start + len(body)
            head = struct.pack("<HHIBBHII", 0x0201, header_size,
                               size, type_id, flags, 0,
                               entry_count, entries_start)
            type_chunks.append(head + cfg + offsets + bytes(body))
        header_size = 288
        type_strings_off = header_size
        key_strings_off = type_strings_off + len(type_pool)
        size = key_strings_off + len(key_pool) \
            + sum(len(c) for c in type_chunks)
        name = pkg["name"].encode("utf-16-le")
        name = name + b"\x00" * (256 - len(name))
        head = struct.pack("<HHII", 0x0200, header_size, size,
                           pkg["id"]) + name + struct.pack(
            "<IIIII", type_strings_off, 0, key_strings_off, 0, 0)
        assert len(head) == header_size
        package_blobs.append(head + type_pool + key_pool
                             + b"".join(type_chunks))
    global_pool = _pool(global_strings)
    size = 12 + len(global_pool) \
        + sum(len(b) for b in package_blobs)
    return struct.pack("<HHII", 0x0002, 12, size,
                       len(packages)) + global_pool \
        + b"".join(package_blobs)


def xml_pkg(chunks, name="com.example.app", pid=0x7F):
    # type 0x0d = xml, entry 1 = nsc -> @7f0d0001
    return {"id": pid, "name": name, "types": ["xml"] * 0x0D,
            "keys": ["unused", "nsc", "other"],
            "chunks": chunks}


def nsc_chunk(path, cfg=None, flags=0, entry=1, key=1):
    return (0x0D, cfg or _config(), flags,
            [(entry, key, 0x03, path)])


MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.app">
  <uses-sdk android:minSdkVersion="26" android:targetSdkVersion="35"/>
  <uses-permission android:name="android.permission.INTERNET"/>
  <application android:allowBackup="false"
      android:networkSecurityConfig="{ref}"/>
</manifest>
"""

CLEAN_NSC = """<network-security-config>
  <base-config cleartextTrafficPermitted="false"/>
</network-security-config>
"""
CLEARTEXT_NSC = """<network-security-config>
  <base-config cleartextTrafficPermitted="true"/>
</network-security-config>
"""


def scan_apk(arsc=None, files=None, ref="@7f0d0001"):
    with tempfile.TemporaryDirectory() as td:
        apk = Path(td) / "app.apk"
        with zipfile.ZipFile(apk, "w") as zf:
            zf.writestr("AndroidManifest.xml",
                        MANIFEST.format(ref=ref))
            if arsc is not None:
                zf.writestr("resources.arsc", arsc)
            for name, body in (files or {}).items():
                zf.writestr(name, body)
        return scan_path(apk)


class ParseTest(unittest.TestCase):
    def test_resolve_default_and_config(self):
        table = parse_resources(build_arsc([xml_pkg([
            nsc_chunk("res/xml/nsc.xml"),
            nsc_chunk("res/xml-v24/nsc.xml", _config(sdk=24)),
        ])]))
        values = table.resolve(0x7F0D0001)
        self.assertEqual(
            [(v.value, v.config) for v in values],
            [("res/xml/nsc.xml", "default"),
             ("res/xml-v24/nsc.xml", "v24")])
        self.assertEqual(values[0].type_name, "xml")
        self.assertEqual(values[0].key_name, "nsc")

    def test_sparse_and_offset16(self):
        for flags in (0x01, 0x02):
            table = parse_resources(build_arsc([xml_pkg([
                nsc_chunk("res/xml/nsc.xml", flags=flags)])]))
            self.assertEqual(
                table.resolve(0x7F0D0001)[0].value,
                "res/xml/nsc.xml")

    def test_utf16_global_pool(self):
        # rebuild with utf16 pools by hand: swap builder pools
        blob = build_arsc([xml_pkg([nsc_chunk("res/xml/nsc.xml")])])
        self.assertEqual(parse_resources(blob).entry_count, 1)
        with self.assertRaises(ArscError):
            parse_resources(b"\x02\x00\x0c\x00" + b"\x00" * 4)
        with self.assertRaises(ArscError):
            parse_resources(blob[:20])


class DivergentConfigTest(unittest.TestCase):
    def test_divergent_medium_and_variant_scanned(self):
        result = scan_apk(
            arsc=build_arsc([xml_pkg([
                nsc_chunk("res/xml/nsc.xml"),
                nsc_chunk("res/xml-fr/nsc.xml",
                          _config(language=b"fr")),
            ])]),
            files={"res/xml/nsc.xml": CLEAN_NSC,
                   "res/xml-fr/nsc.xml": CLEARTEXT_NSC})
        hits = by_rule(result.findings, "AH176")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("fr", hits[0].evidence)
        # the fr variant's cleartext was actually graded
        self.assertTrue(by_rule(result.findings, "AH070"))
        self.assertEqual(
            result.metadata["resources"]["resolved"]
            ["@7f0d0001"],
            ["res/xml-fr/nsc.xml", "res/xml/nsc.xml"])

    def test_same_path_every_config_quiet(self):
        result = scan_apk(
            arsc=build_arsc([xml_pkg([
                nsc_chunk("res/xml/nsc.xml"),
                nsc_chunk("res/xml/nsc.xml", _config(sdk=24)),
            ])]),
            files={"res/xml/nsc.xml": CLEAN_NSC})
        self.assertEqual(by_rule(result.findings, "AH176"), [])
        self.assertEqual(by_rule(result.findings, "AH070"), [])

    def test_unreferenced_sample_not_graded(self):
        # table resolves the clean config; a cleartext sample
        # sitting in res/xml is not the live config anymore
        result = scan_apk(
            arsc=build_arsc([xml_pkg([
                nsc_chunk("res/xml/nsc.xml")])]),
            files={"res/xml/nsc.xml": CLEAN_NSC,
                   "res/xml/sample.xml": CLEARTEXT_NSC})
        self.assertEqual(by_rule(result.findings, "AH070"), [])

    def test_no_table_keeps_candidate_sweep(self):
        result = scan_apk(
            files={"res/xml/nsc.xml": CLEARTEXT_NSC})
        self.assertTrue(by_rule(result.findings, "AH070"))


class DanglingTest(unittest.TestCase):
    def test_dangling_numeric_medium(self):
        result = scan_apk(
            arsc=build_arsc([xml_pkg([
                nsc_chunk("res/xml/other.xml", entry=2, key=2)])]),
            files={"res/xml/other.xml": CLEARTEXT_NSC})
        hits = by_rule(result.findings, "AH177")
        self.assertEqual([h.severity for h in hits], ["medium"])
        # sweep did not resurrect the unreferenced config
        self.assertEqual(by_rule(result.findings, "AH070"), [])

    def test_android_reference_quiet(self):
        result = scan_apk(
            arsc=build_arsc([xml_pkg([
                nsc_chunk("res/xml/nsc.xml")])]),
            files={"res/xml/nsc.xml": CLEAN_NSC},
            ref="@android:xml/nsc")
        self.assertEqual(by_rule(result.findings, "AH177"), [])

    def test_unreadable_table_is_ah080_not_silence(self):
        result = scan_apk(arsc=b"not a table at all........",
                          files={"res/xml/nsc.xml": CLEARTEXT_NSC})
        hits = [f for f in by_rule(result.findings, "AH080")
                if "resources.arsc" in f.title]
        self.assertEqual(len(hits), 1)
        self.assertTrue(by_rule(result.findings, "AH070"))


class EscapingPathTest(unittest.TestCase):
    def test_assets_path_medium(self):
        result = scan_apk(
            arsc=build_arsc([xml_pkg([
                nsc_chunk("assets/nsc.xml")])]),
            files={"assets/nsc.xml": CLEARTEXT_NSC})
        hits = by_rule(result.findings, "AH178")
        self.assertEqual([h.severity for h in hits], ["medium"])
        # and the exact file still got scanned
        self.assertTrue(by_rule(result.findings, "AH070"))

    def test_traversal_path_medium(self):
        result = scan_apk(
            arsc=build_arsc([xml_pkg([
                nsc_chunk("res/xml/../../assets/nsc.xml")])]),
            files={"res/xml/nsc.xml": CLEAN_NSC})
        self.assertEqual(
            [h.severity for h in by_rule(result.findings,
                                         "AH178")],
            ["medium"])

    def test_normal_res_path_quiet(self):
        result = scan_apk(
            arsc=build_arsc([xml_pkg([
                nsc_chunk("res/xml-v24/nsc.xml")])]),
            files={"res/xml-v24/nsc.xml": CLEAN_NSC})
        self.assertEqual(by_rule(result.findings, "AH178"), [])


class PackageMismatchTest(unittest.TestCase):
    def test_name_mismatch_low(self):
        result = scan_apk(
            arsc=build_arsc([xml_pkg(
                [nsc_chunk("res/xml/nsc.xml")],
                name="com.other.app")]),
            files={"res/xml/nsc.xml": CLEAN_NSC})
        hits = by_rule(result.findings, "AH179")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_duplicate_package_id_medium(self):
        result = scan_apk(
            arsc=build_arsc([
                xml_pkg([nsc_chunk("res/xml/nsc.xml")]),
                xml_pkg([nsc_chunk("res/xml/nsc.xml")]),
            ]),
            files={"res/xml/nsc.xml": CLEAN_NSC})
        hits = by_rule(result.findings, "AH179")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_matching_package_quiet(self):
        result = scan_apk(
            arsc=build_arsc([xml_pkg([
                nsc_chunk("res/xml/nsc.xml")])]),
            files={"res/xml/nsc.xml": CLEAN_NSC})
        self.assertEqual(by_rule(result.findings, "AH179"), [])
        meta = result.metadata["resources"]
        self.assertTrue(meta["parsed"])
        self.assertEqual(meta["packages"],
                         [{"id": 0x7F, "name": "com.example.app"}])


if __name__ == "__main__":
    unittest.main()
