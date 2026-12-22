"""resources.arsc parsing (AH176-AH179).

Until now a manifest reference like android:networkSecurityConfig
="@7f0d0001" was a dead end: the scanner knew *a* config was
referenced but not which res/xml file it named, so it scanned
every plausible candidate and hoped. That both false-positives
(an unreferenced sample config graded as live) and misses the
crafted case (the referenced id resolving to different files
under different configs — a clean default, a cleartext one for
one locale/sdk).

This reads the real table: ResTable header, the global string
pool, each ResTable_package with its type/key string pools, and
every ResTable_type chunk (one per type+config) with its entry
offsets (plain, sparse and offset16 flavours) down to the
Res_value. Complex (map) entries are recorded as present but
their attribute values are not chased — styleables aren't what
the rules need.

Untrusted input rules as everywhere: chunk sizes/offsets are
checked against the containing chunk, counts are capped, and
anything structurally broken raises ArscError so the scanner
can say "not checked" (AH080) instead of guessing.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

from .axml import AxmlError, _parse_string_pool

_CHUNK_STRING_POOL = 0x0001
_CHUNK_TABLE = 0x0002
_CHUNK_PACKAGE = 0x0200
_CHUNK_TYPE = 0x0201
_CHUNK_TYPE_SPEC = 0x0202

_NO_ENTRY = 0xFFFFFFFF
_FLAG_COMPLEX = 0x0001
_FLAG_SPARSE = 0x0001       # ResTable_type.flags
_FLAG_OFFSET16 = 0x0002

# Res_value.dataType
TYPE_NULL = 0x00
TYPE_REFERENCE = 0x01
TYPE_ATTRIBUTE = 0x02
TYPE_STRING = 0x03
TYPE_DYNAMIC_REFERENCE = 0x07

# A fat app's table has ~100k entries across configs. Caps are
# for crafted tables claiming billions, not for real ones.
_MAX_PACKAGES = 64
_MAX_ENTRIES = 2_000_000
_MAX_POOL_CHARS = 64_000_000


class ArscError(ValueError):
    """Not a resource table, or one too broken to trust."""


@dataclass
class ResourceValue:
    res_id: int
    package_id: int
    package_name: str
    type_name: str
    key_name: str
    config: str            # human label: "default", "v24", "fr", ...
    data_type: int
    # str for TYPE_STRING, int for reference/int/bool, None for
    # null/complex entries (present, but no simple value).
    value: object = None


@dataclass
class ResourceTable:
    # (package_id, package_name) per ResTable_package chunk, in
    # file order — duplicates kept, AH179 grades them.
    packages: list[tuple[int, str]] = field(default_factory=list)
    entries: dict[int, list[ResourceValue]] = field(
        default_factory=dict)

    def resolve(self, res_id: int) -> list[ResourceValue]:
        return list(self.entries.get(res_id, ()))

    def find_by_name(self, type_name: str,
                     key_name: str) -> list[ResourceValue]:
        out = []
        for values in self.entries.values():
            for value in values:
                if value.type_name == type_name \
                        and value.key_name == key_name:
                    out.append(value)
        return out

    @property
    def entry_count(self) -> int:
        return sum(len(v) for v in self.entries.values())


def _u16(data: bytes, off: int) -> int:
    if off < 0 or off + 2 > len(data):
        raise ArscError("truncated resources.arsc")
    return struct.unpack_from("<H", data, off)[0]


def _u32(data: bytes, off: int) -> int:
    if off < 0 or off + 4 > len(data):
        raise ArscError("truncated resources.arsc")
    return struct.unpack_from("<I", data, off)[0]


def _chunk_header(data: bytes, off: int, end: int):
    """(type, header_size, size) with the chunk proven to fit
    inside [off, end)."""
    if off + 8 > end:
        raise ArscError("truncated chunk header in resources.arsc")
    ctype, header_size, size = struct.unpack_from("<HHI", data, off)
    if header_size < 8 or size < header_size \
            or off + size > end:
        raise ArscError(
            f"chunk at {off} claims size {size} past its parent")
    return ctype, header_size, size


def _pool(data: bytes, off: int, end: int,
          budget: list[int]) -> list[str]:
    ctype, header_size, size = _chunk_header(data, off, end)
    if ctype != _CHUNK_STRING_POOL:
        raise ArscError(f"expected string pool at {off}, "
                        f"got chunk type {ctype:#x}")
    try:
        return _parse_string_pool(data, off, header_size, size,
                                  budget)
    except AxmlError as exc:
        raise ArscError(str(exc)) from exc


def _config_label(data: bytes, off: int, header_size: int) -> str:
    """Short label from ResTable_config (starts at chunk+20).

    Only the axes a config-hiding trick would use: sdk version,
    locale, density, orientation. A zeroed config is "default".
    Fields past the declared config size read as absent — old
    tables carry shorter configs."""
    cfg = off + 20
    cfg_size = _u32(data, cfg) if cfg + 4 <= off + header_size \
        else 0
    cfg_end = min(cfg + cfg_size, off + header_size)

    def u8(at: int) -> int:
        return data[cfg + at] if cfg + at < cfg_end else 0

    def u16(at: int) -> int:
        return _u16(data, cfg + at) if cfg + at + 2 <= cfg_end \
            else 0

    parts = []
    language = bytes((u8(8), u8(9))).decode("ascii", "ignore") \
        .strip("\x00")
    country = bytes((u8(10), u8(11))).decode("ascii", "ignore") \
        .strip("\x00")
    if language:
        parts.append(language + (f"-r{country}" if country else ""))
    sdk = u16(24)
    if sdk:
        parts.append(f"v{sdk}")
    density = u16(14)
    if density and density != 0xFFFF:
        parts.append(f"{density}dpi")
    orientation = u8(12)
    if orientation == 1:
        parts.append("port")
    elif orientation == 2:
        parts.append("land")
    mcc, mnc = u16(4), u16(6)
    if mcc:
        parts.append(f"mcc{mcc}" + (f"-mnc{mnc}" if mnc else ""))
    return "-".join(parts) if parts else "default"


def _parse_type(data: bytes, off: int, header_size: int,
                size: int, package_id: int, package_name: str,
                type_names: list[str], key_names: list[str],
                global_strings: list[str],
                table: ResourceTable, budget: list[int]) -> None:
    if header_size < 20:
        raise ArscError("ResTable_type header too small")
    type_id = data[off + 8]
    flags = data[off + 9]
    entry_count = _u32(data, off + 12)
    entries_start = _u32(data, off + 16)
    if entry_count > _MAX_ENTRIES:
        raise ArscError(f"implausible entry count {entry_count}")
    if entries_start > size:
        raise ArscError("entriesStart past end of type chunk")
    type_name = type_names[type_id - 1] \
        if 1 <= type_id <= len(type_names) else f"type{type_id}"
    config = _config_label(data, off, header_size)
    chunk_end = off + size
    offsets_at = off + header_size

    # (entry_index, offset-from-entriesStart) pairs, three
    # layouts: sparse (idx,offset u16 pairs), offset16 (u16
    # offsets scaled by 4), plain u32 offsets.
    pairs: list[tuple[int, int]] = []
    if flags & _FLAG_SPARSE:
        if offsets_at + entry_count * 4 > chunk_end:
            raise ArscError("sparse entry table past type chunk")
        for i in range(entry_count):
            idx, scaled = struct.unpack_from(
                "<HH", data, offsets_at + i * 4)
            pairs.append((idx, scaled * 4))
    elif flags & _FLAG_OFFSET16:
        if offsets_at + entry_count * 2 > chunk_end:
            raise ArscError("offset16 table past type chunk")
        for i in range(entry_count):
            scaled = _u16(data, offsets_at + i * 2)
            if scaled != 0xFFFF:
                pairs.append((i, scaled * 4))
    else:
        if offsets_at + entry_count * 4 > chunk_end:
            raise ArscError("entry offset table past type chunk")
        for i in range(entry_count):
            offset = _u32(data, offsets_at + i * 4)
            if offset != _NO_ENTRY:
                pairs.append((i, offset))

    for index, offset in pairs:
        if index > 0xFFFF:
            raise ArscError(f"entry index {index} out of range")
        entry_at = off + entries_start + offset
        if entry_at + 8 > chunk_end:
            raise ArscError("resource entry past type chunk")
        entry_size, entry_flags, key_index = struct.unpack_from(
            "<HHI", data, entry_at)
        if entry_size < 8 or entry_at + entry_size > chunk_end:
            raise ArscError("resource entry size past type chunk")
        key_name = key_names[key_index] \
            if key_index < len(key_names) else f"key{key_index}"
        res_id = (package_id << 24) | (type_id << 16) | index
        budget[0] -= 1
        if budget[0] < 0:
            raise ArscError("resource table has too many entries")
        if entry_flags & _FLAG_COMPLEX:
            # Map entry (styleable/bag): present, no simple value.
            value = ResourceValue(
                res_id, package_id, package_name, type_name,
                key_name, config, TYPE_NULL, None)
            table.entries.setdefault(res_id, []).append(value)
            continue
        value_at = entry_at + entry_size
        if value_at + 8 > chunk_end:
            raise ArscError("resource value past type chunk")
        _vsize, _res0, data_type, raw = struct.unpack_from(
            "<HBBI", data, value_at)
        if data_type == TYPE_STRING:
            resolved: object = global_strings[raw] \
                if raw < len(global_strings) else None
            if resolved is None:
                raise ArscError(
                    "string value index out of global pool")
        elif data_type == TYPE_NULL:
            resolved = None
        else:
            resolved = raw
        table.entries.setdefault(res_id, []).append(ResourceValue(
            res_id, package_id, package_name, type_name,
            key_name, config, data_type, resolved))


def _parse_package(data: bytes, off: int, header_size: int,
                   size: int, global_strings: list[str],
                   table: ResourceTable,
                   budget: list[int]) -> None:
    if header_size < 288:
        raise ArscError("ResTable_package header too small")
    package_id = _u32(data, off + 8)
    # name: char16_t[128], NUL-padded
    raw_name = data[off + 12:off + 12 + 256]
    package_name = raw_name.decode("utf-16-le", "replace") \
        .split("\x00", 1)[0]
    type_strings_off = _u32(data, off + 268)
    key_strings_off = _u32(data, off + 276)
    chunk_end = off + size
    if not (0 < type_strings_off < size) \
            or not (0 < key_strings_off < size):
        raise ArscError("package string pool offset out of range")
    pool_budget = [_MAX_POOL_CHARS]
    type_names = _pool(data, off + type_strings_off, chunk_end,
                       pool_budget)
    key_names = _pool(data, off + key_strings_off, chunk_end,
                      pool_budget)
    table.packages.append((package_id, package_name))

    pos = off + header_size
    while pos + 8 <= chunk_end:
        ctype, sub_header, sub_size = _chunk_header(
            data, pos, chunk_end)
        if ctype == _CHUNK_TYPE:
            _parse_type(data, pos, sub_header, sub_size,
                        package_id, package_name, type_names,
                        key_names, global_strings, table, budget)
        # typeSpec / library / overlayable / pools: skipped by
        # size, their contents aren't needed for resolution.
        pos += sub_size


def parse_resources(blob: bytes) -> ResourceTable:
    """Parse resources.arsc. Raises ArscError on anything
    structurally broken — partial tables are not returned,
    because a half-read table resolving a config reference to
    the wrong file is worse than AH080 "not checked"."""
    if len(blob) < 12:
        raise ArscError("too small for a resource table")
    ctype, header_size, size = _chunk_header(blob, 0, len(blob))
    if ctype != _CHUNK_TABLE:
        raise ArscError(f"not a resource table (chunk {ctype:#x})")
    # Declared size is the table; trailing bytes aren't read by
    # Android either.
    blob = blob[:size]
    package_count = _u32(blob, 8) if header_size >= 12 else 0
    if package_count > _MAX_PACKAGES:
        raise ArscError(f"implausible package count "
                        f"{package_count}")
    table = ResourceTable()
    budget = [_MAX_ENTRIES]
    global_strings: list[str] = []
    pos = header_size
    packages_seen = 0
    while pos + 8 <= size:
        ctype, sub_header, sub_size = _chunk_header(
            blob, pos, size)
        if ctype == _CHUNK_STRING_POOL and not global_strings:
            global_strings = _pool(blob, pos, size,
                                   [_MAX_POOL_CHARS])
        elif ctype == _CHUNK_PACKAGE:
            packages_seen += 1
            if packages_seen > _MAX_PACKAGES:
                raise ArscError("too many package chunks")
            _parse_package(blob, pos, sub_header, sub_size,
                           global_strings, table, budget)
        pos += sub_size
    if not table.packages:
        raise ArscError("resource table has no package chunk")
    return table
