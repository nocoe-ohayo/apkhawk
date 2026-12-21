"""Parsers for AndroidManifest.xml, both plain XML and binary AXML.

Real APKs ship the manifest in Android's binary XML format, so a scanner
that only understands text XML is useless on an actual .apk. The binary
parser here is hand-rolled (no dependencies) and only implements the
chunks a manifest actually contains: string pools, the resource map and
start/end element + namespace nodes.
"""

from __future__ import annotations

import struct
import xml.etree.ElementTree as ET

from .models import ElementNode

# Chunk types (ResChunk_header.type)
_CHUNK_STRING_POOL = 0x0001
_CHUNK_RESOURCE_MAP = 0x0180
_CHUNK_START_NAMESPACE = 0x0100
_CHUNK_END_NAMESPACE = 0x0101
_CHUNK_START_ELEMENT = 0x0102
_CHUNK_END_ELEMENT = 0x0103
_CHUNK_CDATA = 0x0104

_UTF8_FLAG = 0x100
_NO_INDEX = 0xFFFFFFFF

ANDROID_NS = "http://schemas.android.com/apk/res/android"

# A manifest is small. These caps turn a crafted AXML (string_count
# claiming billions, 100k nested elements) into a clean AxmlError
# instead of a struct.error traceback or a memory blow-up.
_MAX_STRINGS = 1_000_000
_MAX_DEPTH = 512
_MAX_ATTRS = 4096
# string-count cap alone wasn't enough btw: a million offsets can all
# point at the same long string (or at overlapping suffixes of it)
# and the decoder happily copies it a million times. cap the total
# decoded chars across the whole doc, not just per pool.
_MAX_POOL_CHARS = 8_000_000
_MAX_STRING_CHARS = 1_000_000
_MAX_ELEMENTS = 200_000
# CDATA chunks can each re-reference one long pool string; appending
# it per chunk is quadratic copying and unbounded text from a small
# file (5000 chunks x 60k string = 300MB from 200KB). Cap the total
# text a document can accumulate, and join parts once at the end.
_MAX_TEXT_CHARS = 1_000_000

# Boolean attrs where, if a crafted AXML repeats the attribute, the
# dangerous value wins. Which copy Android honours is undocumented;
# a scanner that picks the benign one is a hiding place.
_DANGER_TRUE_ATTRS = {
    "debuggable", "testOnly", "usesCleartextTraffic",
    "requestLegacyExternalStorage", "allowBackup", "exported",
    "grantUriPermissions", "cleartextTrafficPermitted", "enabled",
}

# Typed value data types we care about
_TYPE_REFERENCE = 0x01
_TYPE_ATTRIBUTE = 0x02
_TYPE_STRING = 0x03
_TYPE_FLOAT = 0x04
_TYPE_INT_DEC = 0x10
_TYPE_INT_HEX = 0x11
_TYPE_BOOLEAN = 0x12
_TYPE_COLOR_ARGB8 = 0x1C
_TYPE_COLOR_RGB8 = 0x1D

# Fallback names for android.R.attr ids, used only if a name is missing
# from the string pool (rare, but cheap insurance).
_ATTR_NAMES = {
    0x01010000: "theme",
    0x01010001: "label",
    0x01010002: "icon",
    0x01010003: "name",
    0x01010006: "permission",
    0x01010007: "readPermission",
    0x01010008: "writePermission",
    0x01010009: "protectionLevel",
    0x0101000E: "enabled",
    0x0101000F: "debuggable",
    0x01010010: "exported",
    0x01010011: "process",
    0x0101020C: "minSdkVersion",
    0x01010270: "targetSdkVersion",
    0x01010271: "maxSdkVersion",
    0x0101021B: "versionCode",
    0x0101021C: "versionName",
    0x01010280: "allowBackup",
    0x010104EC: "usesCleartextTraffic",
    0x01010527: "networkSecurityConfig",
    0x0101001D: "authorities",
    0x0101001E: "grantUriPermissions",
    0x010102AF: "testOnly",
    0x0101053D: "requestLegacyExternalStorage",
}


class AxmlError(ValueError):
    pass


def _u16(data: bytes, off: int) -> int:
    if off < 0 or off + 2 > len(data):
        raise AxmlError("truncated binary XML")
    return struct.unpack_from("<H", data, off)[0]


def _u32(data: bytes, off: int) -> int:
    if off < 0 or off + 4 > len(data):
        raise AxmlError("truncated binary XML")
    return struct.unpack_from("<I", data, off)[0]


def _parse_string_pool(data: bytes, off: int, header_size: int,
                       chunk_size: int, budget: list[int]) -> list[str]:
    # budget is a one-item list so repeat pools in one file share it
    if header_size < 28 or off + 28 > len(data):
        raise AxmlError("truncated string pool")
    string_count = _u32(data, off + 8)
    if string_count > _MAX_STRINGS:
        raise AxmlError(f"implausible string pool size: {string_count}")
    flags = _u32(data, off + 16)
    strings_start = _u32(data, off + 20)
    utf8 = bool(flags & _UTF8_FLAG)
    chunk_end = off + chunk_size
    offsets_at = off + header_size
    if offsets_at + string_count * 4 > chunk_end:
        raise AxmlError("string pool offsets run past end of chunk")
    if string_count and not (header_size <= strings_start < chunk_size):
        raise AxmlError("string pool data starts outside its chunk")
    strings: list[str] = []
    cache: dict[int, str] = {}   # same offset again? reuse, don't recopy
    for i in range(string_count):
        pos = off + strings_start + _u32(data, offsets_at + i * 4)
        if pos in cache:
            strings.append(cache[pos])
            continue
        if not (off + strings_start <= pos < chunk_end):
            raise AxmlError("string offset runs past end of pool")
        s = (_read_utf8_string(data, pos, chunk_end) if utf8
             else _read_utf16_string(data, pos, chunk_end))
        budget[0] -= len(s)
        if budget[0] < 0:
            raise AxmlError("string pool decodes to too much text")
        cache[pos] = s
        strings.append(s)
    return strings


def _read_utf8_string(data: bytes, pos: int, end: int) -> str:
    # Two length fields (utf16 length, then utf8 length), each 1 or
    # 2 bytes. Actually use the utf8 one — scanning for the NUL let a
    # missing terminator drag in the rest of the file.
    lengths = []
    for _ in range(2):
        if pos >= end:
            raise AxmlError("truncated utf8 string in pool")
        first = data[pos]
        if first & 0x80:
            if pos + 1 >= end:
                raise AxmlError("truncated utf8 string in pool")
            lengths.append(((first & 0x7F) << 8) | data[pos + 1])
            pos += 2
        else:
            lengths.append(first)
            pos += 1
    size = lengths[1]
    if size > _MAX_STRING_CHARS or pos + size > end:
        raise AxmlError("utf8 string in pool is implausibly long")
    return data[pos:pos + size].decode("utf-8", errors="replace")


def _read_utf16_string(data: bytes, pos: int, end: int) -> str:
    if pos + 2 > end:
        raise AxmlError("truncated utf16 string in pool")
    length = _u16(data, pos)
    pos += 2
    if length & 0x8000:
        if pos + 2 > end:
            raise AxmlError("truncated utf16 string in pool")
        length = ((length & 0x7FFF) << 16) | _u16(data, pos)
        pos += 2
    if length > _MAX_STRING_CHARS or pos + length * 2 > end:
        raise AxmlError("utf16 string in pool is implausibly long")
    return data[pos:pos + length * 2].decode("utf-16-le",
                                              errors="replace")


def _typed_value(data_type: int, value: int, strings: list[str], raw_index: int):
    if data_type == _TYPE_STRING:
        idx = value if value != _NO_INDEX else raw_index
        if not 0 <= idx < len(strings):
            raise AxmlError("string attribute value index out of range")
        return strings[idx]
    if data_type == _TYPE_BOOLEAN:
        return value != 0
    if data_type in (_TYPE_INT_DEC, _TYPE_INT_HEX):
        return struct.unpack("<i", struct.pack("<I", value))[0]
    if data_type == _TYPE_FLOAT:
        return struct.unpack("<f", struct.pack("<I", value))[0]
    if data_type in (_TYPE_REFERENCE, _TYPE_ATTRIBUTE):
        return f"@{value:08x}"
    if data_type in (_TYPE_COLOR_ARGB8, _TYPE_COLOR_RGB8):
        return f"#{value:08x}"
    if raw_index != _NO_INDEX and raw_index < len(strings):
        return strings[raw_index]
    return value


def parse_binary_axml(data: bytes) -> ElementNode:
    if len(data) < 8 or _u16(data, 0) != 0x0003:
        raise AxmlError("not a binary Android XML file")
    # The header declares the document size; bytes past it are not
    # part of the document Android reads, so don't scan them either
    # (appended chunks used to fabricate/hide elements).
    declared = _u32(data, 4)
    if declared < 8 or declared > len(data):
        raise AxmlError("binary XML size field does not fit the file")
    data = data[:declared]
    strings: list[str] = []
    seen_string_pool = False
    seen_resource_map = False
    resource_map: list[int] = []
    root: ElementNode | None = None
    stack: list[ElementNode] = []
    pool_budget = [_MAX_POOL_CHARS]
    elements = 0
    text_parts: dict[int, list[str]] = {}
    text_chars = 0

    off = 8
    while off + 8 <= len(data):
        chunk_type = _u16(data, off)
        header_size = _u16(data, off + 2)
        chunk_size = _u32(data, off + 4)
        if chunk_size < 8 or header_size < 8 or header_size > chunk_size \
                or off + chunk_size > len(data):
            raise AxmlError("malformed chunk header in binary XML")

        if chunk_type == _CHUNK_STRING_POOL:
            # One pool per document. A second pool mid-document
            # used to silently replace the first, so elements
            # after it resolved names/values through strings
            # Android (which reads one pool) never sees — a clean
            # first half hiding a debuggable second half, or the
            # reverse. Refuse instead of guessing which pool wins.
            if seen_string_pool:
                raise AxmlError("binary XML has more than one string pool")
            seen_string_pool = True
            strings = _parse_string_pool(data, off, header_size,
                                         chunk_size, pool_budget)
        elif chunk_type == _CHUNK_RESOURCE_MAP:
            if seen_resource_map:
                raise AxmlError("binary XML has more than one resource map")
            seen_resource_map = True
            count = (chunk_size - header_size) // 4
            resource_map = [_u32(data, off + header_size + i * 4) for i in range(count)]
        elif chunk_type == _CHUNK_START_ELEMENT:
            elements += 1
            if elements > _MAX_ELEMENTS:
                raise AxmlError("binary XML has implausibly many elements")
            if len(stack) >= _MAX_DEPTH:
                raise AxmlError("binary XML nested too deeply")
            if root is not None and not stack:
                # A second root is not a document Android reads as
                # one manifest; silently dropping it hid whichever
                # copy the reader actually used.
                raise AxmlError("binary XML has more than one root element")
            node = _parse_start_element(data, off, header_size,
                                        chunk_size, strings, resource_map)
            if stack:
                stack[-1].children.append(node)
            else:
                root = node
            stack.append(node)
        elif chunk_type == _CHUNK_END_ELEMENT:
            if chunk_size < 24 or not stack:
                raise AxmlError("unbalanced end element in binary XML")
            name_index = _u32(data, off + 20)
            if name_index >= len(strings) \
                    or strings[name_index] != stack[-1].name.split("}", 1)[-1]:
                raise AxmlError("mismatched end element in binary XML")
            stack.pop()
        elif chunk_type == _CHUNK_CDATA:
            if not stack or chunk_size < 28:
                raise AxmlError("CDATA outside an element in binary XML")
            idx = _u32(data, off + 16)
            if idx >= len(strings):
                raise AxmlError("CDATA string index out of range")
            text_chars += len(strings[idx])
            if text_chars > _MAX_TEXT_CHARS:
                raise AxmlError("binary XML text decodes to too much text")
            text_parts.setdefault(id(stack[-1]), []).append(strings[idx])
        # Namespace chunks need no bookkeeping: each attribute carries
        # its namespace URI string index directly (see below).
        off += chunk_size
    if off != len(data):
        raise AxmlError("trailing partial chunk in binary XML")
    if stack:
        raise AxmlError("binary XML ends inside an element")
    if root is None:
        raise AxmlError("no root element found in binary XML")
    if text_parts:
        for node in root.walk():
            parts = text_parts.get(id(node))
            if parts:
                node.text = "".join(parts)
    return root


def _parse_start_element(
    data: bytes, off: int, header_size: int, chunk_size: int,
    strings: list[str], resource_map: list[int]
) -> ElementNode:
    # node header (16) + attrExt: ns, name, attrStart, attrSize, attrCount...
    # Everything must fit inside this chunk: attrs used to be read
    # from whatever bytes followed, so a chunk declaring itself
    # 8 bytes long could still carry a full attribute list borrowed
    # from the next chunk.
    if header_size < 16 or chunk_size < 36:
        raise AxmlError("truncated start element in binary XML")
    ns_index = _u32(data, off + 16)
    name_index = _u32(data, off + 20)
    attr_start = _u16(data, off + 24)
    attr_size = _u16(data, off + 26)
    attr_count = _u16(data, off + 28)
    if name_index >= len(strings) or not strings[name_index]:
        raise AxmlError("element name index out of range in binary XML")
    name = strings[name_index]
    if ns_index != _NO_INDEX:
        uri = strings[ns_index] if ns_index < len(strings) else None
        if uri is None:
            name = f"{{unknown-namespace}}{name}"
        elif uri and uri != ANDROID_NS:
            name = f"{{{uri}}}{name}"

    if attr_count > _MAX_ATTRS:
        raise AxmlError(f"implausible attribute count: {attr_count}")
    if attr_count:
        if attr_size < 20 or attr_start < 20:
            raise AxmlError("malformed attribute layout in binary XML")
        attrs_end = 16 + attr_start + attr_count * attr_size
        if attrs_end > chunk_size:
            raise AxmlError("attributes run past end of element chunk")
    attrs: dict[str, object] = {}
    attrs_at = off + 16 + attr_start
    for i in range(attr_count):
        at = attrs_at + i * attr_size
        # Attribute layout: ns, name, rawValue, typedValue. The ns
        # index points at the namespace URI string. Dropping it meant
        # foo:debuggable="false" overwrote android:debuggable="true"
        # (and a lone foo:debuggable=true false-positived). Only the
        # android namespace (or none) gets the bare name checks look
        # for; anything else stays qualified and inert. An ns index
        # pointing outside the pool is unknown, not "android".
        attr_ns_index = _u32(data, at)
        attr_name_index = _u32(data, at + 4)
        raw_index = _u32(data, at + 8)
        data_type = data[at + 15]
        value = _u32(data, at + 16)
        if attr_name_index < len(strings) and strings[attr_name_index]:
            attr_name = strings[attr_name_index]
        elif attr_name_index < len(resource_map):
            attr_name = _ATTR_NAMES.get(resource_map[attr_name_index], f"attr_{attr_name_index}")
        else:
            attr_name = f"attr_{attr_name_index}"
        if attr_ns_index != _NO_INDEX:
            uri = strings[attr_ns_index] \
                if attr_ns_index < len(strings) else None
            if uri is None:
                attr_name = f"{{unknown-namespace}}{attr_name}"
            elif uri != ANDROID_NS:
                attr_name = f"{{{uri}}}{attr_name}"
        new_value = _typed_value(data_type, value, strings, raw_index)
        if attr_name in attrs:
            # Repeated attribute: keep the dangerous reading (see
            # _DANGER_TRUE_ATTRS), an empty permission guard over a
            # named one, otherwise the first copy.
            if attr_name in _DANGER_TRUE_ATTRS and (
                    new_value is True or str(new_value).lower() == "true"):
                attrs[attr_name] = True
            elif attr_name in ("permission", "readPermission",
                               "writePermission") and not str(new_value):
                attrs[attr_name] = new_value
            continue
        attrs[attr_name] = new_value
    return ElementNode(name=name, attrs=attrs)


def _strip_ns(tag: str) -> str:
    # Same rule as attributes and binary elements: only the android
    # namespace (or none) is a manifest element. <evil:application>
    # is not <application>, and treating it as one let a clean fake
    # shadow the real element (or a fake debuggable false-positive).
    if tag.startswith("{"):
        uri, _, local = tag[1:].partition("}")
        return local if uri == ANDROID_NS else tag
    return tag


def _attr_key(key: str) -> str:
    """Bare name only for android-namespace (or un-namespaced) attrs.
    ET renders foo:debuggable as {foo-uri}debuggable; stripping every
    namespace let it overwrite android:debuggable depending on order."""
    if key.startswith("{"):
        uri, _, local = key[1:].partition("}")
        return local if uri == ANDROID_NS else key
    return key


def _xml_text_candidates(data: bytes) -> list[str]:
    """Decodings expat might apply, for the DOCTYPE check below.
    Checking only the raw bytes missed UTF-16/32 documents: the
    ASCII needle never appears in UTF-16 bytes, so an entity
    bomb encoded as UTF-16 sailed through and expanded."""
    candidates = [data.decode("utf-8", errors="ignore")]
    if data.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        candidates.append(data.decode("utf-32", errors="ignore"))
    elif data.startswith((b"\xff\xfe", b"\xfe\xff")) \
            or data[:4] == b"<\x00?\x00":
        candidates.append(data.decode("utf-16", errors="ignore"))
    elif data[:4] == b"\x00<\x00?":
        candidates.append(data.decode("utf-16-be", errors="ignore"))
    elif b"\x00" in data[:64]:
        # No BOM but NULs up front: expat sniffs UTF-16 from the
        # <?xml pattern, try both endiannesses.
        candidates.append(data.decode("utf-16-le", errors="ignore"))
        candidates.append(data.decode("utf-16-be", errors="ignore"))
    return candidates


def _has_doctype(data: bytes) -> bool:
    import re

    for text in _xml_text_candidates(data):
        # A DOCTYPE mentioned inside a comment or CDATA is not a
        # DOCTYPE; rejecting those was a plain false positive on
        # manifests that merely talk about one.
        stripped = re.sub(r"<!--.*?-->|<!\[CDATA\[.*?\]\]>", "",
                          text, flags=re.DOTALL)
        if "<!ENTITY" in stripped or "<!DOCTYPE" in stripped:
            return True
    return False


def parse_plain_xml(data: bytes) -> ElementNode:
    # A manifest/NSC never needs a DTD. Internal entities are an
    # expansion bomb (expat will happily turn 1KB of <!ENTITY> into
    # megabytes of label text), so refuse them outright instead of
    # parsing first and measuring later.
    if _has_doctype(data):
        raise AxmlError("XML with a DOCTYPE/DTD is not a manifest")
    try:
        root = ET.fromstring(data)
    except (ET.ParseError, ValueError, RecursionError) as exc:
        raise AxmlError(f"could not parse XML: {exc}") from exc

    # Iterative conversion: deeply nested XML must hit our depth cap,
    # not Python's recursion limit (RecursionError traceback, exit 1).
    def convert(el: ET.Element) -> ElementNode:
        return ElementNode(
            name=_strip_ns(el.tag),
            attrs={_attr_key(k): v for k, v in el.attrib.items()},
            text=(el.text or "").strip(),
        )

    root_node = convert(root)
    stack: list[tuple[ET.Element, ElementNode, int]] = [(root, root_node, 0)]
    count = 0
    while stack:
        el, node, depth = stack.pop()
        count += 1
        if count > _MAX_ELEMENTS:
            raise AxmlError("XML has implausibly many elements")
        if depth > _MAX_DEPTH:
            raise AxmlError("XML nested too deeply")
        for child in el:
            child_node = convert(child)
            node.children.append(child_node)
            stack.append((child, child_node, depth + 1))
    return root_node


def parse_xml_bytes(data: bytes) -> ElementNode:
    """Parse either flavour of Android XML; sniffed from the first bytes."""
    if len(data) >= 4 and data[:2] == b"\x03\x00" and data[2:4] == b"\x08\x00":
        return parse_binary_axml(data)
    return parse_plain_xml(data)
