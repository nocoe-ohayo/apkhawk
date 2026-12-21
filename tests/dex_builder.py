"""Build small but structurally real dex files for tests.

Same idea as axml_builder: no sample binaries in the repo, tests
assemble the exact id tables they want to exercise. The output
follows the dex layout (sorted string/type/field/method ids, real
header, Adler-32 checksum + SHA-1 signature) so the fixture would
also satisfy dexdump, not just our parser.
"""

from __future__ import annotations

import hashlib
import struct
import zlib


def _uleb128(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def build_dex(*, methods=(), fields=(), types=(), strings=(),
              classes=()) -> bytes:
    """methods/fields: (owner_descriptor, name) pairs.
    types: extra type descriptors to reference.
    strings: extra string constants.
    classes: (descriptor, superclass_descriptor, [interface, ...])
    or (..., access_flags) defined classes."""
    all_strings = {"V", "Ljava/lang/Object;"}
    all_types = {"V", "Ljava/lang/Object;"}
    for owner, name in list(methods) + list(fields):
        all_types.add(owner)
        all_strings.add(name)
    for descriptor in types:
        all_types.add(descriptor)
    for entry in classes:
        descriptor, superclass, interfaces = entry[:3]
        all_types.add(descriptor)
        all_types.add(superclass)
        all_types.update(interfaces)
    all_strings.update(all_types)
    all_strings.update(strings)

    string_list = sorted(all_strings)
    string_index = {s: i for i, s in enumerate(string_list)}
    type_list = sorted(all_types, key=lambda t: string_index[t])
    type_index = {t: i for i, t in enumerate(type_list)}

    # one proto: ()V, shorty "V"
    proto_ids = [(string_index["V"], type_index["V"], 0)]
    field_ids = sorted(
        (type_index[owner], type_index["V"], string_index[name])
        for owner, name in fields)
    method_ids = sorted(
        (type_index[owner], 0, string_index[name])
        for owner, name in methods)
    class_defs = sorted(
        (type_index[entry[0]], type_index[entry[1]],
         [type_index[i] for i in entry[2]],
         entry[3] if len(entry) > 3 else 0x1)
        for entry in classes)

    header_size = 112
    string_ids_off = header_size
    type_ids_off = string_ids_off + 4 * len(string_list)
    proto_ids_off = type_ids_off + 4 * len(type_list)
    field_ids_off = proto_ids_off + 12 * len(proto_ids)
    method_ids_off = field_ids_off + 8 * len(field_ids)
    class_defs_off = method_ids_off + 8 * len(method_ids)
    data_off = class_defs_off + 32 * len(class_defs)

    # data section: string data first, then interface type_lists
    data = bytearray()
    string_offsets = []
    for text in string_list:
        string_offsets.append(data_off + len(data))
        encoded = text.encode("utf-8")
        data += _uleb128(len(text)) + encoded + b"\x00"
    interface_offsets = []
    for _descriptor, _super, interfaces, _access in class_defs:
        if not interfaces:
            interface_offsets.append(0)
            continue
        if (data_off + len(data)) % 4:
            data += b"\x00" * (4 - (data_off + len(data)) % 4)
        interface_offsets.append(data_off + len(data))
        data += struct.pack("<I", len(interfaces))
        for type_idx in interfaces:
            data += struct.pack("<H", type_idx)

    file_size = data_off + len(data)
    header = bytearray(header_size)
    header[0:8] = b"dex\n035\x00"
    struct.pack_into(
        "<20I", header, 32,
        file_size, header_size, 0x12345678,
        0, 0, 0,                                    # link, map
        len(string_list), string_ids_off,
        len(type_list), type_ids_off,
        len(proto_ids), proto_ids_off,
        len(field_ids), field_ids_off,
        len(method_ids), method_ids_off,
        len(class_defs), class_defs_off,
        len(data), data_off)

    body = bytearray()
    for off in string_offsets:
        body += struct.pack("<I", off)
    for descriptor in type_list:
        body += struct.pack("<I", string_index[descriptor])
    for shorty_idx, return_idx, params_off in proto_ids:
        body += struct.pack("<III", shorty_idx, return_idx, params_off)
    for class_idx, type_idx, name_idx in field_ids:
        body += struct.pack("<HHI", class_idx, type_idx, name_idx)
    for class_idx, proto_idx, name_idx in method_ids:
        body += struct.pack("<HHI", class_idx, proto_idx, name_idx)
    for (class_idx, super_idx, _ifaces, access), interfaces_off in zip(
            class_defs, interface_offsets):
        body += struct.pack(
            "<IIIIIIII", class_idx, access, super_idx, interfaces_off,
            0, 0, 0, 0)  # source_file, annotations, class_data, static
    assert header_size + len(body) == data_off
    blob = bytes(header) + bytes(body) + bytes(data)
    assert len(blob) == file_size

    # signature = SHA-1 of everything past magic+checksum+signature,
    # checksum = Adler-32 of everything past magic+checksum
    blob = bytearray(blob)
    blob[12:32] = hashlib.sha1(blob[32:]).digest()
    struct.pack_into("<I", blob, 8, zlib.adler32(blob[12:]) & 0xFFFFFFFF)
    return bytes(blob)
