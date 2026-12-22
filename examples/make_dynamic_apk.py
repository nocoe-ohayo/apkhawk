#!/usr/bin/env python3
"""Build dynamic.apk: sketchy flashlight, now with dex refs.

Same manifest as sketchy-manifest.xml, plus a classes.dex whose
id tables reference the dangerous stuff: Runtime.exec, a su
string next to it, DexClassLoader, WebView JS bridge, DES/ECB
string next to Cipher.getInstance, content://sms next to a
ContentResolver query, SmsManager send. That's the input the
frida/logcat demo needs:

    python3 examples/make_dynamic_apk.py
    apkhawk dynamic.apk
    apkhawk frida dynamic.apk -o hooks.js
    apkhawk logcat dynamic.apk examples/sample-logcat.txt

Honest bit, same as make_sketchy_apk.py: manifest is plain xml
and the dex is id tables only, no code, no class defs. Android
would not install or run this. apkhawk reads references, and
references are what's in here. The frida script it generates
is for a real app on your own device, not for this file.
"""

import hashlib
import struct
import sys
import zipfile
import zlib
from pathlib import Path

METHODS = [
    ("Ljava/lang/Runtime;", "exec"),
    ("Ldalvik/system/DexClassLoader;", "<init>"),
    ("Landroid/webkit/WebView;", "addJavascriptInterface"),
    ("Landroid/webkit/WebSettings;", "setJavaScriptEnabled"),
    ("Ljavax/crypto/Cipher;", "getInstance"),
    ("Landroid/content/ContentResolver;", "query"),
    ("Landroid/telephony/SmsManager;", "sendTextMessage"),
]
STRINGS = [
    "/system/bin/su",
    "DES/ECB/PKCS5Padding",
    "content://sms/inbox",
]


def _uleb128(value):
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def build_dex():
    """Smallest honest dex: sorted string/type/method id tables,
    one ()V proto, real header + checksum. No code items."""
    all_strings = {"V", "Ljava/lang/Object;", *STRINGS}
    all_types = {"V", "Ljava/lang/Object;"}
    for owner, name in METHODS:
        all_types.add(owner)
        all_strings.add(name)
    all_strings.update(all_types)
    string_list = sorted(all_strings)
    string_index = {s: i for i, s in enumerate(string_list)}
    type_list = sorted(all_types, key=lambda t: string_index[t])
    type_index = {t: i for i, t in enumerate(type_list)}
    method_ids = sorted(
        (type_index[owner], 0, string_index[name])
        for owner, name in METHODS)

    header_size = 112
    string_ids_off = header_size
    type_ids_off = string_ids_off + 4 * len(string_list)
    proto_ids_off = type_ids_off + 4 * len(type_list)
    method_ids_off = proto_ids_off + 12
    data_off = method_ids_off + 8 * len(method_ids)

    data = bytearray()
    string_offsets = []
    for text in string_list:
        string_offsets.append(data_off + len(data))
        data += _uleb128(len(text)) + text.encode() + b"\x00"

    file_size = data_off + len(data)
    header = bytearray(header_size)
    header[0:8] = b"dex\n035\x00"
    struct.pack_into(
        "<20I", header, 32,
        file_size, header_size, 0x12345678,
        0, 0, 0,                                    # link, map
        len(string_list), string_ids_off,
        len(type_list), type_ids_off,
        1, proto_ids_off,                           # one ()V proto
        0, 0,                                       # no fields
        len(method_ids), method_ids_off,
        0, 0,                                       # no class defs
        len(data), data_off)
    body = bytearray()
    for off in string_offsets:
        body += struct.pack("<I", off)
    for descriptor in type_list:
        body += struct.pack("<I", string_index[descriptor])
    body += struct.pack("<III", string_index["V"], type_index["V"], 0)
    for class_idx, proto_idx, name_idx in method_ids:
        body += struct.pack("<HHI", class_idx, proto_idx, name_idx)
    blob = bytearray(bytes(header) + bytes(body) + bytes(data))
    blob[12:32] = hashlib.sha1(blob[32:]).digest()
    struct.pack_into("<I", blob, 8, zlib.adler32(blob[12:]) & 0xFFFFFFFF)
    return bytes(blob)


def build(out):
    out = Path(out)
    manifest = Path(__file__).with_name(
        "sketchy-manifest.xml").read_text(encoding="utf-8")
    with zipfile.ZipFile(out, "w") as zf:
        zf.writestr("AndroidManifest.xml", manifest)
        zf.writestr("classes.dex", build_dex())
    return out


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "dynamic.apk"
    print(f"wrote {build(out)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
