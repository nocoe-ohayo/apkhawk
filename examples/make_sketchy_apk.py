#!/usr/bin/env python3
"""Build sketchy.apk: the sketchy flashlight app as an actual apk.

Same manifest as sketchy-manifest.xml, except somebody bumped
targetSdk to 35 and turned extractNativeLibs off to please Play,
but the arm64 .so is still the 2023 build: PT_LOAD aligned to
4096, stored uncompressed at whatever offset it landed. So
AH113 + AH114 on top of the usual pile. Still 0 lol.

Honest bit: the manifest inside is plain xml, a real apk carries
binary AXML and android itself would not install this. apkhawk
sniffs both, and the .so headers are shaped right, which is all
it reads.

    python3 examples/make_sketchy_apk.py [out.apk]
    apkhawk sketchy.apk
"""

import struct
import sys
import zipfile
from pathlib import Path


def fake_elf64() -> bytes:
    # One PT_LOAD, p_align 4096. Not runnable, just shaped right.
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    ehdr = ident + struct.pack(
        "<HHIQQQIHHHHHH", 3, 183, 1, 0, 64, 0, 0,
        64, 56, 1, 0, 0, 0)
    phdr = struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, 0x100, 0x100, 4096)
    return ehdr + phdr + b"\x00" * 512


def build(out) -> Path:
    out = Path(out)
    manifest = (Path(__file__).with_name("sketchy-manifest.xml")
                .read_text(encoding="utf-8")
                .replace('android:targetSdkVersion="29"',
                         'android:targetSdkVersion="35"')
                .replace('android:extractNativeLibs="true"',
                         'android:extractNativeLibs="false"'))
    with zipfile.ZipFile(out, "w") as zf:
        zf.writestr("AndroidManifest.xml", manifest)
        info = zipfile.ZipInfo("lib/arm64-v8a/libtorch.so")
        info.compress_type = zipfile.ZIP_STORED
        zf.writestr(info, fake_elf64())
    return out


def main() -> int:
    out = sys.argv[1] if len(sys.argv) > 1 else "sketchy.apk"
    print(f"wrote {build(out)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
