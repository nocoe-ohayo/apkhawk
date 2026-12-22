#!/usr/bin/env python3
"""Build sketchy.ipa: the iOS twin of examples/sketchy-manifest.xml.

Same made-up flashlight app, iOS edition. ATS off, dev provisioning
profile with get-task-allow, no code signature, a .p12 in the bundle,
the works. Nobody cleaned this one up either.

    python3 examples/make_sketchy_ipa.py [out.ipa]
    apkhawk sketchy.ipa
"""

import datetime
import plistlib
import struct
import sys
import zipfile

PLIST = {
    "CFBundleIdentifier": "com.example.quicktorch",
    "CFBundleName": "QuickTorch",
    "CFBundleExecutable": "QuickTorch",
    "CFBundleShortVersionString": "3.2.1",
    "CFBundleVersion": "214",
    "MinimumOSVersion": "12.0",
    # TODO: turn ATS back on before release (2023)
    "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True},
    "UIFileSharingEnabled": True,
    "CFBundleURLTypes": [{"CFBundleURLSchemes": ["quicktorch"]}],
    "NSCameraUsageDescription": "torch needs the camera. trust.",
    "NSLocationWhenInUseUsageDescription": "ads. sorry",
}

PROFILE = {
    "Name": "iOS Team Provisioning Profile: com.example.quicktorch",
    "ExpirationDate": datetime.datetime(2025, 1, 1),
    "ProvisionedDevices": ["00008101-001A2B3C4D5E6F70"],
    "Entitlements": {
        "get-task-allow": True,
        "aps-environment": "development",
    },
}


def fake_macho() -> bytes:
    # Thin arm64 header, no MH_PIE, cryptid 0. Not runnable, just
    # shaped right — apkhawk reads headers, it doesn't execute.
    header = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2,
                         1, 20, 0, 0)
    encryption = struct.pack("<IIIII", 0x2C, 20, 0, 0, 0)
    strings = (b"http://api.quicktorch.example.com/v1\x00"
               b"AKIAIOSFODNN7EXAMPLE\x00")  # AWS docs example key
    return header + encryption + strings


def main() -> int:
    out = sys.argv[1] if len(sys.argv) > 1 else "sketchy.ipa"
    with zipfile.ZipFile(out, "w") as zf:
        zf.writestr("Payload/QuickTorch.app/Info.plist",
                    plistlib.dumps(PLIST, fmt=plistlib.FMT_BINARY))
        zf.writestr("Payload/QuickTorch.app/QuickTorch", fake_macho())
        zf.writestr("Payload/QuickTorch.app/embedded.mobileprovision",
                    b"\x30\x82cms-junk"
                    + plistlib.dumps(PROFILE)
                    + b"\x00\x00signature-junk")
        zf.writestr("Payload/QuickTorch.app/signing.p12",
                    b"not-really-pkcs12")
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
