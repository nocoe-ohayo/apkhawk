#!/usr/bin/env python3
"""Build 3 synthetic apks and time apkhawk vs apkleaks on them.

Everything planted is fake on purpose: NOTREAL repeated, the AWS
documentation example key, 203.0.113.x, example.com. Nothing here
is a real credential, please don't "fix" that.

Needs apkleaks + jadx + a jre on PATH for the apkleaks half, e.g.
  PATH=/path/to/jre/bin:/path/to/jadx/bin:$PATH \
  python3 scripts/bench_vs_apkleaks.py --apkleaks /path/to/apkleaks

Writes the apks and a results.json into --out (default bench-out/).
Numbers from one run of this are in docs/benchmark.md.
"""

import argparse
import base64
import hashlib
import json
import os
import statistics
import struct
import subprocess
import sys
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

from axml_builder import build_axml  # noqa: E402
from dex_builder import build_dex  # noqa: E402

NOTREAL = "NOTREAL"  # repeated to whatever length a shape wants


def fake(length):
    return (NOTREAL * (length // len(NOTREAL) + 1))[:length]


def jwt():
    def seg(obj):
        raw = json.dumps(obj, separators=(",", ":")).encode()
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
    return (seg({"alg": "HS256", "typ": "JWT"}) + "."
            + seg({"sub": "EXAMPLE_NOT_REAL"}) + "."
            + fake(43))


# one planted thing per line, so per-line scanners get a fair shot.
# (label, line) -- labels are for the writeup, tools never see them.
PLANTED = [
    ("aws key id (aws docs example)", "aws_access_key_id = AKIAIOSFODNN7EXAMPLE"),
    ("google api key shape", 'google_key = "AIza' + fake(35) + '"'),
    ("github token shape", "github_token = ghp_" + fake(36)),
    ("slack token shape", "slack_token = xoxb-" + fake(24)),
    ("stripe live key shape", "stripe_key = sk_live_" + fake(24)),
    ("mailgun key shape", "mailgun_key = key-" + "0123456789abcdef" * 2),
    ("twilio key shape", "twilio_key = SK" + "0123456789abcdef" * 2),
    ("private key header", "-----BEGIN RSA PRIVATE KEY-----"),
    ("generic api_key assignment", 'api_key = "' + fake(32) + '"'),
    ("bearer header", "Authorization: Bearer " + fake(32)),
    ("facebook token shape", "fb_token = EAACEdEose0cBA" + fake(24)),
    ("password in url", "https://user:EXAMPLE_NOT_REAL@api.example.com/login"),
    ("firebase url", "https://example-not-real.firebaseio.com/data.json"),
    ("s3 bucket url", "https://example-not-real.s3.amazonaws.com/file.txt"),
    ("plain https endpoint", "https://api.example.com/v1/users"),
    ("documentation ip", "server_ip = 203.0.113.7"),
    ("mailto", "contact = mailto:someone@example.com"),
    ("documentation mac", "00:00:5E:00:53:01"),
    ("jwt", jwt()),
]

CLEAN_MANIFEST = (
    "manifest",
    {"package": "com.example.clean", "versionCode": 1, "versionName": "1.0"},
    [
        ("uses-sdk", {"minSdkVersion": 26, "targetSdkVersion": 34}, []),
        ("uses-permission", {"name": "android.permission.INTERNET"}, []),
        ("application",
         {"label": "Clean", "allowBackup": False},
         [("activity", {"name": ".MainActivity", "exported": True},
           [("intent-filter", {}, [
               ("action", {"name": "android.intent.action.MAIN"}, []),
               ("category",
                {"name": "android.intent.category.LAUNCHER"}, []),
           ])])]),
    ],
)

# the flashlight-app energy, but as binary axml this time
SKETCHY_MANIFEST = (
    "manifest",
    {"package": "com.example.sketchy", "versionCode": 7,
     "versionName": "0.7"},
    [
        ("uses-sdk", {"minSdkVersion": 21, "targetSdkVersion": 29}, []),
        ("uses-permission", {"name": "android.permission.INTERNET"}, []),
        ("uses-permission",
         {"name": "android.permission.READ_CONTACTS"}, []),
        ("uses-permission",
         {"name": "android.permission.ACCESS_FINE_LOCATION"}, []),
        ("uses-permission",
         {"name": "android.permission.READ_EXTERNAL_STORAGE"}, []),
        ("uses-permission",
         {"name": "android.permission.REQUEST_INSTALL_PACKAGES"}, []),
        ("application",
         {"label": "Sketchy", "allowBackup": True, "debuggable": True,
          "usesCleartextTraffic": True,
          "networkSecurityConfig": "@xml/network_security_config"},
         [
             ("activity", {"name": ".MainActivity", "exported": True},
              [("intent-filter", {}, [
                  ("action", {"name": "android.intent.action.MAIN"}, []),
                  ("category",
                   {"name": "android.intent.category.LAUNCHER"}, []),
              ])]),
             ("activity", {"name": ".DeepLinkActivity", "exported": True},
              [("intent-filter", {}, [
                  ("action", {"name": "android.intent.action.VIEW"}, []),
                  ("category",
                   {"name": "android.intent.category.BROWSABLE"}, []),
              ])]),
             ("service", {"name": ".SyncService", "exported": True}, []),
             ("provider",
              {"name": ".DataProvider",
               "authorities": "com.example.sketchy.data",
               "exported": True, "grantUriPermissions": True}, []),
             ("meta-data",
              {"name": "app_secret", "value": "EXAMPLE_NOT_REAL_123456"},
              []),
         ]),
    ],
)

NSC = (b'<?xml version="1.0" encoding="utf-8"?>\n'
       b"<network-security-config>\n"
       b'    <base-config cleartextTrafficPermitted="true">\n'
       b"        <trust-anchors>\n"
       b'            <certificates src="user" />\n'
       b"        </trust-anchors>\n"
       b"    </base-config>\n"
       b"</network-security-config>\n")


def _der(payload):
    if len(payload) < 128:
        return b"\x30" + bytes([len(payload)]) + payload
    return b"\x30\x81" + bytes([len(payload)]) + payload


def _lp(blob):
    return struct.pack("<I", len(blob)) + blob


def add_v2_block(path, cert_text=b"EXAMPLE_NOT_REAL cert"):
    """Splice a structurally valid v2 signing block before the CD.

    The cert is DER-shaped junk, not a real signature. apkhawk only
    checks presence/shape (it says so in the readme), jadx ignores
    the block, so this just keeps the clean sample from tripping
    the unsigned/v1-only findings for fixture reasons.
    """
    cert = _der(_der(cert_text))
    signed_data = _lp(b"") + _lp(_lp(cert)) + _lp(b"")
    signer = _lp(signed_data) + _lp(b"") + _lp(b"")
    value = _lp(signer)
    pair = struct.pack("<QI", 4 + len(value), 0x7109871A) + value
    block_size = len(pair) + 24
    block = (struct.pack("<Q", block_size) + pair
             + struct.pack("<Q", block_size) + b"APK Sig Block 42")
    data = path.read_bytes()
    eocd = data.rfind(b"PK\x05\x06")
    cd_offset = struct.unpack_from("<I", data, eocd + 16)[0]
    out = bytearray(data[:cd_offset] + block + data[cd_offset:])
    struct.pack_into("<I", out, eocd + len(block) + 16,
                     cd_offset + len(block))
    path.write_bytes(bytes(out))


def write_apk(path, manifest, entries, v2=True):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", build_axml(manifest))
        for name, blob in entries.items():
            zf.writestr(name, blob)
    if v2:
        add_v2_block(path)
    return path


def build_samples(out):
    out.mkdir(parents=True, exist_ok=True)

    clean_dex = build_dex(
        methods=[("Landroid/util/Log;", "d"),
                 ("Ljava/lang/StringBuilder;", "append")],
        strings=["https://api.example.com/v1", "hello"],
        classes=[("Lcom/example/clean/MainActivity;",
                  "Landroid/app/Activity;", [])])
    write_apk(out / "clean.apk", CLEAN_MANIFEST, {
        "classes.dex": clean_dex,
        "assets/config.json":
            b'{"api_key": "YOUR_API_KEY",'
            b' "endpoint": "https://api.example.com/v1"}\n',
    })

    sketchy_dex = build_dex(
        methods=[
            ("Ljava/lang/Runtime;", "exec"),
            ("Ldalvik/system/DexClassLoader;", "<init>"),
            ("Landroid/webkit/WebView;", "addJavascriptInterface"),
            ("Ljavax/crypto/Cipher;", "getInstance"),
            ("Landroid/webkit/SslErrorHandler;", "proceed"),
            ("Landroid/telephony/TelephonyManager;", "getDeviceId"),
            ("Ljava/io/ObjectInputStream;", "readObject"),
        ],
        strings=[
            "DES/ECB/PKCS5Padding",
            "http://legacy.example.com/api",
            # telegram shape, dex only. apkleaks has no telegram
            # pattern at all; also unreferenced strings don't
            # survive jadx, see benchmark.md caveat.
            "123456789:AA" + fake(33),
        ],
        classes=[
            ("Lcom/example/sketchy/MainActivity;",
             "Landroid/app/Activity;", []),
            ("Lcom/example/sketchy/MyWebView;",
             "Landroid/webkit/WebView;", []),
            ("Lcom/example/sketchy/TrustAll;", "Ljava/lang/Object;",
             ["Ljavax/net/ssl/X509TrustManager;"]),
        ])
    write_apk(out / "sketchy.apk", SKETCHY_MANIFEST, {
        "classes.dex": sketchy_dex,
        "assets/config.txt":
            ("\n".join(line for _, line in PLANTED) + "\n").encode(),
        "res/xml/network_security_config.xml": NSC,
    })

    # big: lots of defined classes (jadx writes a file per class)
    # plus a fat asset. deterministic bytes, no /dev/urandom.
    n_classes = 5000
    big_dex = build_dex(
        methods=[("Landroid/util/Log;", "d")],
        strings=["https://api.example.com/v1"]
                + [f"big string number {i}" for i in range(20000)],
        classes=[(f"Lcom/example/big/C{i:05d};",
                  "Ljava/lang/Object;", [])
                 for i in range(n_classes)])
    blob = b"".join(
        hashlib.sha256(f"EXAMPLE_NOT_REAL-{i}".encode()).digest()
        for i in range(16 * 1024 * 1024 // 32))
    entries = {"classes.dex": big_dex, "assets/blob.bin": blob}
    for i in range(200):
        entries[f"assets/data/{i:03d}.txt"] = (
            f'endpoint "https://api{i}.example.com/v1"\n'
            f"note EXAMPLE_NOT_REAL {i}\n").encode()
    write_apk(out / "big.apk", CLEAN_MANIFEST, entries)
    return ["clean.apk", "sketchy.apk", "big.apk"]


def timed(cmd, env, runs, ok_codes=(0, 1)):
    times, last = [], None
    for _ in range(runs):
        start = time.perf_counter()
        last = subprocess.run(cmd, capture_output=True, text=True,
                              env=env, timeout=1800)
        times.append(time.perf_counter() - start)
        if last.returncode not in ok_codes:
            raise SystemExit(
                f"{cmd} exited {last.returncode}\n"
                f"{last.stdout[-2000:]}\n{last.stderr[-2000:]}")
    return times, last


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="bench-out")
    ap.add_argument("--apkleaks", default="apkleaks",
                    help="path to the apkleaks executable")
    ap.add_argument("--runs", type=int, default=3)
    args = ap.parse_args()
    out = Path(args.out)
    names = build_samples(out)
    env = dict(os.environ)
    env["TMPDIR"] = str(out.resolve())  # apkleaks/jadx temp goes here

    results = {"planted": [label for label, _ in PLANTED],
               "samples": {}}
    for name in names:
        apk = out / name
        entry = {"bytes": apk.stat().st_size}

        # default scan vs default scan for the timing. endpoints
        # inventory is an extra apkhawk pass, counted untimed below
        # so the clock comparison stays apples to apples.
        cmd = [sys.executable, "-m", "apkhawk", str(apk),
               "--format", "json"]
        times, proc = timed(cmd, env, args.runs)
        report = json.loads(proc.stdout)
        _, ep_proc = timed(cmd + ["--endpoints"], env, 1)
        report["endpoints"] = json.loads(
            ep_proc.stdout).get("endpoints")
        entry["apkhawk"] = {
            "times_s": [round(t, 3) for t in times],
            "median_s": round(statistics.median(times), 3),
            "score": report["score"],
            "findings": sorted(
                f"{f['rule_id']} {f['title']}"
                for f in report["findings"]),
            "endpoints": len(report.get("endpoints") or []),
        }

        out_json = out / (name + ".apkleaks.json")
        cmd = [args.apkleaks, "-f", str(apk), "-o", str(out_json),
               "--json"]
        times, proc = timed(cmd, env, args.runs)
        found = {}
        if out_json.exists() and out_json.stat().st_size:
            data = json.loads(out_json.read_text())
            for item in data.get("results", []):
                found[item["name"]] = len(item["matches"])
        entry["apkleaks"] = {
            "times_s": [round(t, 3) for t in times],
            "median_s": round(statistics.median(times), 3),
            "categories": dict(sorted(found.items())),
            "total_matches": sum(found.values()),
        }
        results["samples"][name] = entry
        print(name, entry["bytes"], "bytes")
        print("  apkhawk ", entry["apkhawk"]["median_s"], "s,",
              len(entry["apkhawk"]["findings"]), "findings, score",
              entry["apkhawk"]["score"])
        print("  apkleaks", entry["apkleaks"]["median_s"], "s,",
              len(found), "categories,",
              entry["apkleaks"]["total_matches"], "matches")

    (out / "results.json").write_text(json.dumps(results, indent=2))
    print("wrote", out / "results.json")


if __name__ == "__main__":
    main()
