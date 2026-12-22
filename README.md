```
$ PYTHONPATH=src python3 -m apkhawk examples/sketchy-manifest.xml
APKHawk scan: examples/sketchy-manifest.xml
  package : com.example.quicktorch  version 3.2.1_fix2 (214)
  sdk     : min 21 / target 29
  score   : 0/100 (F)   critical=1  high=4  medium=10  low=0  info=1

[CRITICAL] AH001 App is debuggable
           android:debuggable=true lets anyone attach a debugger and read process memory on a non-rooted device.
           evidence: application/@debuggable=true
           fix: Remove debuggable from release builds.

... cleartext, install-packages, exported provider/service, backups,
    legacy storage, old sdks, 5 dangerous permissions, the usual pile ...

[INFO    ] AH007 Native libraries are extracted
           extractNativeLibs=true extracts .so files to disk at install time; fine, but worth knowing for tamper checks.
           evidence: application/@extractNativeLibs=true
```

that manifest is in examples/. made-up flashlight app, nobody cleaned
it up since 2023, debuggable TODO comment and all. it got 0. deserved
lol. 666

same app, ios edition. also 0:

```
$ python3 examples/make_sketchy_ipa.py && apkhawk sketchy.ipa
APKHawk scan: sketchy.ipa
  package : com.example.quicktorch  version 3.2.1 (214)
  sdk     : ios min 12.0
  score   : 0/100 (F)   critical=0  high=5  medium=4  low=3  info=1

[HIGH    ] AH100 ATS disabled (arbitrary loads allowed)
[HIGH    ] AH103 App is debuggable (get-task-allow)
[HIGH    ] AH109 No code signature in bundle
[HIGH    ] AH112 Key material in bundle: signing.p12
... aws key in the binary, expired dev profile, file sharing on ...
```

# apkhawk

quick look at an apk or ipa. what's obviously wrong with it.
that's all.

![scan](docs/apkhawk-scan.png)

python 3.10+. no dependencies. no network. no jvm, no jadx, no web ui.
MobSF is good when you want dig deep. sometimes i just have apk file
and five minutes bro. so this thing exists.

it parse binary AndroidManifest.xml itself. real AXML, not apktool
output. also check signing block. grep dex/assets for keys people
forgot inside. and parse dex id tables, see which dangerous api the
code reference.

ipa side same idea: parse Info.plist (binary one too, plistlib is
stdlib so still zero deps), ATS exceptions, provisioning profile +
entitlements inside it, Mach-O header flags, then same secret grep
over the whole bundle.

54 rules. ids AH001 to AH112. every finding got severity, evidence,
fix. score 0-100 is just for sorting. clean run mean "nothing
obvious". not mean safe. remember that.

## install

```bash
git clone https://github.com/nocoe-ohayo/apkhawk
cd apkhawk
pip install .
apkhawk app.apk
apkhawk app.ipa
```

not on PyPI yet, so bare `pip install apkhawk` won't get you this.
0.6.0 wheel builds and installs clean, upload is waiting on my
pypi token, steps in docs/publishing.md. in CI use
`pip install git+https://github.com/nocoe-ohayo/apkhawk.git`.

no install also ok: `PYTHONPATH=src python3 -m apkhawk app.apk`

bare AndroidManifest.xml also works. plain xml or binary one pulled
from apk, it sniff which. renamed .ipa (zip with Payload/*.app
inside) also sniffed.

## what it check

- flags: debuggable, testOnly, allowBackup (unset defaults true,
  that trap too), cleartext, legacy external storage
- exported activity/service/receiver/provider with no signature
  permission guarding. launcher activity not flagged, it's exported
  by design. protected broadcasts like BOOT_COMPLETED also not
  flagged, only system can send those
- permissions: install packages, overlay, accessibility/device
  admin/notification listener services, dangerous permission
  pile-up, combos like READ_SMS + INTERNET
- custom permission with protectionLevel=normal guarding your stuff
- network config: cleartext permitted, trusting user CA. only the
  config manifest actually reference, unused sample file in res/xml
  is not active, not flagged
- signing: debug cert, v1-only, no signing material
- secrets in dex/assets/manifest meta-data: AWS, Google/Firebase,
  Slack, GitHub incl fine-grained PAT, private key block, Stripe
  secret key, Telegram bot token, and bunch more token shapes.
  evidence redacted, first 4 chars only. Stripe `pk_` publishable
  not flagged, those ship by design. placeholder like YOUR_API_KEY
  don't hide a real key later in same file
- dex api references AH090-AH096: Runtime.exec / ProcessBuilder,
  DexClassLoader and friends, WebView addJavascriptInterface,
  weak crypto DES/RC4/AES-ECB/MD5/SHA-1/HmacMD5/PBE, TLS shortcut like
  SslErrorHandler.proceed and home-grown TrustManager, device id
  api (IMEI, serial, MAC...), ObjectInputStream.readObject.
  it parse string_ids/type_ids/field_ids/method_ids in every .dex,
  assets payload included. owner+name match, and subclass owner
  resolve through class hierarchy, so MyWebView bridge still count.
  a string that just say "exec" don't fire
- old minSdk/targetSdk and legacy behavior they keep alive
- if scan hit decompression budget, that's AH080 finding. partial
  scan never pretend it's clean

ipa checks AH100-AH112:

- ATS: NSAllowsArbitraryLoads, web-content/media/local-networking
  variants, per-domain http exceptions, weak TLS floor / no forward
  secrecy exceptions
- provisioning profile embedded in bundle (app store build don't
  have one), expired profile, device UDID count, entitlements
  inside it: get-task-allow debuggable, aps-environment development
- no _CodeSignature, executable not PIE (no ASLR, fat binary slices
  checked one by one), very old MinimumOSVersion
- UIFileSharingEnabled documents exposed, custom URL scheme anyone
  can claim, privacy usage keys inventory
- key files in bundle: .p12/.pfx, .key, .pem
- plus same secret grep + http endpoint + --endpoints pass over
  every bundle file. GoogleService-Info.plist key downgraded low,
  same as google-services.json, it ship by design

two extra inventories, they don't change score:

```bash
apkhawk app.apk --sdks       # bundled chinese SDKs, 63 fingerprints from cn-sdk-atlas
apkhawk app.apk --endpoints  # urls/hosts/ips in dex/assets/config, creds in url redacted
```

--sdks is android only, fingerprints are package names. on ipa it
say skipped, not fake-empty. --endpoints work on both.
--sdks use embedded cn-sdk-atlas snapshot, offline ok. if you
installed cn-sdk-atlas it use that fresher data. detection from dex
package names, lib/*.so names, meta-data keys. shared meta-key alone
only low confidence. verify before you put in compliance doc.

--endpoints list capped 500. version string like 1.2.3.4 sometime
slip in as "ip". leads, not gospel.

## output / ci

```bash
apkhawk app.apk --format json
apkhawk app.apk --format markdown
apkhawk app.apk --format sarif -o results.sarif
apkhawk app.apk --format html -o report.html
apkhawk app.apk --min-severity high   # display only, score still count all
apkhawk app.apk --fail-on high        # exit 1 if high or worse
apkhawk app.apk --no-secrets
apkhawk app.apk --no-dex
```

diff two builds:

```bash
apkhawk diff old.apk new.apk   # ipa vs ipa also works
apkhawk diff old.apk new.apk   # ipa vs ipa also works --format markdown
apkhawk diff old.apk new.apk   # ipa vs ipa also works --fail-on-new high
```

already got known findings and don't want ci red forever? baseline:

```bash
apkhawk app.apk --write-baseline baseline.json
apkhawk app.apk --baseline baseline.json --fail-on high
```

old `--format json` report also work as baseline file. one baseline
entry suppress one occurrence, second same-looking finding still
show up. baseline from other package name warn, not silent.

github action ready made. it scan, upload SARIF to code scanning,
then fail job if --fail-on tripped. upload first, otherwise finding
never reach Security tab.

```yaml
permissions:
  contents: read
  security-events: write

steps:
  - uses: actions/checkout@v4
  # build your apk here
  - uses: nocoe-ohayo/apkhawk@v1
    with:
      apk-path: app/build/outputs/apk/release/app-release.apk
      fail-on: high
      sdks: true
```

inputs: `apk-path` (required), `fail-on`, `min-severity`, `format`
(default `sarif`), `output` (default `apkhawk.sarif`), `sdks`,
`endpoints`, `no-secrets`, `no-dex`, `baseline`, `upload-sarif`
(default `true`), `python-version`.
outputs: `report-file`, `exit-code`.
fork PR: SARIF upload skipped, token there can't write security
events. scan error exit 2 never upload stale report.
want upload yourself? set `upload-sarif: false`, then use
github/codeql-action/upload-sarif@v3 with sarif_file: apkhawk.sarif.

as library:

```python
from apkhawk import scan_path

result = scan_path("app.apk")
print(result.score, result.grade)
for finding in result.findings:
    print(finding.severity, finding.rule_id, finding.title)
```

## what it don't do

- dex check is reference level. it know dex refers to Runtime.exec.
  don't know reachable or not, don't know what it run. no
  decompile, no call graph, no data flow. reflection/native/packed
  code invisible. exported activity that validate input properly
  still flagged. go read it, that's the point
- resource reference not resolved. `@7f0d0001` stay `@7f0d0001`
- secret scan is regex. miss obfuscated/split secret. sometime flag
  test fixture. clean don't mean no secret
- endpoint extraction also regex. runtime-built url won't show
- signing check is presence check. don't verify signature. use
  `apksigner verify` / `codesign --verify` for that
- ipa: main app Info.plist only. app extension (.appex) plists not
  checked yet, frameworks listed in json metadata but not scanned
  one by one. mach-o check is header flags only, no disassembly,
  encrypted app store binary strings stay encrypted so secret grep
  see less there. that's real limit, not bug i hide
- split apk: point at base apk. .aab rejected, extract base with
  bundletool first

first pass before jadx. not audit. don't ship banking app because
apkhawk say ok lol

ran it against apkleaks for real, numbers + where i lose:
docs/benchmark.md. small apk 0.07-0.09s vs ~3s, big fat apk
basically tie. read it before quoting me.

## dev

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

268 tests. they build own binary AXML, real dex fixture and fake
ipa (plist + mach-o header) in temp dir, no sample binary needed.

false positive? open issue with manifest bit that triggered it.
that help most.

MIT license, see LICENSE.

other stuff i made: [MetaXray](https://github.com/nocoe-ohayo/metaxray),
[cn-sdk-atlas](https://github.com/nocoe-ohayo/cn-sdk-atlas) (63 Chinese SDK fingerprints,
--sdks use this),
[android-vuln-hunter-skills](https://github.com/nocoe-ohayo/android-vuln-hunter-skills) (16 agent skills),
[VulnTriage MCP](https://github.com/nocoe-ohayo/vulntriage-mcp)

