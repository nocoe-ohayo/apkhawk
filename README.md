# apkhawk

[![tests](https://github.com/nocoe-ohayo/apkhawk/actions/workflows/test.yml/badge.svg)](https://github.com/nocoe-ohayo/apkhawk/actions/workflows/test.yml)

hi, i'm nocoe. this is a small python thing that takes a quick look at
an apk and tells you what's obviously wrong with it — debuggable?
exported components with no permission guarding them? cleartext
allowed? an api key just sitting in the dex? that kind of stuff.

i made it because i kept wanting that first look without the whole
MobSF setup. MobSF is great when you actually want to dig in, but
sometimes i just have an apk file and five minutes, and i don't want
to install a jvm + jadx + a web ui for that. so: pure python 3.10+,
no dependencies, no network calls, done in about a second. it parses
the binary manifest itself (real AXML, not apktool output), checks
the signing block, greps the dex/assets for bundled credentials, and
parses the dex id tables to see which dangerous apis the code
references (Runtime.exec, DexClassLoader, webview bridges, that
crowd).

rough edges, so you know what you're getting: the dex check is
reference-level — it knows the dex *refers to* Runtime.exec, not
whether that call is reachable or what it runs. no decompiling, no
data-flow, resource references aren't resolved either. it's a first
pass before you open jadx, not an audit. a clean run means "nothing
obvious", never "safe".

![apkhawk scanning a sample apk in a terminal, listing findings by severity](docs/apkhawk-scan.png)

## Quick start

```bash
git clone https://github.com/nocoe-ohayo/apkhawk
cd apkhawk
pip install .

apkhawk app.apk
```

No install? That works too:

```bash
PYTHONPATH=src python3 -m apkhawk app.apk
```

Try it on the deliberately terrible example manifest in this repo:

```bash
apkhawk examples/sketchy-manifest.xml
```

```
APKHawk scan: examples/sketchy-manifest.xml
  package : com.example.sketchy  version 0.7-beta (7)
  sdk     : min 21 / target 29
  score   : 0/100 (F)   critical=1  high=5  medium=11  low=0  info=0

[CRITICAL] AH001 App is debuggable
           android:debuggable=true lets anyone attach a debugger and read
           process memory on a non-rooted device.
           evidence: application/@debuggable=true
           fix: Remove debuggable from release builds.
...
```

Yeah, that one earned its F.

## What it checks

| Area | Examples |
|---|---|
| App flags | `debuggable`, `testOnly`, `allowBackup` (including the unset-defaults-to-true trap), `usesCleartextTraffic`, legacy external storage |
| Exported components | activities/services/receivers exported without a signature-level permission (application-level `android:permission` counts as the guard, `enabled=false` components are skipped), implicit export on old `targetSdk`, exported content providers (read/write guards judged separately), `grantUriPermissions` on exported providers |
| Permissions | special-access permissions (install packages, overlay…), BIND_* services (accessibility, device admin, notification listener — detected via the service's `android:permission`, since those signature permissions are never granted via `<uses-permission>`), dangerous-permission pile-ups, collect-and-exfiltrate combos like `READ_SMS + INTERNET` |
| Custom permissions | `protectionLevel=normal` guarding your own stuff |
| Network config | `cleartextTrafficPermitted=true`, trusting user-installed CAs |
| Signing | debug certificate, v1-only (JAR) signing, no signing material |
| Bundled secrets | AWS / Google-Firebase / Slack / GitHub (incl. fine-grained PATs) key shapes, private key blocks, Stripe live/test secret keys (publishable `pk_` keys are *not* flagged — they ship by design), Telegram bot tokens, FCM server keys, SendGrid/Mailgun/Twilio/Square/Shopify/npm/PyPI/GitLab/Anthropic/OpenAI/Hugging Face tokens, hardcoded JWTs (header/payload must actually decode as JSON; the jwt.io demo token is ignored), Slack/Discord webhook URLs, passwords embedded in URLs, hardcoded `api_key = "..."`, and manifest `<meta-data>` keys — `*_SECRET` values are high, generic API keys medium, vendor appkeys / maps / Firebase keys in their designed-to-ship slots (manifest meta-data, `google-services.json`) low with a restrict-it note. Placeholders (`YOUR_API_KEY`, `sk_live_example...`) don't mask a real key later in the same file; evidence is always redacted |
| Code strings | hardcoded `http://` hosts referenced from dex files |
| Dex API references (`AH090`–`AH096`) | parses `string_ids`/`type_ids`/`field_ids`/`method_ids` (plus `class_defs` interfaces) in every `.dex`, assets payloads included, and matches exact owner+name references: `Runtime.exec`/`ProcessBuilder`, `DexClassLoader`/`InMemoryDexClassLoader`/`DexFile` loading, WebView `addJavascriptInterface` (+ `setJavaScriptEnabled` in the same app raises it) and the file-URL access setters, weak crypto (`DES`/`RC4`/`AES/ECB`/bare `AES` strings next to `Cipher.getInstance` in the same dex; `MD5`/`SHA-1` next to `MessageDigest`), TLS shortcuts (`SslErrorHandler.proceed`, `ALLOW_ALL_HOSTNAME_VERIFIER`, `NoopHostnameVerifier`, home-grown `TrustManager`/`HostnameVerifier` implementations), device-id APIs (IMEI/subscriber/serial/MAC), `ObjectInputStream.readObject`. One finding per rule per APK, evidence names the API and the dex it was seen in. A string that merely *says* "exec" doesn't fire — the reference has to be real |
| Endpoint inventory (`--endpoints`) | URLs, bare hosts (with port/path) and IPs referenced in dex/assets/config, manifest meta-data and network-security-config `<domain>`s — deduped with sources, cleartext/private flagged, credentials inside URLs redacted. Inventory only: it never changes the score |
| Bundled SDKs (`--sdks`) | 63 Chinese SDK fingerprints via [cn-sdk-atlas](https://github.com/nocoe-ohayo/cn-sdk-atlas) — package names, `.so` files, meta-data keys |
| SDK levels | ancient `minSdk` / `targetSdk` and the legacy behaviours they keep alive |

Every finding has a stable rule id (`AH001`, `AH032`, …), a severity, the
evidence it was based on, and a suggested fix. The 0–100 score is a
rough sorting device, not a verdict — one critical finding in a
flashlight app and one in a banking app are not the same story.

A couple of deliberate choices, so the report stays signal-heavy:

- The launcher activity is exported by design, so it isn't flagged.
- Receivers that only listen for protected broadcasts (`BOOT_COMPLETED`
  and friends) aren't flagged for implicit export — only the system can
  send those.
- `exported=false` + `grantUriPermissions=true` is the recommended
  FileProvider setup, so it isn't flagged; the grant rule only fires
  on exported providers.
- If a scan hits its decompression budget, that's an `AH080` finding in
  every output format — a partial scan never presents as a clean one.
- Secret evidence is redacted to the first four characters. Your CI logs
  don't need the whole key.
- `setJavaScriptEnabled` alone isn't flagged (half the WebViews on earth
  enable JS legitimately); the JS *bridge* is the finding.
  `RSA/ECB/PKCS1Padding` isn't "weak ECB" either, and OkHttp's own
  `OkHostnameVerifier` doesn't count as a home-grown TLS shortcut —
  that one fired on real APKs until i excluded it, oops.

## Output formats & CI

```bash
apkhawk app.apk --format json        # machine-readable
apkhawk app.apk --format markdown    # paste into a PR or issue
apkhawk app.apk --format sarif -o results.sarif   # GitHub code scanning
apkhawk app.apk --format html -o report.html      # standalone page, attach to an issue
apkhawk app.apk --sdks                            # + bundled Chinese SDK fingerprints
apkhawk app.apk --endpoints                       # + URL/host/IP endpoint inventory
apkhawk app.apk --min-severity high  # only show the scary stuff (score/--fail-on still count all)
apkhawk app.apk --fail-on high       # exit 1 if anything high+ shows up
apkhawk app.apk --no-secrets         # skip the credential scan
apkhawk app.apk --no-dex             # skip the dex API-reference scan
```

### Diff & baseline

What changed between two builds — permissions, components (incl.
exported/permission changes), bundled SDKs, signing, score, and
which findings are new:

```bash
apkhawk diff old.apk new.apk                       # text summary
apkhawk diff old.apk new.apk --format markdown     # paste into the PR
apkhawk diff old.apk new.apk --fail-on-new high    # exit 1 on new high+ findings
```

Adopting APKHawk on an app with known findings? Record them once as
a baseline; later scans suppress exactly those (by fingerprint), so
`--fail-on` only trips on *new* findings:

```bash
apkhawk app.apk --write-baseline baseline.json     # once, commit the file
apkhawk app.apk --baseline baseline.json --fail-on high
```

A previous `--format json` report also works as a baseline file. The
GitHub Action takes the same thing as its `baseline` input.

`--fail-on` is the one you want in CI. There's a ready-made GitHub
Action — it scans, uploads SARIF to code scanning, and only then fails
the job if `--fail-on` tripped (uploading first matters: otherwise the
findings never reach the Security tab):

```yaml
permissions:
  contents: read
  security-events: write   # for the SARIF upload

steps:
  - uses: actions/checkout@v4
  # ... build your APK ...
  - uses: nocoe-ohayo/apkhawk@v1
    with:
      apk-path: app/build/outputs/apk/release/app-release.apk
      fail-on: high
      sdks: true           # optional: Chinese SDK inventory in the report
```

Inputs: `apk-path` (required), `fail-on`, `min-severity`, `format`
(default `sarif`), `output` (default `apkhawk.sarif`), `sdks`,
`endpoints`, `no-secrets`, `no-dex`, `baseline`, `upload-sarif` (default `true`),
`python-version`.
Outputs: `report-file`, `exit-code`. With `sdks: true` the SDK
inventory is included in the SARIF as `note`-level results, so it
shows up in the Security tab alongside findings. On fork PRs the
SARIF upload is skipped (the token there can't write security
events) instead of failing the job; a scan error (exit 2) never
uploads a stale report.

Prefer wiring SARIF yourself? Turn the built-in upload off and use
the official action:

```yaml
  - uses: nocoe-ohayo/apkhawk@v1
    with:
      apk-path: app-release.apk
      upload-sarif: false
  - uses: github/codeql-action/upload-sarif@v3
    with:
      sarif_file: apkhawk.sarif
      category: apkhawk
```

Or skip the Action and run the CLI directly:

```yaml
- name: Scan the APK we just built
  run: |
    # not on PyPI (yet) — install from git; a bare `pip install apkhawk`
    # would fetch an unrelated package with the same name
    pip install git+https://github.com/nocoe-ohayo/apkhawk.git
    apkhawk app/build/outputs/apk/release/app-release.apk --fail-on high
```

## Chinese SDK fingerprints (`--sdks`)

```bash
apkhawk app.apk --sdks
```

```
Bundled Chinese SDKs (2, via embedded cn-sdk-atlas snapshot (2026-12-21)):
  - Umeng Analytics · Umeng+ (Alibaba) · analytics · confidence high
      evidence: package:com.umeng.analytics, meta:UMENG_APPKEY
      data: device_id, app_usage, network
  ...
```

Fingerprints come from [cn-sdk-atlas](https://github.com/nocoe-ohayo/cn-sdk-atlas)
(63 SDKs: Umeng, JPush, Pangle, Amap, WeChat/Alipay, push channels,
hardening, …). Detection uses dex class names, `lib/*.so` filenames
and manifest meta-data keys, with the same boundary/shared-key rules
as cn-sdk-atlas — shared meta-keys alone only ever produce
low-confidence candidates. A slim snapshot is embedded so it works
offline; install cn-sdk-atlas
(`pip install git+https://github.com/nocoe-ohayo/cn-sdk-atlas.git`)
and apkhawk will prefer its fresher dataset automatically. SDK
results appear in text/markdown/JSON/HTML reports. Verify matches
before putting them in a compliance declaration — hardened/encrypted
dex can hide package-name-only SDKs.

## Endpoint inventory (`--endpoints`)

```bash
apkhawk app.apk --endpoints
```

```
Endpoints (8):
  - http://192.168.1.10:8080/admin [cleartext, private]  (classes.dex)
  - 203.0.113.7:9000 [ip]  (classes.dex)
  - https://api.example.net/v1/users?page=2  (assets/config.json)
  - https://api.telegram.org/bot1234***/sendMessage  (classes.dex)
  - assets.example.net:8443/static [host]  (classes.dex)
  - https://user:***@db.example.net:8443/x  (classes.dex)
  - wss://socket.example.net/stream  (classes.dex)
  ...
```

Every URL (`http`/`https`/`ws`/`wss`/`ftp`), bare host with a port or
path, and bare IP found in dex/assets/config strings, manifest
`<meta-data>` values and network-security-config `<domain>`s, deduped
with the entries each was seen in. Cleartext and private/internal
endpoints are flagged. XML namespace URIs (`schemas.android.com`, …)
and package names (`com.example.app` — a bare dotted name with no
port/path is a class, not an endpoint) are excluded.

It's an inventory, not a finding: it doesn't change the score or
`--fail-on`, and it shares the secrets scan's streaming pass and
decompression budget instead of re-reading the APK. Credential-shaped
parts of URLs — userinfo passwords, sensitive query values
(`?token=…`), bot/webhook tokens in the path — are redacted before
they're stored, so the inventory never becomes a second copy of the
secrets. It appears in text/markdown/JSON/HTML reports; in SARIF it's
one note-level summary result with the list in its properties, not an
alert per URL. The list is capped at 500 endpoints and says so when
truncated. A version string like `1.2.3.4` can occasionally slip in
as an "IP" — treat the list as leads, not gospel.

It also accepts a bare `AndroidManifest.xml` — plain XML from apktool or
the binary one pulled straight out of an APK, it sniffs which.

As a library:

```python
from apkhawk import scan_path

result = scan_path("app.apk")
print(result.score, result.grade)
for finding in result.findings:
    print(finding.severity, finding.rule_id, finding.title)
```

## How it works

An APK is a zip. Inside it, `AndroidManifest.xml` is Android's binary
XML format — string pools, typed attribute values, the works. APKHawk
parses that directly in ~200 lines of Python (`src/apkhawk/axml.py`), so
there's no aapt/apktool/JVM dependency. The network security config is
found by scanning `res/xml/*.xml` for the right root element instead of
resolving `resources.arsc` — simpler, and it works even when the
manifest only references the config by resource id. The dex check
(`src/apkhawk/dex.py`) reads the id tables out of each `.dex` —
string/type/field/method ids and which interfaces defined classes
implement — and matches them against a short list of dangerous
APIs. Only strings a table actually references get decoded, so a
dex with 100k strings still parses fast; a dex that won't parse (or
isn't a dex at all, packed payloads look like that) is an `AH080`,
not a silent skip.

## vs the bigger tools

short version: this one stays small on purpose. MobSF does real static + dynamic analysis and needs a
docker image or a python/jdk stack (plus an emulator for the dynamic
part). apkleaks decompiles with jadx and pulls out uris/secrets.
APKiD tells you what packer/obfuscator was used. apkhawk does none
of that depth — manifest, signing block, secret/endpoint strings,
dex api references, exit codes + SARIF for CI, that's the deal. i run it on every build
and as a first look at an unknown apk, then reach for the others
when something smells.

## what it doesn't do

- **Reference-level, not code-level.** No decompilation, no call
  graph, no data-flow analysis. A dex finding means "this API is
  referenced" — it might be dead code or a library's doing, and
  reflection/native/packed code is invisible to it. An exported
  activity that properly validates its intents will still get
  flagged — that's your cue to go read it, not proof it's
  exploitable.
- **Resource references aren't resolved.** `@7f0d0001` stays
  `@7f0d0001`. Labels, icons and config file names may show as ids.
- **Secret scanning is regex-based.** It catches common key shapes and
  will occasionally flag a test fixture. It will also miss obfuscated
  or split-up secrets, and shapes it doesn't know. Don't treat a clean
  run as "no secrets".
- **Endpoint extraction is regex-based too.** URLs built at runtime,
  split across strings, or hidden in encrypted/packed dex won't show
  up; bare IPv6 is only recognised inside URLs; a version string can
  pose as an IP. The inventory is leads for follow-up, not a network
  map.
- **Signing checks are presence checks.** It detects the v2+ signing
  block and debug certificates; it does not verify signatures. Use
  `apksigner verify` for that.
- Split APKs / app bundles: point it at the base APK. `.aab` files are
  rejected with an explanation (protobuf manifest) — extract the base
  APK with bundletool first.

## stuff i might add

resolving `resources.arsc` strings would be nice. `.aab` support
too (right now it just tells you to extract the base apk). more
rules when i run into real examples — deep links, that sort of
thing. no promises on timing, i work on this when i have an apk in
front of me that annoys me.

## Development

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

tests build their own binary AXML fixtures (`tests/axml_builder.py`),
real dex fixtures (`tests/dex_builder.py` — sorted id tables, proper
checksum/signature, so dexdump would accept them too) and a fake apk
in a temp dir, so no sample binaries needed. 177 tests right now.

found a false positive? open an issue with the manifest bit that
triggered it, that's the most useful bug report there is. new rule
ideas with a real example welcome too.

## License

MIT — see [LICENSE](LICENSE).

## nocoe's Android security toolbox

other stuff i made, same general area:

- [MetaXray](https://github.com/nocoe-ohayo/metaxray) — strip/check image metadata in the browser, nothing uploaded
- [cn-sdk-atlas](https://github.com/nocoe-ohayo/cn-sdk-atlas) — fingerprints for 63 chinese android SDKs (apkhawk's `--sdks` uses this)
- **APKHawk** (this repo) — the apk checker above, 41 rules, SARIF out
- [android-vuln-hunter-skills](https://github.com/nocoe-ohayo/android-vuln-hunter-skills) — 16 agent skills for poking at apks
- [VulnTriage MCP](https://github.com/nocoe-ohayo/vulntriage-mcp) — scoring/cvss/dedupe helpers for vuln reports
