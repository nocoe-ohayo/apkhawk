# APKHawk

[![tests](https://github.com/nocoe-ohayo/apkhawk/actions/workflows/test.yml/badge.svg)](https://github.com/nocoe-ohayo/apkhawk/actions/workflows/test.yml)
[![python](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![license](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![dependencies](https://img.shields.io/badge/dependencies-none-brightgreen.svg)](pyproject.toml)

A small static security scanner for Android APKs. Point it at an `.apk`,
get a report in about a second.

I kept running into the same situation: I want a quick first look at an
APK — is it debuggable, what's exported, does it allow cleartext, is
there an API key sitting in the dex — but the heavyweight tools want a
JVM, a decompiler, and ten minutes of my life. APKHawk is the opposite
of that. Pure Python, zero dependencies, no network calls. It reads the
binary manifest itself (yes, real AXML, not just apktool output), pokes
at the signing block, scans for bundled credentials, and tells you what
looks off.

It's a first pass, not an audit. Think of it as the thing you run
*before* deciding whether an APK deserves a proper look in jadx.

![APKHawk scanning a sample APK in a terminal, listing findings by severity](docs/apkhawk-scan.png)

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
| Bundled secrets | AWS / Google / Slack / GitHub key shapes, private key blocks, hardcoded `api_key = "..."`, and manifest `<meta-data>` keys — `*_SECRET` values are high, generic API keys medium, vendor appkeys / maps keys (designed to ship) low with a restrict-it note. Placeholders (`YOUR_API_KEY`, `example-...`) don't mask a real key later in the same file; evidence is always redacted |
| Code strings | hardcoded `http://` hosts referenced from dex files |
| Bundled SDKs (`--sdks`) | 56 Chinese SDK fingerprints via [cn-sdk-atlas](https://github.com/nocoe-ohayo/cn-sdk-atlas) — package names, `.so` files, meta-data keys |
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

## Output formats & CI

```bash
apkhawk app.apk --format json        # machine-readable
apkhawk app.apk --format markdown    # paste into a PR or issue
apkhawk app.apk --format sarif -o results.sarif   # GitHub code scanning
apkhawk app.apk --format html -o report.html      # standalone page, attach to an issue
apkhawk app.apk --sdks                            # + bundled Chinese SDK fingerprints
apkhawk app.apk --min-severity high  # only show the scary stuff (score/--fail-on still count all)
apkhawk app.apk --fail-on high       # exit 1 if anything high+ shows up
apkhawk app.apk --no-secrets         # skip the credential scan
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
`no-secrets`, `baseline`, `upload-sarif` (default `true`),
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
(56 SDKs: Umeng, JPush, Pangle, Amap, WeChat/Alipay, push channels,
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
manifest only references the config by resource id.

## Limitations (the honest list)

- **Manifest-level, not code-level.** No decompilation, no data-flow
  analysis. An exported activity that properly validates its intents
  will still get flagged — that's your cue to go read it, not proof
  it's exploitable.
- **Resource references aren't resolved.** `@7f0d0001` stays
  `@7f0d0001`. Labels, icons and config file names may show as ids.
- **Secret scanning is regex-based.** It catches common key shapes and
  will occasionally flag a test fixture. It will also miss obfuscated
  or split-up secrets. Don't treat a clean run as "no secrets".
- **Signing checks are presence checks.** It detects the v2+ signing
  block and debug certificates; it does not verify signatures. Use
  `apksigner verify` for that.
- Split APKs / app bundles: point it at the base APK. `.aab` files are
  rejected with an explanation (protobuf manifest) — extract the base
  APK with bundletool first.

## Roadmap

- [ ] Resolve `resources.arsc` string references
- [ ] `.aab` (protobuf manifest) support
- [x] Baseline/allowlist file for CI (`--baseline known-issues.json`)
- [ ] More rules: deep-link intent filters, `WebView` bridge hints from
      dex strings, `android:allowTaskReparenting`, tapjacking flags
- [x] Compare two APK versions and diff the findings (`apkhawk diff`)

## Development

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

The tests build their own binary AXML fixtures (there's a tiny encoder
in `tests/axml_builder.py`) and assemble a fake APK in a temp dir, so
the suite needs no sample binaries and runs in milliseconds.

Issues and PRs welcome — especially new rules with a real-world example
of the thing they catch. If APKHawk flagged something dumb in your app,
that's a bug report I want to read.

## License

MIT — see [LICENSE](LICENSE).

## nocoe's Android security toolbox

- [MetaXray](https://github.com/nocoe-ohayo/metaxray) — zero-upload image metadata audit/scrub in the browser, re-audit 100→0
- [cn-sdk-atlas](https://github.com/nocoe-ohayo/cn-sdk-atlas) — Chinese Android SDK fingerprint database + detector CLI, 56 SDKs
- **APKHawk** (this repo) — zero-dependency APK security scanner CLI, 31 rules, SARIF output
- [android-vuln-hunter-skills](https://github.com/nocoe-ohayo/android-vuln-hunter-skills) — 13 agent skills that audit APKs like an Android security researcher
- [VulnTriage MCP](https://github.com/nocoe-ohayo/vulntriage-mcp) — deterministic vuln triage MCP tools: scoring / CVSS / dedupe / Jira drafts
