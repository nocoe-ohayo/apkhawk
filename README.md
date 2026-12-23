English | [Chinese](README.zh-CN.md)

```
$ PYTHONPATH=src python3 -m apkhawk examples/sketchy-manifest.xml
APKHawk scan: examples/sketchy-manifest.xml
  package : com.example.quicktorch  version 3.2.1_fix2 (214)
  sdk     : min 21 / target 29
  score   : 0/100 (F)   critical=1  high=4  medium=10  low=1  info=1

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

same app as actual apk. somebody bump targetSdk to 35, .so still
2023 build. 16 KB page size say no:

```
$ python3 examples/make_sketchy_apk.py && apkhawk sketchy.apk
APKHawk scan: sketchy.apk
  package : com.example.quicktorch  version 3.2.1_fix2 (214)
  sdk     : min 21 / target 35
  score   : 0/100 (F)   critical=1  high=6  medium=11  low=1  info=1

[HIGH    ] AH113 Native library not 16 KB page-size aligned: libtorch.so
[HIGH    ] AH114 Stored native library not 16 KB aligned in the APK: libtorch.so
[MEDIUM  ] AH116 Native library with executable stack / W+X mapping: libtorch.so
[MEDIUM  ] AH117 Native library without RELRO: libtorch.so
... plus the whole manifest pile from before ...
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
forgot inside. parse dex id tables, see which dangerous api the
code reference. and parse ELF program headers of every .so, check
16 KB page size alignment, because that one bite at upload time.

ipa side same idea: parse Info.plist (binary one too, plistlib is
stdlib so still zero deps), ATS exceptions, provisioning profile +
entitlements inside it, Mach-O header flags, then same secret grep
over the whole bundle.

169 rules. ids AH001 to AH207. every finding got severity, evidence,
fix. score 0-100 is just for sorting. clean run mean "nothing
obvious". not mean safe. remember that.

## install

```bash
pip install apkhawk
apkhawk app.apk
apkhawk app.ipa
```

it's on PyPI now. repo version can be ahead of pypi one between
releases, if you want exact this code:

```bash
git clone https://github.com/nocoe-ohayo/apkhawk
cd apkhawk
pip install .
```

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
- deep links AH033: browsable https filter with no autoVerify is
  medium, any app can claim your host and race you for the link.
  http + autoVerify still flagged, app links don't verify over
  http. custom scheme (quicktorch://) is low, same hijack, smaller
  blast radius. per-filter pairing, VIEW in one filter and
  BROWSABLE in another don't combine into a fake deep link
- permissions: install packages, overlay, accessibility/device
  admin/notification listener services, dangerous permission
  pile-up, combos like READ_SMS + INTERNET
- custom permission with protectionLevel=normal guarding your stuff
- capability combos AH024: overlay + accessibility/notification
  listener service is high, that the banking trojan shape (fake
  login over real app, read screen, eat OTP). enumerate-all-packages
  + install-packages is dropper shape. read+receive+send SMS is
  whole SMS channel. one piece alone no combo, bind permission
  without its intent action not count, disabled service not count
- task hijack AH034: exported activity launchMode singleTask/
  singleInstance with taskAffinity empty or other package, or
  allowTaskReparenting=true. launcher singleTask with default
  affinity is normal, not flagged. signature-guarded exempt
- foreground service AH035: targetSdk 34+ service declare
  foregroundServiceType but matching FOREGROUND_SERVICE_<type>
  permission missing. manifest compile fine, startForeground
  throw on android 14, that trap. bitmask from axml and
  camera|microphone string both read. specialUse also need
  subtype <property>. targetSdk 33 same manifest legal, not graded
- sharedUserId AH008: deprecated, same-signature apps share process
  and private data, can't remove later without breaking updates.
  sharedUserMaxSdkVersion phase-out cap is low, cap below minSdk
  never apply so not flagged. persistent=true low too
- fileprovider paths AH120, file actually opened: root-path
  path="." high (whole filesystem grantable), root-path subdir
  and external-path "." medium, files/cache-path "." low,
  "../" segment walking out of the named base medium. scoped
  subdir quiet, unreferenced paths sample not graded, missing
  referenced file AH080. json metadata file_provider_paths
- shipped dev surface AH121/AH122: <profileable shell="true">
  medium, shell can profile release build without debuggable,
  shell=false quiet. <instrumentation> in shipped apk low,
  targeting another package medium, it still take adb to run,
  hygiene not remote hole
- signature-only permission request AH123: INSTALL_PACKAGES /
  READ_LOGS / BIND_* in uses-permission, third-party never
  granted those, system build or copy-paste. REQUEST_ versions
  obtainable, not this rule. usage access + write-settings
  special permission now counted too
- component traps AH127-AH130: intent-filter but no
  android:exported at targetSdk 31+ is AH127 medium, android 12+
  refuse install that, not implicit export. receiver racing SMS /
  outgoing-call broadcast with android:priority AH128, 999 that
  otp-stealer shape medium, small priority low, priority 0 quiet,
  exported=false still count, system deliver protected broadcast
  anyway. provider path rules AH129: grant-uri-permission covering
  whole provider (pathPrefix="/" or no path) medium, scoped prefix
  quiet, grants off inert. signature-guarded provider but
  path-permission reopen one path with weak permission medium,
  unguarded provider is AH030 story not double. dead storage
  permission AH130 low: WRITE_EXTERNAL_STORAGE dead targetSdk 30+,
  READ dead 33+, no maxSdkVersion cap mean platform ignore it and
  storage code never migrated. capped below cutoff quiet, that the
  right pattern
- declarations that don't do what they say AH140-AH143:
  autoVerify=true but filter missing VIEW/DEFAULT/BROWSABLE/
  https/host is AH140, verification never even run, https+
  browsable one medium because it look verified, http/custom
  scheme is AH033 story not double. inert <data> AH141:
  host/port/path with no scheme, or port/path with no host,
  android ignore the restriction, browsable one medium.
  scheme in one <data>, host in sibling same filter merge,
  quiet. mimeType-only quiet. two providers claim same
  authority AH142 medium, semicolon list count per entry,
  same provider twice quiet. activity-alias targetActivity
  point at no declared activity AH143 medium, target disabled
  low, relative .Main resolve against package quiet
- declarations that bite later AH156-AH159: same component
  class declared twice both enabled AH156 medium, .Main and
  fully-qualified same class, disabled copy is deliberate
  override quiet. installLocation=preferExternal AH157 low,
  axml enum int read too, auto/internalOnly quiet.
  defaultToDeviceProtectedStorage=true AH158 medium, default
  storage readable before first unlock, token written normal
  way land there too. preserveLegacyExternalStorage AH159
  low, AH006 quieter sibling, minSdk 31+ platform ignore it
  so quiet there, dead not risky
- lock-screen / pre-unlock surface AH164-AH167: exported
  showWhenLocked/turnScreenOn activity AH164 medium, any app
  can summon it over keyguard, own alarm exported=false quiet,
  signature guard quiet, implicit export pre-31 count.
  directBootAware + exported AH165 medium, reachable before
  first unlock, application-level inherit, component opt-out
  quiet, non-exported boot shape quiet. <permission-tree>
  AH166, app can add permissions at runtime under that prefix,
  own package low, foreign prefix medium. impossible sdk
  window AH167 medium, maxSdk or targetSdk below minSdk,
  equal pin quiet
- visibility / capture AH188-AH191: forceQueryable=true
  AH188, application medium component low, every app can
  find you and read version, package visibility opt-out.
  allowAudioPlaybackCapture=true AH189 low, explicit only,
  unset already allow capture targetSdk 29+ so absent quiet,
  capturing side still need RECORD_AUDIO + projection prompt.
  broad <queries> AH190: MAIN+LAUNCHER medium, that see
  every launchable app. browsable https no host low, host
  scoped quiet, named package quiet. exported provider
  multiprocess=true AH191 medium, instance can run in
  client process, process-local check mean nothing there.
  not exported quiet
- network config AH070-AH075, deep now: cleartext per scope (domains
  named in evidence, loopback-only is low), trusting user CA,
  pin-set expired / expiring in 30 days / unreadable expiration
  (expired pins don't break app, pinning just silently stop, that
  the trap), broken or empty pin-set, single pin no backup,
  overridePins=true trust anchor bypass pinning (user CA one is
  high), bundled @raw CA named low, pin-set in base-config or
  trust-anchors outside any config where android ignore it,
  domain-config with no domain, wildcard/scheme domain entry that
  can't match as written. debug-overrides not flagged, that dev
  setup. only config manifest actually reference, unused sample
  file in res/xml is not active, not flagged. json metadata
  network_security list scopes, pin-sets, expiry
- backup rules AH076-AH079, file actually opened now (before only
  AH003 note a file declared): fullBackupContent +
  dataExtractionRules parse, cloud-backup vs device-transfer vs
  legacy section graded separate (cloud sensitive include high,
  auth.db / token.xml / whole sharedpref domain that kind),
  covering exclude suppress, exclude of one file don't cover whole
  domain, boring include like notes.txt not flagged. DER missing
  cloud or device-transfer section is AH079, missing channel stay
  on platform defaults. unknown include/exclude domain AH079 low,
  that line do nothing. AH077 era gap: fullBackupContent only +
  targetSdk 31+ (12+ extraction ignore old file), or
  dataExtractionRules only + minSdk under 31. AH078
  fullBackupContent=true back up everything, restoreAnyVersion,
  cloud backup with encryption-capability check off.
  allowBackup=false make rules inert, not graded. referenced
  rules file missing is AH080, not silence. json metadata
  backup_rules list sections + sensitive includes
- signing AH060-AH066, cert actually parsed now (own DER reader,
  zero deps): debug cert (subject CN, not substring hunt), v1-only,
  no signing material, cert expired / not yet valid / expiring in
  90 days AH063, weak signature digest MD5/SHA-1 AH064 (PSS with no
  params defaults to SHA-1, that trap too), small key RSA/DSA under
  2048 or EC under P-224 AH065, v1 and v2 signer certs differ
  AH066 (spliced blocks; v3 rotation lineage exempt, chain cert in
  the PKCS#7 is not mistaken for the signer). PKCS#7 with zero
  certs in it signs nothing. cert that won't parse deep is AH080,
  not silence. json metadata signing.certificates list subject,
  issuer, validity, algorithm, key size, sha256 fingerprint
- secrets in dex/assets/manifest meta-data: AWS, Google/Firebase,
  Slack, GitHub incl fine-grained PAT, private key block, Stripe
  secret key, Telegram bot token, and bunch more token shapes.
  evidence redacted, first 4 chars only. Stripe `pk_` publishable
  not flagged, those ship by design. placeholder like YOUR_API_KEY
  don't hide a real key later in same file
- dex api references AH090-AH099 + AH119: Runtime.exec /
  ProcessBuilder, DexClassLoader and friends, WebView
  addJavascriptInterface, weak crypto DES/RC4/AES-ECB/MD5/SHA-1/
  HmacMD5/PBE, TLS shortcut like SslErrorHandler.proceed and
  home-grown TrustManager, device id api (IMEI, serial, MAC...),
  ObjectInputStream.readObject. deeper webview AH097:
  setWebContentsDebuggingEnabled / setSavePassword / setSaveFormData /
  third-party cookies low (boolean argument not visible, false is
  hardening, finding say so), setMixedContentMode +
  MIXED_CONTENT_ALWAYS_ALLOW constant in same dex medium, either
  half alone not flagged. world-readable storage AH098:
  MODE_WORLD_READABLE/WRITEABLE medium, public external storage
  dir low, app-specific external dir fine. sms sending AH099:
  SmsManager sendTextMessage family medium, getDefault alone fine.
  mutable PendingIntent AH119: FLAG_MUTABLE + PendingIntent factory
  in same dex medium, flag alone low, FLAG_IMMUTABLE fine
  data-stealing shapes AH131-AH134 now too: clipboard read
  medium / write low AH131 (EditText.getText is not clipboard,
  owner match), screen capture AH132 MediaProjection
  createVirtualDisplay + accessibility takeScreenshot medium,
  createScreenCaptureIntent alone low, DisplayManager virtual
  display quiet. sensitive content:// uri AH133: sms/call_log/
  contacts/calendar string + ContentResolver query/insert/
  update/delete in same dex medium, uri alone low, pairing
  per-dex, content://media gallery quiet, evidence authority
  only no path id. usage/notification reading AH134:
  UsageStatsManager queryUsageStats/queryEvents and
  NotificationListenerService.getActiveNotifications medium,
  posting notification quiet
  more dex shapes AH144-AH147: location AH144
  requestLocationUpdates medium (LocationManager + fused
  client), one-shot last-known/current low, plumbing quiet.
  accessibility injection AH145 performGlobalAction /
  dispatchGesture / node performAction medium, reading tree
  quiet. overlay window AH146 WindowManager.addView + overlay
  LayoutParams type same dex medium, either half alone low,
  ViewGroup.addView not it. account credentials AH147
  getPassword/peekAuthToken/getAuthToken medium, enumerate
  accounts low, same name other owner quiet
  collection shapes AH152-AH155 too: tracking id AH152 ad id /
  app-set id / ANDROID_ID low (constant only count on
  Settings.Secure, app constant same name quiet), MediaDrm
  getPropertyByteArray medium, property name not visible,
  deviceUniqueId is the bad one, vendor is not, finding say
  check. capture AH153 AudioRecord.startRecording /
  MediaRecorder.start medium, setAudioSource / openCamera low,
  ProcessBuilder.start is AH090 not capture. package
  enumeration AH154 getInstalledPackages/Applications medium,
  intent query low, getPackageInfo one package quiet. wifi/
  bluetooth scan AH155 getScanResults medium, BSSID around you
  is location with extra steps, connection info / startScan
  low. reference level only, don't know user tap or background,
  bypass shapes AH168-AH171 too: reflection AH168
  setAccessible + getDeclared* same dex medium, alone low,
  getDeclared* alone quiet, split dex stay low. vpn AH169
  Builder.establish medium, prepare low. keyguard AH170
  requestDismissKeyguard / disableKeyguard medium, reenable
  quiet. key export AH171 PrivateKey/SecretKey.getEncoded
  medium, raw key bytes out, PublicKey.getEncoded quiet
  root/read/hide/grant AH192-AH195 too: exact su string
  ("/system/bin/su", "su -c ...") + exec same dex AH192
  medium, su string alone low, root-check probe shape,
  substring su in longer word quiet. accessibility tree
  reading AH193 medium getRootInActiveWindow /
  findAccessibilityNodeInfos*, AH145 was injection half,
  this read half. package hide/disable AH194:
  setComponentEnabledSetting low, hide own icon shape,
  alias switching do it too. disable/delete other package
  medium. grantUriPermission AH195 + write flag same dex
  medium, grant alone low, flag alone quiet, pairing
  per-dex not call site
  paired shapes AH200-AH203 too, one half alone is normal
  code: "SHA1PRNG" string + SecureRandom.getInstance same
  dex AH200 medium, setSeed alone low, plain Random quiet.
  zip entry reading + file-write sink same dex AH201
  medium, zip-slip shape, entry alone low, write alone
  quiet, careful extractor look same, finding say check
  the path join. WebView loadUrl + intent extra/data read
  same dex AH202 medium, either alone quiet, url may still
  be hardcoded constant, no data flow claim. call-state
  listen + recorder start same dex AH203 medium,
  call-recording shape, listen alone low, recording alone
  is AH153, audio source arg not visible
  more paired shapes AH204-AH207, same deal: parcelable/
  serializable intent extra read + startActivity/startService/
  sendBroadcast same dex AH204 medium, intent-redirection
  shape, either half quiet, string extra is not this rule.
  EditText.getText + SharedPreferences putString same dex
  AH205 medium, typed password into plaintext prefs shape,
  EncryptedSharedPreferences/MasterKey in same dex drop it
  low, search box + theme name look same, finding say so.
  DownloadManager.enqueue + addRequestHeader (credentialed
  download) or public-dir destination same dex AH206 medium,
  enqueue alone low, header alone quiet. BiometricPrompt.
  authenticate with no CryptoObject built in same dex AH207
  medium, success is just boolean app check, hook callback
  skip finger. CryptoObject present quiet. that one absence
  shape, crypto built in other dex still fire, detail say so
  don't pretend
  it parse string_ids/type_ids/field_ids/method_ids in every .dex,
  assets payload included. owner+name match, and subclass owner
  resolve through class hierarchy, so MyWebView bridge still count.
  a string that just say "exec" don't fire
- 16 KB page size AH113-AH115: every .so in the apk, parse ELF
  program headers myself, 32/64-bit LE/BE. 64-bit PT_LOAD p_align
  under 16384 is AH113. stored uncompressed .so also need data
  offset 16 KB aligned inside zip, that's AH114, read from local
  zip header so zipalign padding count right. extractNativeLibs=true
  skip offset part, libs extracted at install anyway. 32-bit lib
  skipped on purpose, 16 KB devices are 64-bit only, requirement
  don't apply to them. bitness from ELF header, not folder name.
  .so that don't parse is AH115 info, not silence. targetSdk 35+
  is high, older is medium, play requirement bite at 35. json
  metadata page_size_16k say checked/skipped/ready, ready only
  true when every 64-bit lib really checked and passed
- native hardening AH116-AH118, same phdrs, 32-bit libs included
  (exec stack don't care about bitness): executable PT_GNU_STACK
  or no GNU_STACK at all, W+X PT_LOAD (that one high), no
  PT_GNU_RELRO so GOT stay writable, e_type not ET_DYN so no
  ASLR for that lib. dynamic section actually read now
  AH135-AH137: DT_TEXTREL text relocation medium, RELRO segment
  but no DT_BIND_NOW is partial RELRO low AH136, .dynsym fully
  read and no __stack_chk_fail import is no canary low AH137.
  tables past the 8 MiB read prefix mean not checked, negative
  claim not made. DT_NEEDED/RPATH string decoded too AH148:
  relative/empty(=cwd)/shared-storage search path medium,
  dependency loaded by relative path medium, $ORIGIN and
  absolute system path quiet. unbounded libc import AH149
  gets medium, strcpy/strcat/sprintf low, _chk variant quiet.
  json metadata native_hardening list which lib tripped what.
  deeper now AH184-AH187: PT_GNU_PROPERTY note present but
  BTI/PAC (arm64) or IBT/SHSTK (x86_64) bit missing AH184 low,
  no property segment quiet, old toolchain not graded.
  relocation table read (RELA/REL/JMPREL), target land in
  executable PT_LOAD AH185 medium, loader patch code page
  writable, normal .data.rel.ro/.got target quiet. BIND_NOW +
  RELRO but DT_PLTGOT outside RELRO segment AH186 medium, full
  RELRO on paper GOT still writable. PT_LOAD geometry broken
  AH187 medium: filesz > memsz, offset+filesz past EOF,
  vaddr+memsz wrap, vaddr/offset not congruent mod p_align.
  dynsym defined vs undefined split too, lib define own strcpy
  not import anymore
- resources.arsc AH176-AH179 now parsed for real, package/type/
  config chunks down to the value. @7f0d0001 resolve to exact
  res/xml file, per config, so unreferenced sample config stop
  getting graded as live one. same referenced config point at
  different file per locale/sdk is AH176 medium, every variant
  scanned, clean default don't cover fr one. numeric id resolve
  to nothing AH177 medium, config author think they ship never
  apply. file resource path escape res/ (../, absolute, assets/)
  AH178 medium, aapt don't write that, table hand-edited.
  package id declared twice / 0x7f name != manifest package
  AH179. no arsc keep old candidate sweep, unreadable arsc
  AH080 not silence. json metadata resources list packages +
  resolved reference
- embedded payload AH139: nested .apk / non-classes .dex /
  assets jar medium, .so outside lib/<abi>/ low. code manifest
  never declare, dropper/plugin shape. normal classes.dex +
  lib layout quiet. json metadata embedded_payloads
- old minSdk/targetSdk and legacy behavior they keep alive
- if scan hit decompression budget, that's AH080 finding. partial
  scan never pretend it's clean

ipa checks AH100-AH112, and app extensions get checked too now:
every PlugIns/*.appex (and the Watch app) run same plist rules,
plus own _CodeSignature and Mach-O PIE. extension with ATS off
used to sail through, main app clean or not. finding title say
which extension. broken extension plist is AH080, not dead scan:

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
- privacy manifest AH126: PrivacyInfo.xcprivacy actually read,
  main app + frameworks + extensions. NSPrivacyTracking=true
  medium when no NSUserTrackingUsageDescription for ATT prompt,
  low when string present, tracking domains named. sensitive
  collected type (precise location, health, payment...) linked
  or tracked low. no privacy manifest not flagged, only some
  apps/sdk required ship one, offline can't know. broken one
  AH080. json metadata privacy_manifests
- background modes AH138: UIBackgroundModes location/audio
  medium, voip/bluetooth/processing low, fetch + remote-
  notification quiet. app keep sensing with screen off, explain
  it in privacy label
- profile for wrong app AH150: main app embedded profile
  application-identifier bundle part != CFBundleIdentifier
  medium, wildcard TEAM.* / TEAM.com.example.* quiet,
  extension profile not compared, it name extension on purpose.
  empty privacy usage description AH151 low, key present but
  string empty, prompt show blank reason, inventory AH107
  still list it
- mach-o load commands AH160/AH161 now read, not just header:
  MH_ALLOW_STACK_EXECUTION AH160 medium per slice, xcode
  normal build don't set that. LC_RPATH + dylib path AH161
  relative/tmp/shared-storage medium, absolute non-system
  low, @rpath and @executable_path/Frameworks quiet,
  extension ../../Frameworks climb quiet too, that normal.
  powerful entitlement AH162 critical-alerts / family-
  controls / vpn / packet-tunnel / wildcard keychain medium,
  normal TEAM.bundle keychain group quiet. only profile
  build show it, app store ipa no profile so nothing there
  prove nothing. zip entry traversal name AH163 medium,
  apk and ipa both, ../ segment / leading slash / drive /
  ..\\ shape, foo..bar filename quiet
- provenance / privacy surface AH172-AH175: cryptid=0
  AH172 low, explicit not-encrypted, dev build or decrypted
  repackage, cryptid=1 and no encryption command quiet.
  always-on location key AH173 medium, WhenInUse-only quiet.
  broad document type AH174 low, public.data/item/content
  claim open-any-file, specific UTI quiet. query schemes
  AH175 low, probing cydia/social/payment scheme or 10+
  list is installed-app fingerprinting, one partner quiet
- mach-o deeper AH180-AH183: segment initprot read, W+X segment
  or writable __TEXT AH180 medium, normal __TEXT r-x / __DATA
  rw- quiet, maxprot not graded. LC_BUILD_VERSION platform
  AH181 medium when slice built for simulator/macos/driverkit
  inside ios bundle, ios/watchos/catalyst quiet. code signature
  superblob actually parsed now, seek to EOF blob header window
  never see: ad-hoc CodeDirectory AH182 medium, linker-signed
  low. embedded entitlements AH183, the grant kernel enforce,
  present on app store build too so no profile blind spot:
  get-task-allow high, powerful entitlement / aps development
  medium, clean quiet. profile copy stop double-count when
  embedded one read. DER entitlements slot recorded not parsed
- scheme / lan / simulator / tunnel AH196-AH199: claiming
  system scheme https/tel/mailto AH196 medium, custom scheme
  is AH106, this one intercept other app link. broad
  Bonjour AH197 low, browse _ssh/_smb/_http infra type or
  8+ service, map user wifi. own service type quiet.
  simulator metadata AH198 medium DTPlatformName /
  supported platforms say iphonesimulator, dev build escape,
  iphoneos/macosx quiet. network extension point AH199
  medium packet-tunnel/app-proxy/dns-proxy/filter in appex
  plist, traffic interception capability, entitlement
  visible or not. share extension quiet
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
apkhawk app.apk --format github      # ::error/::warning annotations in ci log
apkhawk app.apk --min-severity high   # display only, score still count all
apkhawk app.apk --fail-on high        # exit 1 if high or worse
apkhawk app.apk --only-rule AH001,AH090 --fail-on high   # gate on subset
apkhawk app.apk --exclude-rule AH007
apkhawk app.apk --no-secrets
apkhawk app.apk --no-dex
```

github format is workflow commands, one annotation per
finding, capped 50 and summary say if capped. no fake
file/line, apk is binary blob, sarif is security-tab one.
title/detail escaped, crafted component name can't forge
second ::error line.

only/exclude-rule is not display filter. score and
--fail-on cover kept rules only, report count filtered
out, json carry rule_filter. exclude win over only.
typo id exit 2, only-rule keep 0 warn loud, not silent
clean. baseline write after filter, so baseline file
only contain kept rules.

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
`endpoints`, `no-secrets`, `no-dex`, `baseline`, `only-rule`,
`exclude-rule`, `upload-sarif`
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

## dynamic, sort of

static say dex reference Runtime.exec. don't say it ever run.
so generate frida hooks from the findings:

```bash
apkhawk frida app.apk -o hooks.js
frida -U -f com.example.app -l hooks.js
```

only hook api the evidence actually named. AH090 named
Runtime.exec, hook that, not whole catalog. weak crypto hook
getInstance but only log when DES/ECB whatever the finding
named show up. sensitive content:// uri hook resolver verbs,
only log that authority. su string hook exec doors, only log
su-shaped command. manifest finding like debuggable got no
hook, script header say so, no invented target.

observe only. original call always run, return value pass
through, exception rethrow. args summarized by default,
string length + first 4 chars, byte[] length only. command
and token don't belong in shared log. your own app and you
need whole string, `--full-args`. `--all` hook whole catalog,
noisy, your call. `--rule AH090` narrow it. `--stack` log
java call stack per hit, noisy but say which call site.
AH200-AH207 in catalog too, SHA1PRNG hook filtered like
weak crypto. same method named by two rules (MediaRecorder
.start is AH153+AH203) hook once, label merged, logcat map
it back to both. no double log.

honest bit: script generated offline, syntax checked in tests,
not verified on real device. no phone in ci lol. hook never
fire prove nothing, call may be dead code or behind
reflection/native. your device, your frida-server, apkhawk
never talk to device. android only, ipa get refused.

already got a logcat capture? map it back:

```bash
adb logcat --pid=$(adb shell pidof com.example.app) > capture.log
apkhawk logcat app.apk capture.log
apkhawk logcat app.apk capture.log --format json
```

three piles. observed: static finding + runtime signal in
capture. runtime-only: signal, no static finding, that how
reflection/native/packed code look, or another process if
capture wasn't per-app. static-only: finding, no signal,
dead code or you just didn't tap that button. absence in one
capture prove nothing. manifest/signing/native finding logcat
can't see either way, listed separate, not called static-only.

signal is specific shape, Runtime.exec / DexClassLoader /
cleartext-blocked platform message, that kind. line saying
"executing task" don't count. frida hook line from above
count double, it map straight back to its rule. example line
in report redacted, token/password/bearer/jwt shape stripped.
capture with binary junk in it still parse, bad byte don't
kill whole report. mixed capture, other app lines pollute
runtime-only? `--pid 4242` keep only that process, pid-less
lines filtered too and counted, not silently kept. signal
line say first-last line + pid it seen from.

try the whole loop on the demo app. real output, just ran it:

```
$ python3 examples/make_dynamic_apk.py
wrote dynamic.apk
$ apkhawk frida dynamic.apk -o hooks.js
apkhawk: 10 hooks; no hook for AH001, AH004, AH020, ...
$ apkhawk logcat dynamic.apk examples/sample-logcat.txt
APKHawk logcat: dynamic.apk
  package : com.example.quicktorch
  lines   : 9 (8 parsed as logcat)

observed (5) — static finding + runtime signal in this capture
  AH004  x1  cleartext blocked by platform
  AH090  x1  command execution
  AH093  x1  frida hook fired
  AH133  x1  sensitive provider uri  L6  pid 4242
      L6 W/QuickTorch: query content://sms/inbox token=<redacted>
  AH192  x1  su execution

runtime-only (1) — ...
  AH154  x1  package enumeration

static-only (4) — ...
  AH001
  AH091
  AH092
  AH099
```

sample-logcat.txt is hand-written synthetic, not a device
capture. it show the parser shape, nothing more. demo apk
same deal, dex id tables only, android won't run it. real
app + your device is where frida part earn its keep.

## what it don't do

- dex check is reference level. it know dex refers to Runtime.exec.
  don't know reachable or not, don't know what it run. no
  decompile, no call graph, no data flow. reflection/native/packed
  code invisible. exported activity that validate input properly
  still flagged. go read it, that's the point
- resource reference resolve through resources.arsc now, but
  only simple value. styleable/bag map entry present-not-chased,
  theme attr chain not followed
- secret scan is regex. miss obfuscated/split secret. sometime flag
  test fixture. clean don't mean no secret
- endpoint extraction also regex. runtime-built url won't show
- signing check reads the certificate, don't verify signature.
  expired cert still install on android, that's why it's medium
  not critical. use `apksigner verify` / `codesign --verify` for
  actual verification
- native check is headers/tables only. p_align + zip offset +
  phdr flags + PT_DYNAMIC/.dynsym names, that's it. don't load
  the .so, don't see code that assume 4 KB page at runtime
  (mmap length, mprotect...), unsafe-import check is import
  names only, careful strcpy still flag low, canary absence
  on tiny lib can be legit, finding
  say so. .so inside nested zip/jar not checked. ready=true mean
  headers line up, not guarantee app actually run on 16 KB device
- deep link: autoVerify taken at face value. offline tool can't
  fetch assetlinks.json and check it actually verify. declared
  verified and really verified are different things
- nsc/backup: pin check is shape + expiry, don't know pin match
  real server key (offline, no network). backup sensitive path is
  name heuristic, database called cache.db still flag, credential
  file called data.bin slip. rules in code (BackupAgent) not read
- ipa: main app + .appex + Watch app plists checked. frameworks
  listed in json metadata but not scanned one by one (their
  Info.plist ATS don't even apply, host app rules win).
  mach-o check is header flags + load commands + segments +
  code-signature superblob/entitlements, no hash verification,
  no disassembly, framework binaries not mach-o checked,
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

883 tests. they build own binary AXML (nsc/backup/fileprovider config
included), resources.arsc table, real dex fixture, fake ipa (plist + mach-o header, .appex included), DER signing certs / PKCS#7 and synthetic ELF
.so (good, bad, exec-stack, malformed) in temp dir, no sample
binary needed.

false positive? open issue with manifest bit that triggered it.
that help most.

MIT license, see LICENSE.

other stuff i made: [MetaXray](https://github.com/nocoe-ohayo/metaxray),
[cn-sdk-atlas](https://github.com/nocoe-ohayo/cn-sdk-atlas) (63 Chinese SDK fingerprints,
--sdks use this),
[android-vuln-hunter-skills](https://github.com/nocoe-ohayo/android-vuln-hunter-skills) (16 agent skills),
[VulnTriage MCP](https://github.com/nocoe-ohayo/vulntriage-mcp)

