"""Dynamic-analysis helpers: turn static findings into runtime checks.

Static scan says "dex references Runtime.exec". It don't say the
call ever runs. Two bridges, both offline, both honest about it:

- ``frida_script(result)``: a Frida JS file that hooks exactly the
  dangerous APIs the findings named in their evidence (nothing
  extra unless ``--all``). You run it on your own device/emulator
  with your own frida-server. apkhawk never talks to a device.

- ``parse_logcat`` / ``correlate_logcat``: read a logcat capture
  you took (``adb logcat --pid=...``), map runtime signals back
  to rule ids, and split the result three ways: observed (static
  finding + runtime signal), static-only (finding, no signal in
  this capture — dead code, or just not exercised), runtime-only
  (signal, no static finding — reflection/native/packed code
  looks exactly like that). Manifest findings that logcat can't
  see either way are listed separately, not called static-only.

Not verified on a real device by the test suite. The generated JS
is syntax-checked with node when node is around, and the target
selection / escaping is unit-tested, but "hook fired on a phone"
is a claim only a phone can make.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

from .models import SEVERITY_RANK, ScanResult

# ------------------------------------------------------------------
# Frida hook catalog.
#
# (rule_id, evidence_api, java_class, frida_method)
#
# evidence_api is the exact string dex.py puts in Finding.evidence
# ("java.lang.Runtime.exec", before the " (classes.dex)" part, and
# before " via <subclass>" when the ref was subclass-owned — the
# resolved platform API is the one worth hooking). Exact match on
# purpose: substring matching would hook APIs the finding never
# named, and a hook list that invents targets is worse than a
# short one.
#
# <init> becomes $init, that's Frida's spelling for constructors.
# Interface targets (PrivateKey, SecretKey, AccessibleObject) are
# best-effort: Frida hooks the interface method table, concrete
# implementations may or may not route through it. The generated
# script wraps every target in try/catch so one bad hook never
# kills the rest.
# ------------------------------------------------------------------

_CATALOG: list[tuple[str, str, str, str]] = []


def _cat(rule: str, *apis: str) -> None:
    for api in apis:
        cls, _, method = api.rpartition(".")
        if method == "<init>":
            method = "$init"
        _CATALOG.append((rule, api, cls, method))


_cat("AH090",
     "java.lang.Runtime.exec",
     "java.lang.ProcessBuilder.start",
     "java.lang.ProcessBuilder.<init>")
_cat("AH091",
     "dalvik.system.DexClassLoader.<init>",
     "dalvik.system.InMemoryDexClassLoader.<init>",
     "dalvik.system.DexFile.loadDex",
     "dalvik.system.DexFile.<init>",
     "dalvik.system.BaseDexClassLoader.<init>",
     "dalvik.system.PathClassLoader.<init>",
     "java.lang.System.load",
     "java.lang.Runtime.load")
_cat("AH092",
     "android.webkit.WebView.addJavascriptInterface",
     "android.webkit.WebSettings.setAllowUniversalAccessFromFileURLs",
     "android.webkit.WebSettings.setAllowFileAccessFromFileURLs",
     "android.webkit.WebSettings.setAllowFileAccess")
_cat("AH094",
     "android.webkit.SslErrorHandler.proceed")
_cat("AH095",
     "android.telephony.TelephonyManager.getDeviceId",
     "android.telephony.TelephonyManager.getImei",
     "android.telephony.TelephonyManager.getMeid",
     "android.telephony.TelephonyManager.getSubscriberId",
     "android.telephony.TelephonyManager.getSimSerialNumber",
     "android.telephony.TelephonyManager.getLine1Number",
     "android.telephony.TelephonyManager.getVoiceMailNumber",
     "android.telephony.SubscriptionInfo.getIccId",
     "android.os.Build.getSerial",
     "android.net.wifi.WifiInfo.getMacAddress",
     "android.bluetooth.BluetoothAdapter.getAddress")
_cat("AH096",
     "java.io.ObjectInputStream.readObject",
     "java.beans.XMLDecoder.readObject")
_cat("AH097",
     "android.webkit.WebView.setWebContentsDebuggingEnabled",
     "android.webkit.WebSettings.setSavePassword",
     "android.webkit.WebSettings.setSaveFormData",
     "android.webkit.CookieManager.setAcceptThirdPartyCookies")
_cat("AH098",
     "android.os.Environment.getExternalStorageDirectory",
     "android.os.Environment.getExternalStoragePublicDirectory")
_cat("AH099",
     "android.telephony.SmsManager.sendTextMessage",
     "android.telephony.SmsManager.sendMultipartTextMessage",
     "android.telephony.SmsManager.sendDataMessage",
     "android.telephony.gsm.SmsManager.sendTextMessage",
     "android.telephony.gsm.SmsManager.sendMultipartTextMessage",
     "android.telephony.gsm.SmsManager.sendDataMessage")
_cat("AH124",
     "android.app.admin.DevicePolicyManager.wipeData",
     "android.app.admin.DevicePolicyManager.resetPassword",
     "android.app.admin.DevicePolicyManager.lockNow",
     "android.app.admin.DevicePolicyManager.setCameraDisabled")
_cat("AH125",
     "android.content.pm.PackageInstaller$Session.commit",
     "android.content.pm.PackageManager.installPackage")
_cat("AH131",
     "android.content.ClipboardManager.getPrimaryClip",
     "android.content.ClipboardManager.getText",
     "android.text.ClipboardManager.getText",
     "android.content.ClipboardManager.setPrimaryClip",
     "android.content.ClipboardManager.setText",
     "android.text.ClipboardManager.setText")
_cat("AH132",
     "android.media.projection.MediaProjectionManager"
     ".createScreenCaptureIntent",
     "android.media.projection.MediaProjection.createVirtualDisplay",
     "android.accessibilityservice.AccessibilityService.takeScreenshot")
_cat("AH134",
     "android.app.usage.UsageStatsManager.queryUsageStats",
     "android.app.usage.UsageStatsManager.queryEvents",
     "android.app.usage.UsageStatsManager.queryAndAggregateUsageStats",
     "android.service.notification.NotificationListenerService"
     ".getActiveNotifications")
_cat("AH144",
     "android.location.LocationManager.requestLocationUpdates",
     "android.location.LocationManager.requestSingleUpdate",
     "com.google.android.gms.location.FusedLocationProviderClient"
     ".requestLocationUpdates",
     "android.location.LocationManager.getLastKnownLocation",
     "com.google.android.gms.location.FusedLocationProviderClient"
     ".getLastLocation",
     "com.google.android.gms.location.FusedLocationProviderClient"
     ".getCurrentLocation")
_cat("AH145",
     "android.accessibilityservice.AccessibilityService"
     ".performGlobalAction",
     "android.accessibilityservice.AccessibilityService.dispatchGesture",
     "android.view.accessibility.AccessibilityNodeInfo.performAction")
_cat("AH147",
     "android.accounts.AccountManager.getPassword",
     "android.accounts.AccountManager.peekAuthToken",
     "android.accounts.AccountManager.getAuthToken",
     "android.accounts.AccountManager.getAccounts",
     "android.accounts.AccountManager.getAccountsByType",
     "android.accounts.AccountManager.getAccountsByTypeAndFeatures")
_cat("AH152",
     "com.google.android.gms.ads.identifier.AdvertisingIdClient"
     ".getAdvertisingIdInfo",
     "com.google.android.gms.appset.AppSetIdClient.getAppSetIdInfo",
     "android.media.MediaDrm.getPropertyByteArray")
_cat("AH153",
     "android.media.AudioRecord.startRecording",
     "android.media.MediaRecorder.start",
     "android.media.MediaRecorder.setAudioSource",
     "android.hardware.camera2.CameraManager.openCamera",
     "android.hardware.Camera.open")
_cat("AH154",
     "android.content.pm.PackageManager.getInstalledPackages",
     "android.content.pm.PackageManager.getInstalledApplications",
     "android.content.pm.PackageManager.queryIntentActivities",
     "android.content.pm.PackageManager.queryIntentServices")
_cat("AH155",
     "android.net.wifi.WifiManager.getScanResults",
     "android.net.wifi.WifiManager.getConnectionInfo",
     "android.net.wifi.WifiInfo.getBSSID",
     "android.bluetooth.le.BluetoothLeScanner.startScan",
     "android.bluetooth.BluetoothAdapter.startDiscovery")
_cat("AH168",
     "java.lang.reflect.AccessibleObject.setAccessible",
     "java.lang.reflect.Field.setAccessible",
     "java.lang.reflect.Method.setAccessible",
     "java.lang.reflect.Constructor.setAccessible",
     "java.lang.Class.getDeclaredField",
     "java.lang.Class.getDeclaredMethod",
     "java.lang.Class.getDeclaredConstructor")
_cat("AH169",
     "android.net.VpnService$Builder.establish",
     "android.net.VpnService.prepare")
_cat("AH170",
     "android.app.KeyguardManager.requestDismissKeyguard",
     "android.app.KeyguardManager$KeyguardLock.disableKeyguard")
_cat("AH171",
     "java.security.PrivateKey.getEncoded",
     "javax.crypto.SecretKey.getEncoded")
_cat("AH193",
     "android.accessibilityservice.AccessibilityService"
     ".getRootInActiveWindow",
     "android.view.accessibility.AccessibilityNodeInfo"
     ".findAccessibilityNodeInfosByText",
     "android.view.accessibility.AccessibilityNodeInfo"
     ".findAccessibilityNodeInfosByViewId")
_cat("AH194",
     "android.content.pm.PackageManager.setComponentEnabledSetting",
     "android.content.pm.PackageManager.setApplicationEnabledSetting",
     "android.content.pm.PackageManager.deletePackage")
_cat("AH195",
     "android.content.Context.grantUriPermission",
     "android.content.ContextWrapper.grantUriPermission",
     "android.view.ContextThemeWrapper.grantUriPermission",
     "android.app.Activity.grantUriPermission",
     "android.app.Service.grantUriPermission",
     "android.app.Application.grantUriPermission")
_cat("AH200", "java.security.SecureRandom.setSeed")
_cat("AH201",
     "java.util.zip.ZipInputStream.getNextEntry",
     "java.util.jar.JarInputStream.getNextEntry",
     "java.util.jar.JarInputStream.getNextJarEntry",
     "java.util.zip.ZipFile.getInputStream",
     "java.io.FileOutputStream.<init>",
     "java.nio.file.Files.copy",
     "java.nio.file.Files.write",
     "java.nio.file.Files.newOutputStream")
_cat("AH202",
     "android.webkit.WebView.loadUrl",
     "android.webkit.WebView.loadDataWithBaseURL",
     "android.content.Intent.getStringExtra",
     "android.content.Intent.getData",
     "android.content.Intent.getDataString",
     "android.app.Activity.getIntent",
     "androidx.appcompat.app.AppCompatActivity.getIntent",
     "androidx.activity.ComponentActivity.getIntent")
_cat("AH203",
     "android.telephony.TelephonyManager.listen",
     "android.telephony.TelephonyManager.registerTelephonyCallback",
     "android.telephony.PhoneStateListener.onCallStateChanged",
     "android.media.MediaRecorder.start",
     "android.media.AudioRecord.startRecording")
_cat("AH204",
     "android.content.Intent.getParcelableExtra",
     "android.content.Intent.getSerializableExtra")
# Launch owners mirror dex.py's table: context-shaped receivers,
# activity/fragment startActivityForResult, ContextCompat statics.
for _owner in ("android.content.Context",
               "android.content.ContextWrapper",
               "android.view.ContextThemeWrapper",
               "android.app.Activity",
               "android.app.Service",
               "android.app.Application",
               "androidx.appcompat.app.AppCompatActivity",
               "androidx.activity.ComponentActivity"):
    _cat("AH204", *(_owner + "." + _name for _name in (
        "startActivity", "startService",
        "startForegroundService", "sendBroadcast")))
for _owner in ("android.app.Activity",
               "androidx.appcompat.app.AppCompatActivity",
               "androidx.activity.ComponentActivity",
               "androidx.fragment.app.Fragment",
               "android.app.Fragment"):
    _cat("AH204", _owner + ".startActivityForResult")
_cat("AH204",
     "androidx.fragment.app.Fragment.startActivity",
     "android.app.Fragment.startActivity",
     "androidx.core.content.ContextCompat.startActivity",
     "androidx.core.content.ContextCompat"
     ".startForegroundService")
del _owner
_cat("AH205",
     "android.widget.EditText.getText",
     "android.content.SharedPreferences$Editor.putString",
     "androidx.security.crypto.EncryptedSharedPreferences.create",
     "androidx.security.crypto.MasterKey$Builder.<init>")
_cat("AH206",
     "android.app.DownloadManager.enqueue",
     "android.app.DownloadManager$Request.addRequestHeader",
     "android.app.DownloadManager$Request"
     ".setDestinationInExternalPublicDir")
_cat("AH207",
     "androidx.biometric.BiometricPrompt.authenticate",
     "android.hardware.biometrics.BiometricPrompt.authenticate")

# AH146 evidence names the WindowManager.addView ref and/or the
# overlay LayoutParams type constant. Only addView is hookable;
# the constant alone gets no hook (listed as unhooked instead).
_cat("AH146", "android.view.WindowManager.addView")

# AH093 evidence is shaped like: Cipher.getInstance("DES")-shaped
# string (classes.dex). Label -> real class. The algo inside the
# quotes becomes an argument filter, so the hook only logs when
# that weak algorithm is actually requested, not on every Cipher.
_CRYPTO_LABELS = {
    "Cipher": "javax.crypto.Cipher",
    "MessageDigest": "java.security.MessageDigest",
    "Mac": "javax.crypto.Mac",
    "SecretKeyFactory": "javax.crypto.SecretKeyFactory",
    "KeyGenerator": "javax.crypto.KeyGenerator",
}
# Algo strings are short and boring. Anything outside this shape
# in evidence is not trusted into the script at all.
_ALGO_OK = re.compile(r"^[A-Za-z0-9][A-Za-z0-9/_+\- ]{0,47}$")
_CRYPTO_EVIDENCE = re.compile(
    r'(Cipher|MessageDigest|Mac|SecretKeyFactory|KeyGenerator)'
    r'\.getInstance\("([^"]*)"\)-shaped string')

# AH133 evidence is the sensitive content:// authority itself.
# Hook the four resolver verbs, log only when the Uri argument
# starts with that authority.
_CONTENT_EVIDENCE = re.compile(r"content://[a-z0-9.\-]+")
_RESOLVER_VERBS = ("query", "insert", "update", "delete")

_PACKAGE_OK = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$")


@dataclass
class HookTarget:
    rule_id: str
    cls: str
    method: str
    # "" = log every call. "contains-ci" / "prefix" / "su" check
    # the first argument before logging (call still runs either
    # way, this script observes, it never blocks).
    filter_kind: str = ""
    filter_value: str = ""

    def key(self) -> tuple[str, str, str, str, str]:
        return (self.rule_id, self.cls, self.method,
                self.filter_kind, self.filter_value)


def _evidence_apis(evidence: str) -> set[str]:
    """Exact API strings named in one finding's evidence.

    Evidence entries look like ``api (classes.dex); api2 via
    subclass (classes2.dex); +3 more``. The resolved API is the
    part before `` via ``; the ``+N more`` tail names nothing, so
    those APIs get no hook — better missing than invented."""
    apis: set[str] = set()
    for entry in evidence.split("; "):
        entry = entry.strip()
        if not entry or entry.startswith("+"):
            continue
        api = entry.split(" (", 1)[0].split(" via ", 1)[0].strip()
        if api:
            apis.add(api)
    return apis


def select_hooks(result: ScanResult, *, include_all: bool = False,
                 rules: set[str] | None = None,
                 min_severity: str = "info") -> tuple[list[HookTarget],
                                                       list[str]]:
    """Pick hook targets from findings. Returns (targets, unhooked)
    where unhooked lists rule ids that fired but produced no hook
    (manifest findings, field constants, evidence past the +N cap).
    """
    floor = SEVERITY_RANK[min_severity]
    targets: dict[tuple, HookTarget] = {}
    hooked_rules: set[str] = set()
    fired_rules: list[str] = []

    def add(target: HookTarget) -> None:
        targets.setdefault(target.key(), target)
        hooked_rules.add(target.rule_id)

    if include_all:
        for rule, _api, cls, method in _CATALOG:
            if rules and rule not in rules:
                continue
            add(HookTarget(rule, cls, method))
        merged_all: dict[tuple, HookTarget] = {}
        for target in targets.values():
            key = (target.cls, target.method,
                   target.filter_kind, target.filter_value)
            existing = merged_all.get(key)
            if existing is None:
                merged_all[key] = target
            elif target.rule_id not in existing.rule_id.split("+"):
                existing.rule_id = "+".join(sorted(
                    existing.rule_id.split("+")
                    + [target.rule_id]))
        return sorted(merged_all.values(),
                      key=lambda t: (t.rule_id, t.cls, t.method)), []

    by_rule_api = {(rule, api): (cls, method)
                   for rule, api, cls, method in _CATALOG}
    for finding in result.findings:
        if SEVERITY_RANK[finding.severity] < floor:
            continue
        if rules and finding.rule_id not in rules:
            continue
        if finding.rule_id not in fired_rules:
            fired_rules.append(finding.rule_id)
        apis = _evidence_apis(finding.evidence)
        for api in sorted(apis):
            hit = by_rule_api.get((finding.rule_id, api))
            if hit:
                add(HookTarget(finding.rule_id, hit[0], hit[1]))
        if finding.rule_id == "AH093":
            for label, algo in _CRYPTO_EVIDENCE.findall(finding.evidence):
                if _ALGO_OK.match(algo):
                    add(HookTarget("AH093", _CRYPTO_LABELS[label],
                                   "getInstance", "contains-ci", algo))
        elif finding.rule_id == "AH200":
            # Same shaped-string evidence as AH093, SecureRandom
            # flavour: hook getInstance, log only SHA1PRNG asks.
            if 'SecureRandom.getInstance("SHA1PRNG")' in \
                    finding.evidence:
                add(HookTarget("AH200",
                               "java.security.SecureRandom",
                               "getInstance", "contains-ci",
                               "SHA1PRNG"))
        elif finding.rule_id == "AH133":
            for uri in _CONTENT_EVIDENCE.findall(finding.evidence):
                for verb in _RESOLVER_VERBS:
                    add(HookTarget("AH133",
                                   "android.content.ContentResolver",
                                   verb, "prefix", uri))
        elif finding.rule_id == "AH192":
            # su string in dex. Watch the exec doors, log only
            # when the command actually smells like su.
            add(HookTarget("AH192", "java.lang.Runtime", "exec",
                           "su", "su"))
            add(HookTarget("AH192", "java.lang.ProcessBuilder",
                           "start", "su", "su"))
        elif finding.rule_id == "AH097" and any(
                "setMixedContentMode" in api for api in apis):
            add(HookTarget("AH097", "android.webkit.WebSettings",
                           "setMixedContentMode"))

    # An unfiltered hook on the same method already logs every
    # call; a filtered twin (AH192 next to AH090) would double-log.
    unfiltered = {(t.cls, t.method) for t in targets.values()
                  if not t.filter_kind}
    kept = [t for t in targets.values()
            if not t.filter_kind or (t.cls, t.method) not in unfiltered]
    merged: dict[tuple, HookTarget] = {}
    for target in kept:
        key = (target.cls, target.method,
               target.filter_kind, target.filter_value)
        existing = merged.get(key)
        if existing is None:
            merged[key] = target
        elif target.rule_id not in existing.rule_id.split("+"):
            existing.rule_id = "+".join(sorted(
                existing.rule_id.split("+") + [target.rule_id]))
    kept = sorted(merged.values(),
                  key=lambda t: (t.rule_id, t.cls, t.method,
                                 t.filter_kind, t.filter_value))
    unhooked = [r for r in fired_rules if r not in hooked_rules]
    return kept, unhooked


def _js_string(value: str) -> str:
    """One JS string literal, escaped. json.dumps handles quotes,
    backslashes and control chars; U+2028/U+2029 get escaped too
    so older JS parsers in frida don't choke on them."""
    return (json.dumps(value, ensure_ascii=False)
            .replace("\u2028", "\\u2028")
            .replace("\u2029", "\\u2029"))


def _comment_safe(value: str) -> str:
    """Flatten untrusted text for a // comment: no newlines, no
    comment terminators, capped length."""
    flat = re.sub(r"[\r\n]+", " ", value).replace("*/", "* /")
    return flat[:160]


_JS_BODY = r"""
'use strict';

// Observe only. Every hook calls the original and returns its
// result; nothing here blocks, patches return values, or hides
// anything. If a hook throws while logging, the call still runs.
var FULL_ARGS = __FULL_ARGS__;
var SHOW_STACK = __SHOW_STACK__;
var TARGETS = __TARGETS__;

function summarize(value) {
  if (value === null || value === undefined) return String(value);
  var t = typeof value;
  if (t === 'boolean' || t === 'number') return String(value);
  if (t === 'string') {
    if (FULL_ARGS) return JSON.stringify(value);
    // Default: length + first 4 chars. Commands, tokens and ids
    // don't belong in a shared log just because you hooked them.
    // Re-run apkhawk frida --full-args if it's your own app and
    // you really need the whole string.
    return 'string(len=' + value.length + ', head=' +
      JSON.stringify(value.slice(0, 4)) + ')';
  }
  try {
    if (Array.isArray(value)) {
      var parts = [];
      for (var i = 0; i < Math.min(value.length, 4); i++) {
        parts.push(summarize(value[i]));
      }
      return '[' + parts.join(', ') +
        (value.length > 4 ? ', ...' : '') + ']';
    }
  } catch (e) { /* fall through */ }
  try {
    // Java arrays (byte[] keys, String[] commands): length only
    // unless FULL_ARGS, then first elements summarized.
    if (value.length !== undefined && value.$className) {
      if (!FULL_ARGS) {
        return value.$className + '(len=' + value.length + ')';
      }
      var items = [];
      for (var j = 0; j < Math.min(value.length, 4); j++) {
        items.push(summarize(value[j]));
      }
      return value.$className + '[' + items.join(', ') + ']';
    }
  } catch (e) { /* fall through */ }
  try {
    var name = value.$className || t;
    var text = String(value);
    if (!FULL_ARGS && text.length > 48) text = text.slice(0, 48) + '...';
    return name + '(' + text + ')';
  } catch (e) {
    return t;
  }
}

function firstArgText(args) {
  if (!args.length) return '';
  try { return String(args[0]); } catch (e) { return ''; }
}

function passesFilter(target, args) {
  if (!target.filterKind) return true;
  var text = firstArgText(args);
  if (target.filterKind === 'contains-ci') {
    return text.toLowerCase().indexOf(
      target.filterValue.toLowerCase()) !== -1;
  }
  if (target.filterKind === 'prefix') {
    return text.indexOf(target.filterValue) === 0;
  }
  if (target.filterKind === 'su') {
    // "su", "/system/bin/su", "su -c ..." — not "sudo" inside a
    // longer word, not a path that merely contains the letters.
    return /(^|[\s\/])su($|[\s\-])/.test(text) ||
      text.indexOf('/su') !== -1;
  }
  return true;
}

function logStack() {
  if (!SHOW_STACK) return;
  try {
    var Log = Java.use('android.util.Log');
    var Throwable = Java.use('java.lang.Throwable');
    console.log(Log.getStackTraceString(Throwable.$new()));
  } catch (e) { /* stack is a nicety, never fatal */ }
}

function hookOne(target) {
  var cls;
  try {
    cls = Java.use(target.cls);
  } catch (e) {
    console.log('[apkhawk] skip ' + target.rule + ' ' + target.cls +
      ' (class not loaded / not present): ' + e);
    return;
  }
  var method = cls[target.method];
  if (!method || !method.overloads) {
    console.log('[apkhawk] skip ' + target.rule + ' ' + target.cls +
      '.' + target.method + ' (no such method)');
    return;
  }
  method.overloads.forEach(function (overload) {
    overload.implementation = function () {
      var args = Array.prototype.slice.call(arguments);
      var show = false;
      try { show = passesFilter(target, args); } catch (e) { show = true; }
      if (show) {
        console.log('[apkhawk] ' + target.rule + ' ' + target.cls +
          '.' + target.method + '(' +
          args.map(summarize).join(', ') + ')');
        logStack();
      }
      try {
        var ret = overload.apply(this, arguments);
        if (show && ret !== undefined) {
          console.log('[apkhawk] ' + target.rule + ' -> ' +
            summarize(ret));
        }
        return ret;
      } catch (err) {
        if (show) {
          console.log('[apkhawk] ' + target.rule + ' threw: ' +
            summarize(err && err.message ? err.message : err));
        }
        throw err;
      }
    };
  });
  console.log('[apkhawk] hooked ' + target.rule + ' ' + target.cls +
    '.' + target.method +
    (target.filterKind ? ' (filter ' + target.filterKind + ' ' +
      JSON.stringify(target.filterValue) + ')' : ''));
}

if (typeof Java === 'undefined' || !Java.available) {
  console.log('[apkhawk] Java runtime not available in this ' +
    'process. Android app process + frida-server, then retry.');
} else {
  Java.perform(function () {
    if (!TARGETS.length) {
      console.log('[apkhawk] no hook targets. Static scan named ' +
        'no hookable API, so this script watches nothing. ' +
        'Re-run with --all if you want the whole catalog.');
    }
    TARGETS.forEach(function (target) {
      try { hookOne(target); } catch (e) {
        console.log('[apkhawk] hook failed ' + target.rule + ' ' +
          target.cls + '.' + target.method + ': ' + e);
      }
    });
  });
}
"""


def frida_script(result: ScanResult, *, include_all: bool = False,
                 rules: set[str] | None = None,
                 min_severity: str = "info",
                 full_args: bool = False,
                 show_stack: bool = False) -> str:
    """Build the Frida JS for one scan result.

    Targets come from finding evidence only (see select_hooks).
    Every untrusted string (package, file name, filter values)
    reaches the JS through json escaping or comment flattening —
    a crafted package name must not become code in a script the
    user is about to run against a phone."""
    targets, unhooked = select_hooks(
        result, include_all=include_all, rules=rules,
        min_severity=min_severity)
    package = result.manifest.package or ""
    spawn = package if _PACKAGE_OK.match(package) else "com.example.app"
    lines = [
        "// apkhawk frida hooks — generated from static findings.",
        f"// target file : {_comment_safe(result.target)}",
        f"// package     : {_comment_safe(package or '(unknown)')}",
        f"// hooks       : {len(targets)}"
        + (" (whole catalog, --all)" if include_all
           else " (only APIs the findings named)"),
    ]
    if unhooked:
        lines.append("// no hook for : " + ", ".join(unhooked)
                     + " (manifest/field findings, or evidence"
                     " past the +N cap)")
    lines += [
        "// run it      : frida -U -f " + spawn + " -l hooks.js",
        "//               (your device/emulator, your frida-server;",
        "//               apkhawk itself never touches a device)",
        "// honest bit  : generated + syntax-checked offline, not",
        "//               verified on a real device. A hook that",
        "//               never fires proves nothing — the call",
        "//               may be dead code, or behind reflection/",
        "//               native code this script can't see.",
        "",
    ]
    payload = [{
        "rule": t.rule_id, "cls": t.cls, "method": t.method,
        "filterKind": t.filter_kind, "filterValue": t.filter_value,
    } for t in targets]
    # One json.dumps for the whole array: every string inside is
    # escaped by the same encoder, no hand-built quoting anywhere.
    targets_js = (json.dumps(payload, ensure_ascii=False)
                  .replace("\u2028", "\\u2028")
                  .replace("\u2029", "\\u2029"))
    body = (_JS_BODY
            .replace("__FULL_ARGS__", "true" if full_args else "false")
            .replace("__SHOW_STACK__",
                     "true" if show_stack else "false")
            .replace("__TARGETS__", targets_js))
    return "\n".join(lines) + body.lstrip("\n")


# ------------------------------------------------------------------
# Logcat correlation.
#
# A signal is a line shape, not a vibe. Every pattern names the
# API / platform message it keys on, because "line contains exec"
# would fire on "executing task" in every app ever. Our own frida
# output ("[apkhawk] AH090 java.lang.Runtime.exec(...)") is the
# strongest signal and maps straight back to its rule.
#
# What this can't do: prove a call came from this app if the
# capture mixes processes. Capture per-app (adb logcat --pid=)
# or the runtime-only list is just "somebody on this phone did
# it". README says so, report header says so.
# ------------------------------------------------------------------

_MAX_LOGCAT_LINES = 500_000
_MAX_EXAMPLES = 5
_EXAMPLE_CHARS = 240
# logd truncates a line around 4 KiB, so anything past this is a
# pasted blob, not a log line. The cap is load-bearing: several
# signal patterns are `prefix.*suffix`, which is quadratic on a
# long line full of the prefix (88 KiB of "PrivateKey " took
# 0.7 s; a 1 MiB line would take ~90 s), and the threadtime tag
# pattern is quadratic on a long run of spaces. Signals past the
# cap in one line are missed, same trade as the line-count cap.
_MAX_LOGCAT_LINE_CHARS = 8192

# (rule_id, pattern, label). Order matters only for label choice
# when two patterns of the same rule match one line.
_LOGCAT_SIGNALS: list[tuple[str, re.Pattern, str]] = []


def _sig(rule: str, pattern: str, label: str) -> None:
    _LOGCAT_SIGNALS.append((rule, re.compile(pattern), label))


_sig("AH001", r"Waiting for debugger|JDWP|jdwp", "debugger attach")
_sig("AH004",
     r"[Cc]leartext (?:HTTP )?traffic .*not permitted|"
     r"CLEARTEXT communication .*not permitted",
     "cleartext blocked by platform")
_sig("AH090", r"java\.lang\.Runtime\.exec|Runtime\.exec\(|"
              r"java\.lang\.ProcessBuilder|ProcessBuilder\.start",
     "command execution")
_sig("AH091", r"DexClassLoader|InMemoryDexClassLoader|"
              r"dalvik\.system\.DexFile|\bloadDex\b",
     "dynamic code loading")
_sig("AH092", r"addJavascriptInterface|"
              r"setAllowUniversalAccessFromFileURLs|"
              r"setAllowFileAccessFromFileURLs",
     "webview bridge / file access")
_sig("AH093",
     r"(?:Cipher|MessageDigest|Mac|SecretKeyFactory|KeyGenerator)"
     r"\.getInstance\([^)]*(?:DES|RC4|ECB|MD5|SHA-?1|HmacMD5)",
     "weak crypto requested")
_sig("AH094",
     r"SslErrorHandler\.proceed|onReceivedSslError|"
     r"SSLHandshakeException|CertificateException|"
     r"CertPathValidatorException|HostnameVerifier|"
     r"Trust anchor for certification path not found",
     "tls verification event")
_sig("AH095", r"\bgetDeviceId\b|\bgetImei\b|\bgetMeid\b|"
              r"\bgetSubscriberId\b|\bgetSimSerialNumber\b|"
              r"\bgetLine1Number\b|\bgetIccId\b",
     "device identifier read")
_sig("AH096", r"ObjectInputStream\.readObject|\breadObject\(\)|"
              r"InvalidClassException",
     "java deserialization")
_sig("AH097", r"setWebContentsDebuggingEnabled|"
              r"webview_devtools_remote|DevTools listening",
     "webview debugging")
_sig("AH098", r"MODE_WORLD_READABLE|MODE_WORLD_WRITEABLE|"
              r"getExternalStorageDirectory|"
              r"getExternalStoragePublicDirectory",
     "world/public storage")
_sig("AH099", r"sendTextMessage|sendMultipartTextMessage|"
              r"sendDataMessage|SmsManager",
     "sms sending")
_sig("AH119", r"FLAG_MUTABLE|PendingIntent mutability",
     "mutable pendingintent")
_sig("AH124", r"DevicePolicyManager|\bwipeData\b|\blockNow\b",
     "device admin action")
_sig("AH125", r"PackageInstaller|installPackage",
     "package install")
_sig("AH131", r"getPrimaryClip|ClipboardManager|"
              r"[Dd]enying clipboard access",
     "clipboard access")
_sig("AH132", r"MediaProjection|createVirtualDisplay|"
              r"takeScreenshot",
     "screen capture")
_sig("AH133",
     r"content://(?:sms|mms|mms-sms|call_log|contacts|calendar|"
     r"com\.android\.contacts|com\.android\.calendar|"
     r"com\.android\.browser)(?:/|\b)",
     "sensitive provider uri")
_sig("AH134", r"queryUsageStats|queryEvents|"
              r"getActiveNotifications|UsageStatsManager",
     "usage/notification reading")
_sig("AH144", r"requestLocationUpdates|requestSingleUpdate|"
              r"FusedLocationProviderClient",
     "location updates")
_sig("AH145", r"performGlobalAction|dispatchGesture",
     "accessibility input injection")
_sig("AH146", r"TYPE_APPLICATION_OVERLAY|TYPE_SYSTEM_ALERT|"
              r"overlay window|WindowManager.*addView",
     "overlay window")
_sig("AH147", r"AccountManager.*(?:getPassword|peekAuthToken|"
              r"getAuthToken)|\bpeekAuthToken\b",
     "account credential read")
_sig("AH152", r"getAdvertisingIdInfo|getAppSetIdInfo|"
              r"ANDROID_ID|getPropertyByteArray",
     "tracking identifier")
_sig("AH153", r"AudioRecord|startRecording|MediaRecorder\.start|"
              r"openCamera",
     "audio/camera capture")
_sig("AH154", r"getInstalledPackages|getInstalledApplications",
     "package enumeration")
_sig("AH155", r"getScanResults|WifiManager.*startScan|"
              r"BluetoothLeScanner",
     "wifi/bluetooth scan")
_sig("AH168", r"setAccessible\(true\)|Accessing hidden (?:method|"
              r"field)|getDeclared(?:Field|Method|Constructor)",
     "reflection access bypass")
_sig("AH169", r"VpnService|establish.*[Vv]pn|VPN.*established",
     "vpn tunnel")
_sig("AH170", r"requestDismissKeyguard|disableKeyguard",
     "keyguard dismiss")
_sig("AH171", r"(?:PrivateKey|SecretKey).*getEncoded|"
              r"getEncoded.*(?:PrivateKey|SecretKey)",
     "key material export")
_sig("AH192",
     r"/system/(?:bin|xbin)/su\b|/sbin/su\b|"
     r"(?:^|[\s\"'=:(])su\s+-c\b|"
     r"(?:^|[\s\"'=:(])su:\s*(?:permission denied|not found)",
     "su execution")
_sig("AH193", r"getRootInActiveWindow|"
              r"findAccessibilityNodeInfosBy(?:Text|ViewId)",
     "accessibility screen reading")
_sig("AH194", r"setComponentEnabledSetting|"
              r"setApplicationEnabledSetting|deletePackage",
     "package hide/disable")
_sig("AH195", r"grantUriPermission", "uri permission grant")
_sig("AH200", r"SecureRandom.*setSeed|\bsetSeed\b.*[Ss]ecure|"
              r"SHA1PRNG",
     "seeded secure random")
_sig("AH201", r"ZipInputStream|getNextEntry|getNextJarEntry|"
              r"ZipFile.*getInputStream|zip slip|ZipException",
     "zip extraction")
_sig("AH202", r"WebView.*loadUrl|\bloadUrl\b|"
              r"loadDataWithBaseURL|getStringExtra",
     "webview load / intent extra")
_sig("AH203", r"onCallStateChanged|registerTelephonyCallback|"
              r"TelephonyManager.*\blisten\b|VOICE_CALL",
     "call-state watching")
_sig("AH204", r"getParcelableExtra|getSerializableExtra|"
              r"intent redirection",
     "intent-object forwarding")
_sig("AH205", r"SharedPreferences.*\bputString\b|"
              r"EncryptedSharedPreferences",
     "sharedpreferences write")
_sig("AH206", r"DownloadManager|addRequestHeader|"
              r"setDestinationInExternalPublicDir",
     "download manager")
_sig("AH207", r"BiometricPrompt|onAuthenticationSucceeded",
     "biometric authentication")

# Rules a logcat capture can plausibly confirm or leave
# unobserved. Everything else (manifest flags, signing, native
# headers, ipa rules) is "not runtime-checkable here", which is
# a different statement from "static-only".
LOGCAT_RULES = {rule for rule, _pat, _label in _LOGCAT_SIGNALS}

_FRIDA_LINE = re.compile(
    r"\[apkhawk\]\s+((?:AH\d{3})(?:\+AH\d{3})*)\b")

# threadtime: 12-23 04:00:00.123  1234  5678 D Tag: message
# (year-prefixed variant too: 2026-12-23 04:00:00.123 ...)
# Prefix only: the tag/message split is done by hand in
# parse_logcat_line. A `(.*?)\s*:` tag group is quadratic on a
# line that is mostly spaces (every split of the space run
# between the two groups gets tried), even at the 8 KiB cap.
_THREADTIME = re.compile(
    r"^(?:\d{4}-)?\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d+\s+"
    r"(\d+)\s+(\d+)\s+([VDIWEFA])\s+")
# brief: D/Tag( 1234): message
_BRIEF = re.compile(r"^([VDIWEFA])/(.+?)\(\s*(\d+)\):\s?(.*)$")
# print: D/Tag: message (no pid)
_PRINT = re.compile(r"^([VDIWEFA])/(.+?):\s(.*)$")
_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

# Log lines carry whatever the app felt like printing, tokens
# included. Examples in the report get the same treatment as
# frida args: shape kept, secret gone.
_SECRET_SHAPES = [
    (re.compile(r"(?i)\b(authorization\s*[:=]\s*(?:bearer|basic)\s+)"
                r"[A-Za-z0-9._\-+/=]{8,}"), r"\1<redacted>"),
    (re.compile(r"(?i)\b((?:api[_-]?key|access[_-]?token|token|"
                r"password|passwd|secret|auth)\s*[:=]\s*)"
                r"[^\s\"',;]{4,}"), r"\1<redacted>"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "<redacted-aws-key>"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "<redacted-gh-token>"),
    (re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}\b"), "<redacted-sk>"),
    (re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"
                r"\.[A-Za-z0-9_\-]{5,}\b"), "<redacted-jwt>"),
    (re.compile(r"(https?://)[^/@\s:]+:[^/@\s]+@"), r"\1<redacted>@"),
]


def redact_log_line(text: str) -> str:
    text = _ANSI.sub("", text)
    text = _CONTROL.sub("", text)
    for pattern, repl in _SECRET_SHAPES:
        text = pattern.sub(repl, text)
    return text


@dataclass
class LogLine:
    number: int
    pid: str = ""
    level: str = ""
    tag: str = ""
    message: str = ""
    parsed: bool = False


def parse_logcat_line(number: int, raw: str) -> LogLine:
    line = raw[:_MAX_LOGCAT_LINE_CHARS].rstrip("\r\n")
    match = _THREADTIME.match(line)
    if match:
        rest = line[match.end():]
        # First colon separates tag from message; a tag longer
        # than this isn't a tag, it's a pasted blob (the line
        # still gets signal-scanned as unparsed below).
        colon = rest.find(":", 0, 257)
        if colon != -1:
            pid, _tid, level = match.groups()
            message = rest[colon + 1:]
            if message.startswith(" "):
                message = message[1:]
            return LogLine(number, pid, level,
                           rest[:colon].strip(), message, True)
    match = _BRIEF.match(line)
    if match:
        level, tag, pid, message = match.groups()
        return LogLine(number, pid, level, tag.strip(), message, True)
    match = _PRINT.match(line)
    if match:
        level, tag, message = match.groups()
        return LogLine(number, "", level, tag.strip(), message, True)
    # Unparsed lines still get scanned (stack traces, frida
    # output pasted into the capture, "--------- beginning of
    # main" banners). parsed=False just feeds the honesty count.
    return LogLine(number, message=line)


def correlate_logcat(result: ScanResult, lines,
                     pid: str | int | None = None) -> dict:
    """Map a logcat capture back to this scan's findings.

    ``lines`` is any iterable of strings (file object works).
    Returns a plain dict, json-ready. Counts every matching line,
    keeps a few redacted examples per rule, plus first/last line
    and the pids a signal was seen from.

    ``pid`` filters to one process: lines from other pids, and
    lines with no pid at all (print format, pasted frida output),
    are counted as filtered out instead of silently joining the
    evidence. That's the difference between "this app did it"
    and "somebody on this phone did it" for a mixed capture."""
    signals: dict[str, dict] = {}
    signal_pids: dict[str, set[str]] = {}
    pid_filter = str(pid) if pid not in (None, "") else None
    total = parsed = pid_matched = filtered_out = 0
    truncated = False
    for raw in lines:
        total += 1
        if total > _MAX_LOGCAT_LINES:
            truncated = True
            break
        entry = parse_logcat_line(total, raw)
        if entry.parsed:
            parsed += 1
        if pid_filter is not None:
            if entry.pid == pid_filter:
                pid_matched += 1
            else:
                filtered_out += 1
                continue
        text = entry.message
        if not text.strip():
            continue
        matched: dict[str, str] = {}
        frida = _FRIDA_LINE.search(text)
        if frida:
            for rule in frida.group(1).split("+"):
                matched[rule] = "frida hook fired"
        for rule, pattern, label in _LOGCAT_SIGNALS:
            if rule not in matched and pattern.search(text):
                matched[rule] = label
        for rule, label in matched.items():
            bucket = signals.setdefault(
                rule, {"count": 0, "labels": [], "examples": [],
                       "first_line": entry.number,
                       "last_line": entry.number, "pids": []})
            bucket["count"] += 1
            bucket["last_line"] = entry.number
            if entry.pid:
                signal_pids.setdefault(rule, set()).add(entry.pid)
            if label not in bucket["labels"]:
                bucket["labels"].append(label)
            if len(bucket["examples"]) < _MAX_EXAMPLES:
                example = redact_log_line(text.strip())
                if len(example) > _EXAMPLE_CHARS:
                    example = example[:_EXAMPLE_CHARS] + "..."
                bucket["examples"].append({
                    "line": entry.number,
                    "level": entry.level,
                    "tag": redact_log_line(entry.tag)[:64],
                    "text": example,
                })

    fired = []
    for finding in result.findings:
        if finding.rule_id not in fired:
            fired.append(finding.rule_id)
    observed = [r for r in fired if r in signals]
    static_only = [r for r in fired
                   if r not in signals and r in LOGCAT_RULES]
    not_checkable = [r for r in fired
                     if r not in signals and r not in LOGCAT_RULES]
    runtime_only = sorted(r for r in signals if r not in fired)
    for rule, bucket in signals.items():
        bucket["pids"] = sorted(signal_pids.get(rule, ()),
                                key=lambda v: (len(v), v))[:8]
    return {
        "target": result.target,
        "package": result.manifest.package,
        "lines_total": total if not truncated else _MAX_LOGCAT_LINES,
        "lines_parsed": parsed,
        "pid_filter": pid_filter,
        "lines_pid_matched": pid_matched if pid_filter else None,
        "lines_filtered_out": filtered_out if pid_filter else 0,
        "truncated": truncated,
        "observed": observed,
        "static_only": static_only,
        "runtime_only": runtime_only,
        "not_runtime_checkable": not_checkable,
        "signals": {r: signals[r] for r in sorted(signals)},
    }


def logcat_to_text(report: dict) -> str:
    lines = [
        f"APKHawk logcat: {report['target']}",
        f"  package : {report['package'] or '(unknown)'}",
        f"  lines   : {report['lines_total']} "
        f"({report['lines_parsed']} parsed as logcat"
        + (", truncated at cap" if report["truncated"] else "")
        + ")",
    ]
    if report.get("pid_filter"):
        lines.append(
            f"  pid     : {report['pid_filter']} only "
            f"({report['lines_pid_matched']} lines kept, "
            f"{report['lines_filtered_out']} filtered out, "
            "pid-less lines included in filtered)")
    lines.append("")

    def section(title: str, rules: list[str], note: str) -> None:
        lines.append(f"{title} ({len(rules)}) — {note}")
        for rule in rules:
            bucket = report["signals"].get(rule)
            if bucket:
                span = ""
                if bucket.get("first_line"):
                    span = (f"  L{bucket['first_line']}"
                            if bucket["first_line"]
                            == bucket.get("last_line") else
                            f"  L{bucket['first_line']}"
                            f"-L{bucket['last_line']}")
                    if bucket.get("pids"):
                        span += ("  pid "
                                 + ",".join(bucket["pids"]))
                lines.append(
                    f"  {rule}  x{bucket['count']}  "
                    + ", ".join(bucket["labels"]) + span)
                for ex in bucket["examples"]:
                    where = f"L{ex['line']}"
                    if ex["level"]:
                        where += f" {ex['level']}/{ex['tag']}"
                    lines.append(f"      {where}: {ex['text']}")
            else:
                lines.append(f"  {rule}")
        lines.append("")

    section("observed", report["observed"],
            "static finding + runtime signal in this capture")
    section("runtime-only", report["runtime_only"],
            "signal with no static finding; reflection/native/"
            "packed code, or another process if capture wasn't "
            "per-app")
    section("static-only", report["static_only"],
            "finding, no signal here; dead code or just not "
            "exercised — absence in one capture proves nothing")
    if report["not_runtime_checkable"]:
        lines.append(
            "not runtime-checkable in logcat: "
            + ", ".join(report["not_runtime_checkable"])
            + " (manifest/signing/native shape, logcat can't "
            "confirm or clear those)")
    return "\n".join(lines).rstrip() + "\n"
