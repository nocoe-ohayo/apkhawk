"""Dynamic-analysis helpers: turn static findings into runtime checks.

Static scan says "dex references Runtime.exec". It don't say the
call ever runs. Two bridges, both offline, both honest about it:

- ``frida_script(result)``: a Frida JS file that hooks exactly the
  dangerous APIs the findings named in their evidence (nothing
  extra unless ``--all``). You run it on your own device/emulator
  with your own frida-server. apkhawk never talks to a device.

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
     "android.app.Activity.grantUriPermission")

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
        return sorted(targets.values(),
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
    kept.sort(key=lambda t: (t.rule_id, t.cls, t.method,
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
var SHOW_STACK = false;  // flip to true if you want call stacks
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
                 full_args: bool = False) -> str:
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
            .replace("__TARGETS__", targets_js))
    return "\n".join(lines) + body.lstrip("\n")
