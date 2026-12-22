"""Manifest security checks.

Rule ids are stable (AH001, AH002, ...) so people can reference them in
issues and CI allowlists. Severity is a judgement call, not gospel — a
banking app and a flashlight app don't get the same benefit of the doubt,
but the scanner can't know which one it's looking at.
"""

from __future__ import annotations

from .models import Finding, Manifest, as_bool, as_int

# Runtime ("dangerous") permissions worth calling out individually.
DANGEROUS_PERMISSIONS = {
    "android.permission.READ_SMS": "reads SMS messages",
    "android.permission.RECEIVE_SMS": "receives SMS messages (OTP interception risk)",
    "android.permission.SEND_SMS": "sends SMS messages",
    "android.permission.READ_CONTACTS": "reads contacts",
    "android.permission.READ_CALL_LOG": "reads the call log",
    "android.permission.RECORD_AUDIO": "records audio",
    "android.permission.CAMERA": "uses the camera",
    "android.permission.ACCESS_FINE_LOCATION": "precise location",
    "android.permission.ACCESS_BACKGROUND_LOCATION": "background location",
    "android.permission.READ_EXTERNAL_STORAGE": "reads shared storage",
    "android.permission.WRITE_EXTERNAL_STORAGE": "writes shared storage",
    "android.permission.READ_MEDIA_IMAGES": "reads photos",
    "android.permission.BODY_SENSORS": "body sensors",
    "android.permission.ACTIVITY_RECOGNITION": "activity recognition",
    "android.permission.GET_ACCOUNTS": "enumerates accounts",
    "android.permission.CALL_PHONE": "places phone calls",
    "android.permission.PROCESS_OUTGOING_CALLS": "sees outgoing calls",
    # These were missing entirely, so an app asking for coarse
    # location + phone state + calendar + media video scored the
    # same as one asking for nothing.
    "android.permission.ACCESS_COARSE_LOCATION": "approximate location",
    "android.permission.READ_PHONE_STATE": "phone state / device identifiers",
    "android.permission.READ_PHONE_NUMBERS": "phone numbers",
    "android.permission.READ_CALENDAR": "reads calendar",
    "android.permission.WRITE_CALENDAR": "writes calendar",
    "android.permission.WRITE_CONTACTS": "writes contacts",
    "android.permission.WRITE_CALL_LOG": "writes the call log",
    "android.permission.READ_MEDIA_VIDEO": "reads videos",
    "android.permission.READ_MEDIA_AUDIO": "reads audio files",
    "android.permission.ACCESS_MEDIA_LOCATION": "photo location metadata",
    "android.permission.BLUETOOTH_CONNECT": "connects to Bluetooth devices",
    "android.permission.BLUETOOTH_SCAN": "scans for Bluetooth devices",
    "android.permission.BLUETOOTH_ADVERTISE": "advertises over Bluetooth",
    "android.permission.NEARBY_WIFI_DEVICES": "nearby Wi-Fi devices",
    "android.permission.ANSWER_PHONE_CALLS": "answers phone calls",
    "android.permission.ACCEPT_HANDOVER": "accepts call handovers",
    "android.permission.USE_SIP": "SIP calls",
    "android.permission.ADD_VOICEMAIL": "adds voicemail",
}

# Special-access permissions: each one is a headline on its own.
SPECIAL_PERMISSIONS = {
    "android.permission.REQUEST_INSTALL_PACKAGES": (
        "high",
        "Can ask to install other APKs — a classic dropper capability.",
    ),
    "android.permission.MANAGE_EXTERNAL_STORAGE": (
        "high",
        "All-files access to shared storage, bypassing scoped storage.",
    ),
    "android.permission.SYSTEM_ALERT_WINDOW": (
        "high",
        "Can draw over other apps (overlay / tapjacking risk).",
    ),
    "android.permission.QUERY_ALL_PACKAGES": (
        "medium",
        "Can enumerate every installed package.",
    ),
    "android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS": (
        "low",
        "Asks to ignore battery optimizations (persistence signal).",
    ),
    "android.permission.SCHEDULE_EXACT_ALARM": (
        "low",
        "Exact alarms; check it really needs them.",
    ),
    "android.permission.USE_FULL_SCREEN_INTENT": (
        "medium",
        "Full-screen intents can hijack the lock screen experience.",
    ),
    # App-op specials: no runtime prompt, user flips them in
    # Settings, which is exactly why they were easy to miss here.
    "android.permission.PACKAGE_USAGE_STATS": (
        "medium",
        "Usage access: can see which apps the user runs and when.",
    ),
    "android.permission.WRITE_SETTINGS": (
        "low",
        "Can modify system settings (brightness, timeouts, ...).",
    ),
}

# Signature/development-level platform permissions. An ordinary
# third-party app is never granted these at install or runtime
# (a few development ones can be adb-granted), so asking for them
# in <uses-permission> is either a system/privileged build, dead
# copy-paste, or someone hoping. AH123. BIND_* requested the same
# way is the same story and handled by prefix there — as a
# service's android:permission they are legit and not this rule.
_SIGNATURE_ONLY_REQUESTS = {
    "android.permission.INSTALL_PACKAGES",
    "android.permission.DELETE_PACKAGES",
    "android.permission.CLEAR_APP_CACHE",
    "android.permission.READ_LOGS",
    "android.permission.WRITE_SECURE_SETTINGS",
    "android.permission.DUMP",
    "android.permission.MASTER_CLEAR",
    "android.permission.UPDATE_DEVICE_STATS",
    "android.permission.MANAGE_USERS",
    "android.permission.INTERACT_ACROSS_USERS",
    "android.permission.INTERACT_ACROSS_USERS_FULL",
    "android.permission.READ_PRIVILEGED_PHONE_STATE",
    "android.permission.BATTERY_STATS",
    "android.permission.DEVICE_POWER",
    "android.permission.SET_TIME",
    "android.permission.ACCESS_CHECKIN_PROPERTIES",
    "android.permission.ACCOUNT_MANAGER",
}

# Signature-level BIND_* permissions: meaningless in <uses-permission>
# (never granted to third-party apps), meaningful as a service's
# android:permission — that's how the system binds to it.
BIND_SERVICE_PERMISSIONS = {
    "android.permission.BIND_ACCESSIBILITY_SERVICE": (
        "high",
        "Accessibility service — can read screen content and inject input.",
    ),
    "android.permission.BIND_DEVICE_ADMIN": (
        "high",
        "Device admin receiver — can enforce policies and resist uninstall.",
    ),
    "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE": (
        "high",
        "Notification listener service — sees notification content, including OTPs.",
    ),
    "android.permission.BIND_VPN_SERVICE": (
        "medium",
        "VPN service — all traffic can be routed through this app.",
    ),
}

# Permission pairs that together mean "collect it and ship it".
_EXFIL_COMBOS = [
    ("android.permission.READ_SMS", "SMS content can be exfiltrated over the network"),
    ("android.permission.READ_CONTACTS", "contacts can be exfiltrated over the network"),
    ("android.permission.ACCESS_FINE_LOCATION", "precise location can be tracked remotely"),
    ("android.permission.RECORD_AUDIO", "audio can be streamed off-device"),
    ("android.permission.READ_CALL_LOG", "call history can be exfiltrated"),
]

_LAUNCHER = "android.intent.category.LAUNCHER"
# TV launcher is the same exported-by-design entry point.
_LAUNCHER_CATEGORIES = {_LAUNCHER,
                        "android.intent.category.LEANBACK_LAUNCHER"}
# A BIND_* permission alone does not make a service bindable: the
# system binds by intent action. Without the action the service is
# just an exported service guarded by a signature permission, and
# calling it an accessibility service is a false positive.
_BIND_REQUIRED_ACTIONS = {
    "android.permission.BIND_ACCESSIBILITY_SERVICE":
        "android.accessibilityservice.AccessibilityService",
    "android.permission.BIND_DEVICE_ADMIN":
        "android.app.action.DEVICE_ADMIN_ENABLED",
    "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE":
        "android.service.notification.NotificationListenerService",
    "android.permission.BIND_VPN_SERVICE":
        "android.net.VpnService",
}
_MAIN = "android.intent.action.MAIN"
_VIEW = "android.intent.action.VIEW"
_BROWSABLE = "android.intent.category.BROWSABLE"

# protectionLevel as compiled by aapt is a typed int, not the string
# from the source manifest: 0=normal, 1=dangerous, 2=signature,
# 3=signatureOrSystem (deprecated). The low nibble is the base type;
# higher bits are flags (privileged/development/...). Comparing the
# raw value against "normal" meant AH023 never fired on a real APK.
_PROTECTION_LEVELS = {0: "normal", 1: "dangerous", 2: "signature",
                      3: "signatureOrSystem"}


def protection_level_name(value) -> str:
    """Normalize a protectionLevel (int from AXML, string from plain
    XML, possibly "signature|privileged") to its base type name."""
    if value is None:
        return "normal"  # platform default when the attr is absent
    if isinstance(value, bool):
        return "normal"
    if isinstance(value, (int, float)):
        return _PROTECTION_LEVELS.get(int(value) & 0xF, "normal")
    text = str(value).strip().lower()
    if text.lstrip("-").isdigit():
        return _PROTECTION_LEVELS.get(int(text) & 0xF, "normal")
    base = text.split("|", 1)[0].strip()
    return {"signatureorsystem": "signatureOrSystem"}.get(base, base or "normal")


# Permissions any app can get (normal) or request at runtime
# (dangerous/special): using one as a component's android:permission
# guards nothing. INTERNET as a "guard" was the audit's example.
_WEAK_GUARD_PERMISSIONS = {
    "android.permission.INTERNET",
    "android.permission.ACCESS_NETWORK_STATE",
    "android.permission.ACCESS_WIFI_STATE",
    "android.permission.VIBRATE",
    "android.permission.WAKE_LOCK",
    "android.permission.FOREGROUND_SERVICE",
    "android.permission.POST_NOTIFICATIONS",
    "android.permission.BLUETOOTH",
    "android.permission.NFC",
    "android.permission.FLASHLIGHT",
    "android.permission.SET_WALLPAPER",
    "android.permission.EXPAND_STATUS_BAR",
    "android.permission.DISABLE_KEYGUARD",
} | set(DANGEROUS_PERMISSIONS) | set(SPECIAL_PERMISSIONS)

# Platform perms that really are signature-level and show up as
# component guards. Anything else under android.permission.* that we
# don't recognise is NOT assumed signature — that was the hole:
# android.permission.WHATEVER (or some normal perm we just hadn't
# listed) counted as a guard and the exported component vanished
# from the report. BIND_* included by name, not prefix, since an
# invented BIND_FOO is exactly as made-up as any other name.
_SIGNATURE_PLATFORM_PERMISSIONS = {
    "android.permission.MANAGE_DOCUMENTS",
    "android.permission.SEND_RESPOND_VIA_MESSAGE",
    "android.permission.CALL_PRIVILEGED",
    "android.permission.BROADCAST_SMS",
    "android.permission.BROADCAST_WAP_PUSH",
    "android.permission.MASTER_CLEAR",
    "android.permission.UPDATE_DEVICE_STATS",
    "android.permission.PACKAGE_USAGE_STATS",
} | {
    "android.permission.BIND_" + name for name in (
        "ACCESSIBILITY_SERVICE", "APPWIDGET", "AUTOFILL_SERVICE",
        "CARRIER_MESSAGING_SERVICE", "CARRIER_SERVICES",
        "CHOOSER_TARGET_SERVICE", "COMPANION_DEVICE_SERVICE",
        "CONDITION_PROVIDER_SERVICE", "CONTROLS",
        "CREDENTIAL_PROVIDER_SERVICE", "DEVICE_ADMIN", "DREAM_SERVICE",
        "EUICC_SERVICE", "INCALL_SERVICE",
        "INPUT_METHOD", "JOB_SERVICE", "MIDI_DEVICE_SERVICE",
        "NFC_SERVICE", "NOTIFICATION_LISTENER_SERVICE", "PRINT_SERVICE",
        "QUICK_ACCESS_WALLET_SERVICE", "QUICK_SETTINGS_TILE",
        "REMOTEVIEWS", "TELECOM_CONNECTION_SERVICE", "TEXT_SERVICE",
        "TV_INPUT", "VISUAL_VOICEMAIL_SERVICE", "VOICE_INTERACTION",
        "VPN_SERVICE", "VR_LISTENER_SERVICE", "WALLPAPER",
    )
}

# Protected broadcasts can only be sent by the system, so a receiver that
# only listens for these isn't really exposed even if implicitly exported.
_PROTECTED_BROADCASTS = {
    "android.intent.action.BOOT_COMPLETED",
    "android.intent.action.TIME_SET",
    "android.intent.action.TIMEZONE_CHANGED",
    "android.intent.action.BATTERY_CHANGED",
    "android.intent.action.POWER_CONNECTED",
    "android.intent.action.POWER_DISCONNECTED",
    "android.intent.action.SCREEN_ON",
    "android.intent.action.SCREEN_OFF",
    "android.intent.action.USER_PRESENT",
    "android.intent.action.PACKAGE_ADDED",
    "android.intent.action.PACKAGE_REMOVED",
    "android.intent.action.MY_PACKAGE_REPLACED",
}


# foregroundServiceType as compiled by aapt is a bitmask, not the
# "camera|microphone" string from the source manifest. Bit -> (type
# name, the FOREGROUND_SERVICE_* permission Android 14 wants next to
# it). systemExempted/shortService have no type permission of their
# own. Unknown bits are future types, ignored rather than guessed.
_FGS_TYPES = {
    1 << 0: ("dataSync", "android.permission.FOREGROUND_SERVICE_DATA_SYNC"),
    1 << 1: ("mediaPlayback",
             "android.permission.FOREGROUND_SERVICE_MEDIA_PLAYBACK"),
    1 << 2: ("phoneCall", "android.permission.FOREGROUND_SERVICE_PHONE_CALL"),
    1 << 3: ("location", "android.permission.FOREGROUND_SERVICE_LOCATION"),
    1 << 4: ("connectedDevice",
             "android.permission.FOREGROUND_SERVICE_CONNECTED_DEVICE"),
    1 << 5: ("mediaProjection",
             "android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION"),
    1 << 6: ("camera", "android.permission.FOREGROUND_SERVICE_CAMERA"),
    1 << 7: ("microphone",
             "android.permission.FOREGROUND_SERVICE_MICROPHONE"),
    1 << 8: ("health", "android.permission.FOREGROUND_SERVICE_HEALTH"),
    1 << 9: ("remoteMessaging",
             "android.permission.FOREGROUND_SERVICE_REMOTE_MESSAGING"),
    1 << 10: ("specialUse",
              "android.permission.FOREGROUND_SERVICE_SPECIAL_USE"),
    1 << 11: ("systemExempted", None),
    1 << 12: ("shortService", None),
    1 << 13: ("mediaProcessing",
              "android.permission.FOREGROUND_SERVICE_MEDIA_PROCESSING"),
}
_FGS_TYPE_BY_NAME = {name.lower(): (name, perm)
                     for name, perm in _FGS_TYPES.values()}


def _fgs_types(value) -> list[tuple[str, str | None]]:
    """Declared foregroundServiceTypes from a bitmask int (AXML) or a
    "camera|microphone" string (plain XML)."""
    if value is None or isinstance(value, bool):
        return []
    if isinstance(value, (int, float)) or str(value).strip().lstrip("-").isdigit():
        bits = int(value)
        return [_FGS_TYPES[bit] for bit in sorted(_FGS_TYPES) if bits & bit]
    out = []
    for part in str(value).replace(",", "|").split("|"):
        hit = _FGS_TYPE_BY_NAME.get(part.strip().lower())
        if hit and hit not in out:
            out.append(hit)
    return out


# launchMode compiled values; singleTask and friends are the ones
# that let another app's task swallow this activity (AH034).
_LAUNCH_MODES = {0: "standard", 1: "singleTop", 2: "singleTask",
                 3: "singleInstance", 4: "singleInstancePerTask"}


def _launch_mode(value) -> str:
    if value is None or isinstance(value, bool):
        return "standard"
    if isinstance(value, (int, float)) or str(value).strip().lstrip("-").isdigit():
        return _LAUNCH_MODES.get(int(value), "standard")
    text = str(value).strip()
    return text if text in _LAUNCH_MODES.values() else "standard"


def _f(rule, severity, title, detail, evidence="", remediation=""):
    return Finding(rule, severity, title, detail, evidence, remediation)


def run_manifest_checks(m: Manifest) -> list[Finding]:
    findings: list[Finding] = []
    app = m.application
    perms = set(m.permissions)
    has_internet = "android.permission.INTERNET" in perms

    # ---- application flags -------------------------------------------------
    if as_bool(app.get("debuggable")):
        findings.append(_f(
            "AH001", "critical", "App is debuggable",
            "android:debuggable=true lets anyone attach a debugger and read "
            "process memory on a non-rooted device.",
            "application/@debuggable=true",
            "Remove debuggable from release builds.",
        ))
    if as_bool(app.get("testOnly")):
        findings.append(_f(
            "AH002", "high", "App is marked testOnly",
            "testOnly apps can be installed with relaxed checks and are not "
            "meant to ship.",
            "application/@testOnly=true",
            "Remove android:testOnly from release builds.",
        ))
    if as_bool(app.get("allowBackup")) is not False:
        # Default is true, so absence counts too — but declared backup
        # rules (fullBackupContent / dataExtractionRules) can exclude the
        # sensitive bits, and on modern targetSdk adb backup is basically
        # dead for non-debuggable apps; cloud/device-transfer is the risk.
        _rule_values = [app[k] for k in
                        ("fullBackupContent", "dataExtractionRules")
                        if app.get(k) is not None]
        # fullBackupContent governs old Android, dataExtractionRules
        # new; the permissive one is the one that matters.
        rules = next((v for v in _rule_values
                      if as_bool(v) is not False),
                     _rule_values[0] if _rule_values else None)
        explicit = as_bool(app.get("allowBackup")) is True
        if rules is not None and as_bool(rules) is False:
            # fullBackupContent=false means "back up nothing";
            # treating the string "false" as declared rules
            # flagged exactly the safe configuration.
            pass
        elif rules and as_bool(rules) is not True:
            findings.append(_f(
                "AH003", "low", "Backups allowed with declared rules",
                "allowBackup is on but backup rules are declared; verify "
                "they actually exclude tokens/databases, rules that include "
                "everything are decoration.",
                f"application backup rules={rules}",
                "Audit the backup rules; exclude credential stores.",
            ))
        else:
            findings.append(_f(
                "AH003", "medium" if explicit else "low",
                "Backups are allowed",
                "allowBackup is " + ("true" if explicit else
                "unset, which defaults to true") +
                " with no restrictive backup rules: app data can leave "
                "via cloud backup / device transfer"
                + (" and adb backup on old targetSdk." if (m.target_sdk or 99) < 31
                   else " (adb backup no longer applies at this targetSdk)."),
                f"application/@allowBackup={app.get('allowBackup', '(unset)')}",
                "Set android:allowBackup=false, or define strict backup rules.",
            ))
    # ---- backup rule coverage (AH077/AH078) ----------------------------
    # fullBackupContent is the pre-Android-12 language,
    # dataExtractionRules the 12+ one (cloud-backup + device-transfer
    # sections). Declaring only one leaves the other era on platform
    # defaults, which is exactly how an exclusion someone wrote for
    # cloud backup quietly doesn't apply on the devices they tested.
    if as_bool(app.get("allowBackup")) is not False:
        fbc = app.get("fullBackupContent")
        der = app.get("dataExtractionRules")
        fbc_declared = fbc is not None and as_bool(fbc) is not False
        der_declared = der is not None and as_bool(der) is not False
        if fbc_declared and not der_declared \
                and (m.target_sdk or 0) >= 31:
            findings.append(_f(
                "AH077", "medium",
                "Backup rules don't cover Android 12+ extraction",
                "fullBackupContent is declared but dataExtractionRules "
                "is not, and targetSdk >= 31: cloud backup and device "
                "transfer on Android 12+ follow data-extraction rules, "
                "so the exclusions in the old file don't describe what "
                "actually leaves the device there.",
                f"application/@fullBackupContent={fbc}, "
                "no @dataExtractionRules",
                "Add android:dataExtractionRules with explicit "
                "<cloud-backup> and <device-transfer> sections.",
            ))
        oldest = m.min_sdk if m.min_sdk is not None else m.target_sdk
        if der_declared and not fbc_declared \
                and oldest is not None and oldest < 31:
            findings.append(_f(
                "AH077", "low",
                "Backup rules don't cover pre-Android-12 devices",
                "dataExtractionRules is declared but fullBackupContent "
                "is not, and the app still installs below API 31: "
                "those devices ignore data-extraction rules and fall "
                "back to allowBackup defaults / fullBackupContent.",
                f"application/@dataExtractionRules={der}, "
                f"minSdk={oldest}, no @fullBackupContent",
                "Add android:fullBackupContent mirroring the "
                "exclusions, or raise minSdk to 31.",
            ))
        if as_bool(fbc) is True:
            findings.append(_f(
                "AH078", "medium",
                "fullBackupContent=true backs up everything",
                "android:fullBackupContent=true is not a rules file, "
                "it is the explicit 'back up all of it' switch: "
                "databases, shared prefs, files, the lot.",
                "application/@fullBackupContent=true",
                "Point fullBackupContent at a rules file that "
                "excludes credential stores, or set it false.",
            ))
        if as_bool(app.get("restoreAnyVersion")):
            findings.append(_f(
                "AH078", "low", "restoreAnyVersion is on",
                "android:restoreAnyVersion=true lets a backup made by "
                "a newer app version restore into an older one, so "
                "downgrading doesn't shake off planted/restored state "
                "the old version never wrote.",
                "application/@restoreAnyVersion=true",
                "Drop restoreAnyVersion unless downgrade-restore is "
                "a real supported path.",
            ))
    cleartext = as_bool(app.get("usesCleartextTraffic"))
    if cleartext and app.get("networkSecurityConfig"):
        # With an NSC present the NSC wins over this attribute
        # (platform behaviour), so flagging the attribute high
        # next to a safe NSC was a false positive; AH070 covers
        # an NSC that actually permits cleartext, and a missing
        # NSC file is AH080 in the scanner. Low, not silence:
        # in bare-manifest mode the NSC itself isn't visible.
        findings.append(_f(
            "AH004", "low",
            "Cleartext attribute set, network config overrides it",
            "usesCleartextTraffic=true, but a networkSecurityConfig "
            "is declared and the NSC takes precedence over this "
            "attribute. Verify the NSC doesn't permit cleartext "
            "(AH070 fires when it does, in APK scans).",
            "application/@usesCleartextTraffic=true + "
            "@networkSecurityConfig",
            "Remove the attribute to avoid confusion; keep cleartext "
            "off in the NSC.",
        ))
    elif cleartext:
        findings.append(_f(
            "AH004", "high", "Cleartext traffic is allowed",
            "usesCleartextTraffic=true permits plain HTTP for the whole app.",
            "application/@usesCleartextTraffic=true",
            "Disable cleartext and move endpoints to HTTPS.",
        ))
    elif (cleartext is None and has_internet
          and not app.get("networkSecurityConfig")
          and m.target_sdk is not None and m.target_sdk < 28):
        # Before Android 9 cleartext was permitted by default; only an
        # explicit false or an NSC turned it off. Flagging only the
        # explicit true missed exactly the old apps most at risk.
        findings.append(_f(
            "AH004", "medium", "Cleartext allowed by default (targetSdk < 28)",
            "usesCleartextTraffic is unset and targetSdk < 28, so plain "
            "HTTP is permitted by platform default.",
            f"targetSdk={m.target_sdk}, no @usesCleartextTraffic, no NSC",
            "Set usesCleartextTraffic=false and move endpoints to HTTPS.",
        ))
    elif has_internet and not app.get("networkSecurityConfig") and m.target_sdk is None:
        # No NSC on a modern targetSdk is fine — platform defaults are
        # already system-CAs-only, cleartext off. Only note it when we
        # can't tell which defaults apply.
        findings.append(_f(
            "AH005", "info", "No network security config (targetSdk unknown)",
            "No networkSecurityConfig and no targetSdk to infer platform "
            "defaults from; on targetSdk 28+ the defaults are already safe.",
            "application has no @networkSecurityConfig",
            "Declare targetSdk; add an NSC only if you need pinning or "
            "domain exceptions.",
        ))
    if as_bool(app.get("requestLegacyExternalStorage")):
        findings.append(_f(
            "AH006", "medium", "Legacy external storage requested",
            "requestLegacyExternalStorage opts out of scoped storage on "
            "Android 10/11.",
            "application/@requestLegacyExternalStorage=true",
            "Migrate to scoped storage / MediaStore.",
        ))
    if as_bool(app.get("extractNativeLibs")):
        findings.append(_f(
            "AH007", "info", "Native libraries are extracted",
            "extractNativeLibs=true extracts .so files to disk at install "
            "time; fine, but worth knowing for tamper checks.",
            "application/@extractNativeLibs=true",
        ))
    # ---- shared identity (AH008) --------------------------------------
    # sharedUserId is deprecated since API 29 and basically a trap:
    # same-signature apps sharing it run in one process with each
    # other's data, and you can never take it back out without
    # breaking updates. sharedUserMaxSdkVersion is the phase-out
    # hatch; once the cap is below minSdk it never applies at all.
    if m.shared_user_id:
        cap = m.shared_user_max_sdk
        if cap is None or m.min_sdk is None or cap >= m.min_sdk:
            findings.append(_f(
                "AH008", "low" if cap is not None else "medium",
                f"sharedUserId declared: {m.shared_user_id}",
                "Apps with the same signature and sharedUserId share a "
                "process and each other's private data. Deprecated, "
                "and removing it later breaks updates for installed "
                "users."
                + (f" sharedUserMaxSdkVersion={cap} phases it out "
                   "above that API level." if cap is not None else ""),
                f"manifest/@sharedUserId={m.shared_user_id}",
                "Drop sharedUserId; use a signature-guarded provider "
                "or IPC for the data you actually share.",
            ))
    if as_bool(app.get("persistent")):
        findings.append(_f(
            "AH008", "low", "App asks to be persistent",
            "android:persistent=true is only honoured for system "
            "apps, where it keeps the process resident and hard to "
            "kill. In a third-party build it's inert; either way it "
            "says this build expects system-app treatment.",
            "application/@persistent=true",
            "Remove persistent unless this really is a system app.",
        ))

    # ---- SDK levels ---------------------------------------------------------
    if m.min_sdk is not None and m.min_sdk < 23:
        findings.append(_f(
            "AH010", "medium", f"Very old minSdk ({m.min_sdk})",
            "Devices below Android 6 have install-time permissions and no "
            "modern TLS defaults.",
            f"uses-sdk/@minSdkVersion={m.min_sdk}",
            "Raise minSdk to at least 23 if your user base allows it.",
        ))
    if m.target_sdk is not None and m.target_sdk < 31:
        findings.append(_f(
            "AH011", "medium", f"Old targetSdk ({m.target_sdk})",
            "Targeting below Android 12 keeps legacy behaviours: implicit "
            "component exporting, weaker background restrictions, and no "
            "explicit-exported requirement.",
            f"uses-sdk/@targetSdkVersion={m.target_sdk}",
            "Target a current API level.",
        ))

    # ---- permissions ---------------------------------------------------------
    for perm, (severity, why) in SPECIAL_PERMISSIONS.items():
        if perm in perms:
            findings.append(_f(
                "AH020", severity, f"Special permission: {perm.rsplit('.', 1)[-1]}",
                why, perm,
                "Drop it unless the feature genuinely needs it; expect "
                "extra Play review scrutiny.",
            ))

    dangerous = [p for p in m.permissions if p in DANGEROUS_PERMISSIONS]
    if len(dangerous) >= 5:
        findings.append(_f(
            "AH021", "medium", f"{len(dangerous)} dangerous permissions",
            "A long dangerous-permission list widens the blast radius if "
            "the app (or an SDK inside it) misbehaves: "
            + ", ".join(DANGEROUS_PERMISSIONS[p] for p in dangerous) + ".",
            ", ".join(dangerous),
            "Audit each one; remove anything a feature doesn't use.",
        ))

    if has_internet:
        for perm, why in _EXFIL_COMBOS:
            if perm in perms:
                findings.append(_f(
                    "AH022", "medium",
                    f"{perm.rsplit('.', 1)[-1]} + INTERNET",
                    f"The app can collect sensitive data and has network "
                    f"access: {why}.",
                    f"{perm} + android.permission.INTERNET",
                    "Make sure collection is consented, minimal, and sent "
                    "over pinned HTTPS.",
                ))

    # ---- capability combos (AH024) -------------------------------------
    # Each piece already earns its own AH020/AH022. The combo is the
    # story: overlay + accessibility/notification-listener is the
    # banking-trojan shape (draw a fake login over the real app,
    # read the screen, eat the OTP), enumerate-all + install is a
    # dropper that can see what to replace, read+receive+send SMS
    # is full control of the SMS channel. A bind permission without
    # its intent action is not a real accessibility service (same
    # rule as AH020), and a disabled one can't be switched on by
    # the user, so neither counts here.
    _app_on = as_bool(app.get("enabled")) is not False
    _bind_kinds = set()
    if _app_on:
        for comp in m.components:
            if as_bool(comp.attrs.get("enabled")) is False:
                continue
            for perm, action in _BIND_REQUIRED_ACTIONS.items():
                if comp.permission == perm and action in comp.actions:
                    _bind_kinds.add(perm)
    _overlay = "android.permission.SYSTEM_ALERT_WINDOW" in perms
    _screen_readers = _bind_kinds & {
        "android.permission.BIND_ACCESSIBILITY_SERVICE",
        "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE"}
    if _overlay and _screen_readers:
        _names = sorted(p.rsplit(".", 1)[-1] for p in _screen_readers)
        findings.append(_f(
            "AH024", "high",
            "Overlay + screen-reading service (trojan shape)",
            "SYSTEM_ALERT_WINDOW plus "
            + " + ".join(_names)
            + ": this app can draw over other apps and read what's "
            "on screen / in notifications. That pairing is how "
            "banking trojans fake a login screen and intercept the "
            "OTP. Legit uses exist (password managers, automation), "
            "but they should be able to explain themselves.",
            "android.permission.SYSTEM_ALERT_WINDOW + "
            + ", ".join(sorted(_screen_readers)),
            "Drop whichever half the feature doesn't need; expect "
            "hard questions in Play review.",
        ))
    if {"android.permission.QUERY_ALL_PACKAGES",
            "android.permission.REQUEST_INSTALL_PACKAGES"} <= perms:
        findings.append(_f(
            "AH024", "medium",
            "Can enumerate all packages and install APKs",
            "QUERY_ALL_PACKAGES + REQUEST_INSTALL_PACKAGES: the app "
            "can see everything installed and ask to install more. "
            "App stores and device managers do this on purpose; "
            "droppers do it too.",
            "android.permission.QUERY_ALL_PACKAGES + "
            "android.permission.REQUEST_INSTALL_PACKAGES",
            "Scope package visibility with <queries> and drop the "
            "install permission unless you are an installer.",
        ))
    if {"android.permission.READ_SMS", "android.permission.RECEIVE_SMS",
            "android.permission.SEND_SMS"} <= perms:
        findings.append(_f(
            "AH024", "medium",
            "Full SMS control (read + receive + send)",
            "READ_SMS + RECEIVE_SMS + SEND_SMS is the whole SMS "
            "channel: read history, intercept incoming OTPs, send "
            "messages (premium-rate included) as the user. Default-"
            "SMS-app territory; anything else needs a story.",
            "android.permission.READ_SMS + "
            "android.permission.RECEIVE_SMS + "
            "android.permission.SEND_SMS",
            "Keep only the direction the feature uses.",
        ))

    defined_levels = {}
    _level_rank = {"normal": 0, "dangerous": 1, "signature": 2,
                   "signatureOrSystem": 2}
    for defined in m.defined_permissions:
        level = protection_level_name(defined.get("protectionLevel"))
        name = defined.get("name", "(unnamed)")
        if name and name != "(unnamed)":
            # Duplicate definitions: weakest wins. Last-wins let
            # a second signature-level copy hide the normal-level
            # first copy that other apps can actually obtain.
            current = defined_levels.get(name)
            if current is None or _level_rank.get(level, 0) \
                    < _level_rank.get(current, 0):
                defined_levels[name] = level
        if level in ("normal", "dangerous"):
            findings.append(_f(
                "AH023", "medium" if level == "normal" else "low",
                f"Custom permission is {level}: {name}",
                "Other apps can obtain this permission "
                + ("automatically at install time." if level == "normal"
                   else "with a runtime prompt."),
                f"permission {name} protectionLevel={level}",
                "Use signature protection for anything guarding your own "
                "components or data.",
            ))

    def guard_protects(permission: str) -> bool:
        """Does this android:permission actually keep other apps out?
        A normal/dangerous permission (ours or the platform's) doesn't:
        any app can hold it. Unknown *custom* perms get the benefit of
        the doubt (another app may define them signature-level), but
        unknown platform perms don't — android.permission.* is a
        closed set and most of it is not signature."""
        if not permission:
            return False
        if permission in defined_levels:
            return defined_levels[permission] in ("signature", "signatureOrSystem")
        if permission in _WEAK_GUARD_PERMISSIONS:
            return False
        if permission.startswith(("android.permission.",
                                  "com.android.")):
            return permission in _SIGNATURE_PLATFORM_PERMISSIONS
        return True

    # ---- components ----------------------------------------------------------
    # <application android:permission> is the default guard for every
    # component that doesn't declare its own, and
    # <application android:enabled=false> disables the lot. Ignoring
    # either produced confident false positives on correctly guarded
    # (or entirely switched-off) components.
    app_permission = str(app.get("permission") or "")
    app_enabled = as_bool(app.get("enabled")) is not False
    for comp in m.components:
        if not app_enabled or as_bool(comp.attrs.get("enabled")) is False:
            # A disabled component can't be invoked by other apps.
            # (The owning app can re-enable it at runtime, but that's
            # its own code making that call, not an exported surface.)
            continue
        # "permission" in attrs (even empty) is the component's own
        # context, injected per <application> copy by the manifest
        # parser; only fall back to the application guard when the
        # component never declared/inherited one.
        effective_permission = comp.permission \
            if "permission" in comp.attrs else app_permission
        if comp.permission in BIND_SERVICE_PERMISSIONS and \
                _BIND_REQUIRED_ACTIONS[comp.permission] in comp.actions:
            severity, why = BIND_SERVICE_PERMISSIONS[comp.permission]
            findings.append(_f(
                "AH020", severity,
                f"Special service: {comp.name}",
                why, f"{comp.kind} {comp.name} permission={comp.permission}",
                "Drop it unless the feature genuinely needs it; expect "
                "extra Play review scrutiny.",
            ))
        exported = comp.exported_attr
        implicit = (
            exported is None
            and comp.has_intent_filter
            and (m.target_sdk is None or m.target_sdk < 31)
        )
        # Launcher exemption is narrow: a pure MAIN/LAUNCHER entry
        # point, and only for activities — a service/receiver wearing
        # a LAUNCHER category is not a launcher, it's just exported.
        # (that one slipped through before, oops)
        is_launcher_only = (
            comp.kind in ("activity", "activity-alias")
            and _LAUNCHER_CATEGORIES & set(comp.categories)
            and _BROWSABLE not in comp.categories
            and not comp.data_schemes
            and set(comp.actions) == {_MAIN}
        )
        if comp.kind == "provider":
            exported_provider = exported or (
                exported is None and (m.target_sdk or 0) < 17)
            if exported_provider:
                # Read and write are guarded separately. The effective
                # permission for each side is read/writePermission,
                # falling back to the provider's android:permission,
                # then the application-level default. A provider that
                # only guards reads is not "unprotected" — but its
                # writes are still open, which is a medium, not a high.
                read_permission = str(
                    comp.attrs.get("readPermission") or effective_permission)
                write_permission = str(
                    comp.attrs.get("writePermission") or effective_permission)
                read_guarded = guard_protects(read_permission)
                write_guarded = guard_protects(write_permission)
                if not (read_guarded and write_guarded):
                    if read_guarded != write_guarded:
                        open_side = "write" if read_guarded else "read"
                        guarded_side = "read" if read_guarded else "write"
                        findings.append(_f(
                            "AH030", "medium",
                            f"Exported content provider with unguarded "
                            f"{open_side} access: {comp.name}",
                            f"This provider is exported and its "
                            f"{guarded_side} side is protected by a "
                            f"signature-level permission, but {open_side} "
                            "access has no signature-level guard: any app "
                            f"can {'write to' if open_side == 'write' else 'read from'} it.",
                            f"provider {comp.name} "
                            f"authorities={comp.attrs.get('authorities', '')} "
                            f"readPermission={read_permission or '-'} "
                            f"writePermission={write_permission or '-'}",
                            f"Guard the {open_side} side too, or set "
                            "android:exported=false.",
                        ))
                    else:
                        findings.append(_f(
                            "AH030", "high",
                            f"Exported content provider: {comp.name}",
                            "An exported provider exposes its data to every "
                            "app on the device, and no signature-level "
                            "read/write permission guards it.",
                            f"provider {comp.name} "
                            f"authorities={comp.attrs.get('authorities', '')}",
                            "Set android:exported=false or guard it with a "
                            "signature-level permission.",
                        ))
                # Both sides signature-guarded: exported on purpose,
                # reachable only by same-signer apps. Not a finding.
            if as_bool(comp.attrs.get("grantUriPermissions")) and exported_provider:
                findings.append(_f(
                    "AH031", "medium",
                    f"Provider grants URI permissions: {comp.name}",
                    "grantUriPermissions=true on an exported provider lets "
                    "it hand out temporary access to its URIs on top of "
                    "direct access; check the grant paths.",
                    f"provider {comp.name}",
                    "Scope grants with <grant-uri-permission> path rules, "
                    "or set android:exported=false.",
                ))
            # exported=false + grantUriPermissions=true is the standard,
            # recommended FileProvider setup: other apps get nothing
            # until this app explicitly grants a specific URI. Flagging
            # it medium punished exactly the configuration Android
            # tells you to use, so it is not a finding.
            continue

        protected_only = (
            comp.kind == "receiver"
            and comp.actions
            and all(a in _PROTECTED_BROADCASTS for a in comp.actions)
        )
        if (
            (exported or implicit)
            and not guard_protects(effective_permission)
            and not is_launcher_only
            and not (implicit and protected_only)
        ):
            severity = "high" if comp.kind in ("service", "receiver") else "medium"
            how = "explicitly exported" if exported else (
                "implicitly exported (intent-filter + targetSdk < 31)")
            if effective_permission:
                source = ("android:permission" if comp.permission
                          else "application-level android:permission")
                if effective_permission.startswith(
                        ("android.permission.", "com.android.")) \
                        and effective_permission not in \
                        _WEAK_GUARD_PERMISSIONS:
                    why = ("is not a known signature-level platform "
                           "permission")
                else:
                    why = ("is normal/dangerous-level, so any app "
                           "can hold it")
                guard_note = (
                    f" Its {source} ({effective_permission}) {why} — "
                    "that is not a guard.")
            else:
                guard_note = " It declares no android:permission."
            findings.append(_f(
                "AH032", severity,
                f"Exported {comp.kind} without permission: {comp.name}",
                f"This {comp.kind} is {how}.{guard_note} Any app can "
                "invoke it; check what it does with untrusted intent extras.",
                f"{comp.kind} {comp.name} actions={comp.actions or '-'}"
                + (f" permission={effective_permission}"
                   if effective_permission else ""),
                "Set android:exported=false, or protect it with a "
                "signature-level permission and validate all input.",
            ))

        # ---- deep links (AH033) -------------------------------------
        # A browsable VIEW filter is a door from the web into the
        # app. https + autoVerify = verified App Link, the system
        # checked the domain's assetlinks.json (we can't, offline —
        # so autoVerify is taken at face value and the README says
        # so). https without it, http at all (App Links don't
        # verify over http), or a custom scheme: any installed app
        # can claim the same link and race you for it, auth
        # callbacks included. Per-filter pairing matters — VIEW in
        # one filter and BROWSABLE in another is not a deep link.
        if (comp.kind in ("activity", "activity-alias")
                and exported is not False
                and not guard_protects(effective_permission)):
            seen_links: set[tuple[str, str]] = set()
            for filt in comp.intent_filters:
                if _VIEW not in filt["actions"] \
                        or _BROWSABLE not in filt["categories"]:
                    continue
                hosts = filt["hosts"] or [""]
                for scheme in filt["schemes"]:
                    scheme = scheme.lower()
                    for host in hosts:
                        if (scheme, host) in seen_links:
                            continue
                        seen_links.add((scheme, host))
                        where = f"{scheme}://{host}" if host \
                            else f"{scheme}://"
                        if scheme == "https" and filt["auto_verify"]:
                            continue
                        if scheme in ("http", "https"):
                            why = ("autoVerify is set but App Links "
                                   "only verify over https"
                                   if filt["auto_verify"] else
                                   "no android:autoVerify, so the "
                                   "link is unverified")
                            findings.append(_f(
                                "AH033", "medium",
                                f"Unverified deep link {where}: "
                                f"{comp.name}",
                                f"{comp.name} answers browsable "
                                f"{where} links with {why}. Any "
                                "installed app can claim the same "
                                "host and intercept these links "
                                "(chooser at best, silent hijack "
                                "of an auth/magic-link callback at "
                                "worst).",
                                f"activity {comp.name} "
                                f"intent-filter VIEW+BROWSABLE "
                                f"data {where} "
                                f"autoVerify={filt['auto_verify']}",
                                "Use verified App Links: "
                                "android:autoVerify=\"true\" on an "
                                "https filter plus a matching "
                                "assetlinks.json on the host. Treat "
                                "link parameters as untrusted "
                                "either way."))
                        else:
                            findings.append(_f(
                                "AH033", "low",
                                f"Custom-scheme deep link {where}: "
                                f"{comp.name}",
                                f"{comp.name} answers browsable "
                                f"{where} links. Custom schemes "
                                "have no owner: any installed app "
                                "can claim the same scheme and "
                                "intercept these links, tokens "
                                "and auth callbacks included.",
                                f"activity {comp.name} "
                                f"intent-filter VIEW+BROWSABLE "
                                f"data {where}",
                                "Prefer verified https App Links "
                                "for anything sensitive; treat "
                                "scheme input as untrusted."))

        # ---- task hijacking surface (AH034) -------------------------
        # StrandHogg shape: an exported activity other apps can
        # launch into a task they control. singleTask/singleInstance
        # alone is normal (half the launchers out there); it turns
        # into a hijack surface when taskAffinity is empty or points
        # at another package, or allowTaskReparenting lets the
        # activity be pulled into a foreign task. A signature guard
        # means other apps can't launch it at all, so that exempts.
        if comp.kind in ("activity", "activity-alias") \
                and (exported or implicit) \
                and not guard_protects(effective_permission):
            mode = _launch_mode(comp.attrs.get("launchMode"))
            affinity = comp.attrs.get("taskAffinity")
            foreign_affinity = affinity is not None and (
                str(affinity) == ""
                or (m.package and str(affinity) != m.package))
            reparent = as_bool(
                comp.attrs.get("allowTaskReparenting")) is True
            if reparent or (mode in ("singleTask", "singleInstance",
                                     "singleInstancePerTask")
                            and foreign_affinity):
                why = []
                if reparent:
                    why.append("allowTaskReparenting=true lets it be "
                               "moved into another app's task")
                if mode in ("singleTask", "singleInstance",
                            "singleInstancePerTask") \
                        and foreign_affinity:
                    why.append(
                        f"launchMode={mode} with taskAffinity="
                        f"{str(affinity)!r} (not this package) lets "
                        "another app root a task with this activity")
                findings.append(_f(
                    "AH034", "medium",
                    f"Task-hijacking surface: {comp.name}",
                    f"{comp.name} is exported and "
                    + "; ".join(why)
                    + ". A malicious app can present this screen "
                    "inside its own task (StrandHogg-style) so the "
                    "user thinks they're still in the other app — "
                    "login screens are the classic target.",
                    f"activity {comp.name} launchMode={mode} "
                    f"taskAffinity={affinity!r} "
                    f"allowTaskReparenting={reparent}",
                    "Keep taskAffinity unset (defaults to your "
                    "package), drop allowTaskReparenting, or don't "
                    "export the activity.",
                ))

        # ---- foreground service type vs permission (AH035) ----------
        # Android 14: startForeground with a declared type needs the
        # matching FOREGROUND_SERVICE_<TYPE> permission or it throws
        # SecurityException at runtime — the manifest compiles fine,
        # the crash waits for a user. specialUse also needs the
        # subtype <property> declaration. Only graded at targetSdk
        # 34+, where the type permissions became mandatory; below
        # that the same manifest is legal.
        if comp.kind == "service" and (m.target_sdk or 0) >= 34:
            declared = _fgs_types(comp.attrs.get("foregroundServiceType"))
            missing = [f"{name} needs {perm}" for name, perm in declared
                       if perm and perm not in perms]
            if declared and \
                    "android.permission.FOREGROUND_SERVICE" not in perms:
                missing.append(
                    "any type needs android.permission.FOREGROUND_SERVICE")
            subtype_missing = any(name == "specialUse"
                                  for name, _perm in declared) and \
                "android.app.PROPERTY_SPECIAL_USE_FGS_SUBTYPE" \
                not in comp.properties
            if missing or subtype_missing:
                bits = list(missing)
                if subtype_missing:
                    bits.append(
                        "specialUse without the "
                        "android.app.PROPERTY_SPECIAL_USE_FGS_SUBTYPE "
                        "<property> declaration")
                findings.append(_f(
                    "AH035", "medium",
                    f"Foreground service type without its permission: "
                    f"{comp.name}",
                    f"{comp.name} declares foregroundServiceType="
                    + "|".join(name for name, _p in declared)
                    + " at targetSdk "
                    + str(m.target_sdk)
                    + ", but " + "; ".join(bits)
                    + ". If this service calls startForeground on "
                    "Android 14+ it throws instead of starting.",
                    f"service {comp.name} foregroundServiceType="
                    f"{comp.attrs.get('foregroundServiceType')!r}",
                    "Declare the matching FOREGROUND_SERVICE_* "
                    "permission (and the specialUse subtype "
                    "property), or drop the type.",
                ))


    # ---- component traps the exported check walked past (AH127-AH130) ----
    # AH127: Android 12 made android:exported mandatory on any
    # activity/service/receiver with an intent-filter (targetSdk
    # 31+). Missing it isn't "implicitly exported" any more, the
    # package won't install at all (INSTALL_PARSE_FAILED_MANIFEST_
    # MALFORMED). The implicit-export branch above only grades
    # targetSdk < 31, so a 31+ manifest missing exported sailed
    # through clean — and would fail on a real device.
    if (m.target_sdk or 0) >= 31 and app_enabled:
        for comp in m.components:
            if comp.kind == "provider":
                continue  # providers never needed the declaration
            if as_bool(comp.attrs.get("enabled")) is False:
                continue
            if comp.has_intent_filter and comp.exported_attr is None:
                findings.append(_f(
                    "AH127", "medium",
                    f"Missing android:exported (targetSdk 31+): {comp.name}",
                    f"{comp.name} has an intent-filter but no "
                    "android:exported declaration, and targetSdk "
                    f"{m.target_sdk} >= 31. Android 12+ refuses to "
                    "install that (INSTALL_PARSE_FAILED_MANIFEST_"
                    "MALFORMED); it isn't implicitly exported, it's "
                    "broken. If a library manifest merged this in, "
                    "the merge dropped the declaration.",
                    f"{comp.kind} {comp.name} intent-filter present, "
                    "exported unset",
                    "Declare android:exported explicitly (false "
                    "unless other apps really must reach it).",
                ))

    # AH128: a receiver racing for SMS/call broadcasts. Ordered
    # broadcasts go to the highest android:priority first, and
    # the classic OTP stealer declares SMS_RECEIVED with
    # priority=999 then abortBroadcast() so the real messaging
    # app (and the user) never see the code. Priority 0/absent
    # is the normal shape and stays quiet; these are protected
    # broadcasts, so exported=false doesn't exempt — the system
    # still delivers them.
    _INTERCEPT_ACTIONS = {
        "android.provider.Telephony.SMS_RECEIVED": "incoming SMS",
        "android.provider.Telephony.SMS_DELIVER": "incoming SMS "
        "(default-SMS-app action)",
        "android.provider.Telephony.WAP_PUSH_RECEIVED": "WAP push / MMS",
        "android.intent.action.NEW_OUTGOING_CALL": "outgoing calls",
    }
    if app_enabled:
        for comp in m.components:
            if comp.kind != "receiver" or \
                    as_bool(comp.attrs.get("enabled")) is False:
                continue
            for filt in comp.intent_filters:
                priority = as_int(filt.get("priority"))
                if not priority or priority <= 0:
                    continue
                hits = [a for a in filt["actions"]
                        if a in _INTERCEPT_ACTIONS]
                if not hits:
                    continue
                what = ", ".join(_INTERCEPT_ACTIONS[a] for a in hits)
                findings.append(_f(
                    "AH128", "medium" if priority >= 100 else "low",
                    f"High-priority intercept receiver: {comp.name}",
                    f"{comp.name} listens for {what} with "
                    f"android:priority={priority}. Ordered "
                    "broadcasts reach high-priority receivers "
                    "first, and abortBroadcast() there means the "
                    "real app never sees the message — the OTP-"
                    "stealer shape. A default SMS/dialer app has "
                    "a reason; most apps don't.",
                    f"receiver {comp.name} priority={priority} "
                    f"actions={hits}",
                    "Drop the priority unless this is the default "
                    "SMS/dialer app; never abort broadcasts you "
                    "don't own.",
                ))
                break

    # AH129: provider path rules. Two holes the provider-level
    # check (AH030) can't see: a <grant-uri-permission> that
    # grants every URI under the provider (pathPrefix="/" or no
    # path at all), and a <path-permission> that re-opens one
    # path with a weak permission while the provider itself is
    # signature-guarded. Scoped prefixes are the recommended
    # FileProvider shape and stay quiet; grant rules on a
    # provider with grantUriPermissions off are inert.
    if app_enabled:
        for comp in m.components:
            if comp.kind != "provider" or \
                    as_bool(comp.attrs.get("enabled")) is False:
                continue
            effective_permission = comp.permission \
                if "permission" in comp.attrs else app_permission
            if as_bool(comp.attrs.get("grantUriPermissions")):
                for grant in comp.grant_uri_paths:
                    path = str(grant.get("path") or "")
                    prefix = str(grant.get("pathPrefix") or "")
                    pattern = str(grant.get("pathPattern") or "")
                    wide = (not path and not prefix and not pattern) \
                        or path == "/" or prefix in ("/", "") \
                        and not path and not pattern \
                        or pattern in (".*", "/.*", ".*/", "/.*/.*")
                    # pathPrefix="" alone is the no-path case
                    # above; a scoped path next to it narrows.
                    if prefix == "" and (path or pattern):
                        wide = pattern in (".*", "/.*", ".*/",
                                           "/.*/.*") or path == "/"
                    if wide:
                        findings.append(_f(
                            "AH129", "medium",
                            f"Provider grants every URI: {comp.name}",
                            f"{comp.name} has grantUriPermissions on "
                            "and a <grant-uri-permission> rule that "
                            "covers the whole provider "
                            f"(path={path or '-'} "
                            f"pathPrefix={prefix or '-'} "
                            f"pathPattern={pattern or '-'}). Any URI "
                            "it can name, it can hand to another app "
                            "with read/write access — the scoped-"
                            "grant idea, unscoped.",
                            f"provider {comp.name} grant-uri-"
                            f"permission path={path or '-'} "
                            f"pathPrefix={prefix or '-'} "
                            f"pathPattern={pattern or '-'}",
                            "Scope grants to the subpath you share "
                            "(pathPrefix=/shared/), or turn "
                            "grantUriPermissions off.",
                        ))
                        break
            exported_provider = comp.exported_attr or (
                comp.exported_attr is None
                and (m.target_sdk or 0) < 17)
            if not exported_provider:
                continue
            read_guard = str(comp.attrs.get("readPermission")
                             or effective_permission)
            write_guard = str(comp.attrs.get("writePermission")
                              or effective_permission)
            if not (guard_protects(read_guard)
                    and guard_protects(write_guard)):
                continue  # AH030 already tells this story
            for path_perm in comp.path_permissions:
                for side in ("readPermission", "writePermission"):
                    perm = str(path_perm.get(side) or "")
                    if perm and not guard_protects(perm):
                        where = (path_perm.get("path")
                                 or path_perm.get("pathPrefix")
                                 or path_perm.get("pathPattern")
                                 or "(path)")
                        findings.append(_f(
                            "AH129", "medium",
                            f"Provider path-permission bypass: "
                            f"{comp.name}",
                            f"{comp.name} is signature-guarded at "
                            f"the provider level, but its "
                            f"<path-permission> for {where} sets "
                            f"{side}={perm}, which any app can "
                            "hold. That one path is open to "
                            "everyone; the guard everywhere else "
                            "is decoration.",
                            f"provider {comp.name} path-permission "
                            f"{where} {side}={perm}",
                            "Guard the path with the same "
                            "signature permission, or delete the "
                            "path-permission.",
                        ))
                        break

    # AH130: dead storage permissions. WRITE_EXTERNAL_STORAGE
    # does nothing for targetSdk 30+, READ_EXTERNAL_STORAGE
    # nothing for 33+ (scoped storage / media permissions took
    # over). Still declaring them without maxSdkVersion means
    # Play declarations, permission rationale UI and reviewers
    # all chase a permission the platform ignores — and it
    # usually means the storage code was never migrated.
    # Properly capped (maxSdkVersion below the cutoff) is the
    # correct pattern and stays quiet.
    _DEAD_STORAGE = {
        "android.permission.WRITE_EXTERNAL_STORAGE": 30,
        "android.permission.READ_EXTERNAL_STORAGE": 33,
    }
    dead = []
    for name, cutoff in _DEAD_STORAGE.items():
        if name not in perms or (m.target_sdk or 0) < cutoff:
            continue
        details = [d for d in m.permission_details
                   if d.get("name") == name]
        # No details (manifest built by hand in a test, or an
        # older parse): the permission is declared, cap unknown,
        # grade it. A cap below the cutoff on every copy is the
        # scoped pattern; one uncapped copy re-opens it.
        uncapped = not details or any(
            as_int(d.get("maxSdkVersion")) is None
            or as_int(d.get("maxSdkVersion")) >= cutoff
            for d in details)
        if uncapped:
            dead.append(f"{name.rsplit('.', 1)[-1]} "
                        f"(dead since targetSdk {cutoff})")
    if dead:
        findings.append(_f(
            "AH130", "low",
            "Dead storage permission(s) declared",
            "Declared but ignored by the platform at targetSdk "
            f"{m.target_sdk}: " + ", ".join(dead)
            + ". Scoped storage replaced these; the declaration "
            "now only buys Play-review questions and suggests "
            "the storage code still thinks it's 2019.",
            ", ".join(dead),
            "Cap them with android:maxSdkVersion below the "
            "cutoff for old devices, or drop them and use "
            "MediaStore / app-specific storage.",
        ))

    # ---- shipped test/dev surface (AH121/AH122) ------------------------------
    # <profileable android:shell="true"> lets the shell profile a
    # release build (perfetto/simpleperf) without debuggable.
    # shell=false/absent is app-only profiling, normal. enabled
    # defaults true; an explicit false switches the element off.
    for entry in m.profileable_entries:
        if as_bool(entry.get("shell")) and \
                as_bool(entry.get("enabled")) is not False:
            findings.append(_f(
                "AH121", "medium",
                "Release build is shell-profileable",
                "<profileable android:shell=\"true\"> lets anyone "
                "with adb shell access profile this build "
                "(CPU traces, heap activity) even though it isn't "
                "debuggable. Useful while chasing a jank bug, not "
                "something to ship by accident.",
                "application/profileable/@shell=true",
                "Remove the profileable element (or set "
                "android:shell=\"false\") in release builds.",
            ))
            break
    # <instrumentation> is the test harness declaration. In a
    # shipped APK it means test code (or a runner aimed at
    # another package) rode along; running it still needs adb,
    # so this is a hygiene signal, not a remote hole.
    for inst in m.instrumentations:
        target = str(inst.get("targetPackage") or "")
        name = str(inst.get("name") or "(unnamed)")
        foreign = bool(target) and bool(m.package) \
            and target != m.package
        findings.append(_f(
            "AH122", "medium" if foreign else "low",
            f"Instrumentation declared: {name}",
            "This APK declares an <instrumentation> test harness"
            + (f" targeting {target}, a different package than "
               f"this app ({m.package})." if foreign else
               f" targeting {target or 'its own package'}.")
            + " Instrumentation normally lives in a separate test "
            "APK; in the shipped build it's leftover test surface "
            "(it still takes adb to run it).",
            f"instrumentation {name} targetPackage={target or '-'}",
            "Move instrumentation to the test APK; don't ship it "
            "in the release build.",
        ))

    # ---- signature-only permission requests (AH123) -------------------------
    sig_only = sorted(
        p for p in perms
        if p in _SIGNATURE_ONLY_REQUESTS
        or p.startswith("android.permission.BIND_"))
    if sig_only:
        findings.append(_f(
            "AH123", "low",
            "Signature-only permissions requested",
            "These are signature/development-level platform "
            "permissions; an ordinary third-party app is never "
            "granted them at install or runtime: "
            + ", ".join(p.rsplit(".", 1)[-1] for p in sig_only)
            + ". Either this is a system/privileged build (fine, "
            "say so), dead copy-paste, or the app is hoping. "
            "REQUEST_INSTALL_PACKAGES and friends are the "
            "obtainable versions and are graded separately.",
            ", ".join(sig_only),
            "Drop them, or document that this build is meant to "
            "be preinstalled as a privileged app.",
        ))

    # ---- declarations that don't do what they say (AH140-AH143) -------
    # AH140: autoVerify=true is not an App Link by itself. Android
    # only verifies a filter that has VIEW + DEFAULT + BROWSABLE,
    # an https scheme and a host. AH033 takes a complete-looking
    # https+autoVerify filter at face value, so the incomplete
    # one — https, browsable, but no DEFAULT category or no host —
    # used to read as "verified" while verification never even
    # runs. http/custom-scheme with VIEW+BROWSABLE is AH033's
    # story already; don't tell it twice.
    _DEFAULT = "android.intent.category.DEFAULT"
    if app_enabled:
        for comp in m.components:
            if comp.kind not in ("activity", "activity-alias") \
                    or as_bool(comp.attrs.get("enabled")) is False \
                    or comp.exported_attr is False:
                continue
            seen_broken: set[tuple[str, ...]] = set()
            for filt in comp.intent_filters:
                if not filt.get("auto_verify"):
                    continue
                actions = filt.get("actions") or []
                categories = filt.get("categories") or []
                schemes = [str(s).lower()
                           for s in filt.get("schemes") or []]
                hosts = filt.get("hosts") or []
                browsable_view = _VIEW in actions \
                    and _BROWSABLE in categories
                if schemes and "https" not in schemes \
                        and browsable_view:
                    continue  # AH033 already graded this link
                missing = []
                if _VIEW not in actions:
                    missing.append("VIEW action")
                if _BROWSABLE not in categories:
                    missing.append("BROWSABLE category")
                if _DEFAULT not in categories:
                    missing.append("DEFAULT category")
                if "https" not in schemes:
                    missing.append("https scheme")
                elif not hosts:
                    missing.append("host")
                if not missing:
                    continue
                key = tuple(missing)
                if key in seen_broken:
                    continue
                seen_broken.add(key)
                looks_verified = "https" in schemes and browsable_view
                findings.append(_f(
                    "AH140",
                    "medium" if looks_verified else "low",
                    f"autoVerify app link won't verify: {comp.name}",
                    f"{comp.name} declares android:autoVerify=true "
                    "but the filter is missing "
                    + ", ".join(missing)
                    + ". App Link verification only runs on a "
                    "VIEW + DEFAULT + BROWSABLE filter with an "
                    "https scheme and a host, so this link is "
                    "unverified no matter what assetlinks.json "
                    "says — any app can claim it, same as AH033.",
                    f"activity {comp.name} autoVerify=true "
                    f"schemes={schemes or '-'} hosts={hosts or '-'} "
                    f"missing={missing}",
                    "Add the missing pieces (VIEW, DEFAULT, "
                    "BROWSABLE, https scheme, host) or drop "
                    "autoVerify and treat the link as unverified.",
                ))

    # AH141: inert <data> restrictions. Host only means anything
    # next to a scheme, port/path only next to scheme+host
    # (platform matching rules). A browsable filter that writes
    # android:host="bank.example" but forgets the scheme looks
    # scoped and isn't: the host is ignored and the filter
    # matches far more than the author thinks. Sibling <data>
    # elements in one filter merge, so scheme in one element and
    # host in the next is fine and stays quiet. mimeType-only
    # filters are a normal shape, not this.
    if app_enabled:
        for comp in m.components:
            if comp.kind == "provider" \
                    or as_bool(comp.attrs.get("enabled")) is False:
                continue
            seen_inert: set[tuple[str, ...]] = set()
            for filt in comp.intent_filters:
                data = filt.get("data") or []
                if not data:
                    continue
                schemes = filt.get("schemes") or []
                hosts = filt.get("hosts") or []
                inert = []
                for entry in data:
                    for attr in ("host", "port", "path",
                                 "pathPrefix", "pathPattern"):
                        value = entry.get(attr)
                        if value in (None, ""):
                            continue
                        if not schemes or (attr != "host"
                                           and not hosts):
                            inert.append(f"{attr}={value}")
                if not inert:
                    continue
                key = tuple(sorted(set(inert)))
                if key in seen_inert:
                    continue
                seen_inert.add(key)
                browsable_view = _VIEW in (filt.get("actions") or []) \
                    and _BROWSABLE in (filt.get("categories") or [])
                findings.append(_f(
                    "AH141",
                    "medium" if browsable_view else "low",
                    f"Ignored <data> restriction: {comp.name}",
                    f"{comp.name} declares "
                    + ", ".join(key)
                    + " in an intent-filter with "
                    + ("no android:scheme at all. Android ignores "
                       "host/port/path without a scheme"
                       if not schemes else
                       "a scheme but no android:host. Android "
                       "ignores port/path without scheme+host")
                    + ", so the restriction the author wrote does "
                    "not narrow what this filter matches.",
                    f"{comp.kind} {comp.name} inert data "
                    + ", ".join(key),
                    "Declare scheme (and host, for port/path) in "
                    "the same intent-filter, or delete the inert "
                    "attributes so nobody trusts them.",
                ))

    # AH142: two providers claiming one authority. Authorities
    # are the provider's address; a second enabled provider in
    # the same APK claiming the same one (semicolon lists count
    # per entry) is an install-time conflict / ambiguous routing
    # the merge produced, not a feature. The same provider
    # listing its own authority twice is just a duplicate.
    if app_enabled:
        by_authority: dict[str, list[str]] = {}
        for comp in m.components:
            if comp.kind != "provider" \
                    or as_bool(comp.attrs.get("enabled")) is False:
                continue
            raw = str(comp.attrs.get("authorities") or "")
            for authority in {a.strip() for a in raw.split(";")
                              if a.strip()}:
                by_authority.setdefault(authority, []).append(comp.name)
        for authority in sorted(by_authority):
            owners = by_authority[authority]
            if len(owners) < 2:
                continue
            findings.append(_f(
                "AH142", "medium",
                f"Provider authority claimed twice: {authority}",
                f"Authority {authority} is declared by "
                + ", ".join(owners)
                + ". One authority, one provider: Android "
                "resolves content://"
                + authority
                + " to a single provider, so this is a manifest-"
                "merge collision that fails or misroutes at "
                "install/use time.",
                f"authorities={authority} providers={owners}",
                "Give each provider its own authority (usually "
                "package-prefixed), or delete the duplicate.",
            ))

    # AH143: activity-alias pointing at nothing. targetActivity
    # must name an <activity> declared in the same manifest
    # (relative ".Main" / bare "Main" resolve against the
    # package). An alias to a renamed/deleted activity — or to a
    # service/provider — is a launcher entry that crashes, and
    # an exported one is a door to nowhere anyone can knock on.
    # No targetActivity attribute at all is not claimed here: a
    # hand-built Component may simply not carry it.
    if app_enabled:
        def _resolve(name: str) -> str:
            name = str(name).strip()
            if name.startswith("."):
                return (m.package or "") + name
            if "." not in name and m.package:
                return f"{m.package}.{name}"
            return name

        activities = {}
        for comp in m.components:
            if comp.kind == "activity":
                activities.setdefault(_resolve(comp.name), comp)
        for comp in m.components:
            if comp.kind != "activity-alias" \
                    or as_bool(comp.attrs.get("enabled")) is False:
                continue
            target = comp.attrs.get("targetActivity")
            if not target:
                continue
            hit = activities.get(_resolve(str(target)))
            if hit is None:
                findings.append(_f(
                    "AH143", "medium",
                    f"Activity-alias target not declared: {comp.name}",
                    f"{comp.name} is an alias for {target}, but no "
                    "<activity> with that name is declared in "
                    "this manifest. Launching the alias fails; "
                    "if it's the launcher entry, the app has no "
                    "working front door.",
                    f"activity-alias {comp.name} "
                    f"targetActivity={target}",
                    "Point targetActivity at a declared activity, "
                    "or delete the alias.",
                ))
            elif as_bool(hit.attrs.get("enabled")) is False:
                findings.append(_f(
                    "AH143", "low",
                    f"Activity-alias target is disabled: {comp.name}",
                    f"{comp.name} aliases {target}, which is "
                    "declared android:enabled=false. The alias "
                    "shows up, the target can't run.",
                    f"activity-alias {comp.name} "
                    f"targetActivity={target} (disabled)",
                    "Enable the target or delete the alias.",
                ))

    # ---- more declarations that bite later (AH156-AH159) --------
    # AH156: same component class declared twice, both enabled.
    # AH142 is two providers one authority; this is one class
    # name wearing two declarations (activity+activity, or
    # activity+service — a class can't be both). Manifest merge
    # is supposed to collapse these before the APK is built, so
    # a duplicate in the shipped manifest is a merge collision:
    # which copy's exported/permission/filter wins is not
    # something to discover on a device. One copy disabled is
    # the deliberate override shape and stays quiet. Relative
    # ".Main" and fully-qualified spellings are the same class.
    if app_enabled:
        def _resolve_comp(name: str) -> str:
            name = str(name).strip()
            if name.startswith("."):
                return (m.package or "") + name
            if "." not in name and m.package:
                return f"{m.package}.{name}"
            return name

        by_class: dict[str, list[str]] = {}
        for comp in m.components:
            if as_bool(comp.attrs.get("enabled")) is False:
                continue
            if not comp.name or comp.name == "(unnamed)":
                continue
            by_class.setdefault(
                _resolve_comp(comp.name), []).append(comp.kind)
        for cls in sorted(by_class):
            kinds = by_class[cls]
            if len(kinds) < 2:
                continue
            findings.append(_f(
                "AH156", "medium",
                f"Component declared twice: {cls}",
                f"{cls} is declared {len(kinds)} times "
                f"({' + '.join(kinds)}), all enabled. A class "
                "can only be one component; manifest merge "
                "should have collapsed this before packaging, "
                "so the shipped manifest carries a collision "
                "and which declaration's exported/permission/"
                "intent-filters take effect is anyone's guess.",
                f"component {cls} kinds={kinds}",
                "Keep one declaration per component class; if "
                "a library copy must lose, disable it "
                "explicitly instead of shipping both enabled.",
            ))

    # AH157: installLocation=preferExternal. The app asks to
    # live on shared/external storage: on old devices that
    # storage is readable by other apps, the app vanishes when
    # the card is unmounted, and widgets/services break. AXML
    # carries the enum int (1), plain XML the string. auto (2)
    # lets the system decide and internalOnly (0) is the safe
    # one; neither is graded.
    _install_loc = m.install_location
    if str(_install_loc).strip() in ("preferExternal", "1") \
            and not isinstance(_install_loc, bool):
        findings.append(_f(
            "AH157", "low",
            "App prefers external install location",
            "android:installLocation=\"preferExternal\" asks to "
            "install on shared/external storage. That storage "
            "is readable by other apps on old devices, the app "
            "disappears when it's unmounted, and anything "
            "security-shaped in the APK sits outside the "
            "internal-storage sandbox assumptions.",
            f"manifest/@installLocation={_install_loc}",
            "Drop installLocation (internal by default) "
            "unless this is a huge game that truly needs it.",
        ))

    # AH158: defaultToDeviceProtectedStorage=true moves the
    # app's default storage to device-protected storage, which
    # is available before first unlock and not protected by
    # the user's credential. Direct-boot-aware alarms have a
    # reason; making it the default for everything means
    # tokens/databases written with ordinary APIs land in the
    # weaker bucket without anyone choosing that per-file.
    if as_bool(app.get("defaultToDeviceProtectedStorage")):
        findings.append(_f(
            "AH158", "medium",
            "Default storage is device-protected (pre-unlock)",
            "android:defaultToDeviceProtectedStorage=true "
            "makes device-protected storage the default: "
            "available before the user first unlocks, and not "
            "encrypted under their credential. Ordinary "
            "file/database writes land there too, not just "
            "the direct-boot bits that need it.",
            "application/@defaultToDeviceProtectedStorage=true",
            "Keep credential-protected storage the default; "
            "use createDeviceProtectedStorageContext only "
            "for the data that must exist pre-unlock.",
        ))

    # AH159: preserveLegacyExternalStorage=true keeps legacy
    # (pre-scoped) storage access across the Android 11
    # upgrade. AH006 grades requestLegacyExternalStorage;
    # this is its quieter sibling and was invisible. Once
    # minSdk reaches 31 the platform ignores it, so grading
    # it there would be a false positive — dead, not risky.
    if as_bool(app.get("preserveLegacyExternalStorage")) \
            and not (m.min_sdk is not None and m.min_sdk >= 31):
        findings.append(_f(
            "AH159", "low",
            "Legacy external storage preserved on upgrade",
            "android:preserveLegacyExternalStorage=true keeps "
            "pre-scoped-storage file access alive when the "
            "device upgrades to Android 11. It only applies "
            "on that upgrade path, but it means the storage "
            "migration still isn't done and broad shared-"
            "storage access survives longer than intended.",
            "application/@preserveLegacyExternalStorage=true",
            "Migrate to scoped storage / MediaStore and drop "
            "the attribute.",
        ))

    # ---- lock-screen / pre-unlock surface (AH164/AH165) -------------
    # Exported-ness the way the platform sees it: explicit true, or
    # implicit via intent-filter before targetSdk 31 (providers
    # before 17). A signature guard means only same-signature apps
    # can knock, so those stay quiet in both rules below.
    def _effectively_exported(comp) -> bool:
        if comp.exported_attr is True:
            return True
        if comp.exported_attr is False:
            return False
        if comp.kind == "provider":
            return (m.target_sdk or 0) < 17
        return comp.has_intent_filter and (
            m.target_sdk is None or m.target_sdk < 31)

    def _guarded(comp) -> bool:
        effective = comp.permission \
            if "permission" in comp.attrs else app_permission
        if comp.kind == "provider":
            read_p = str(comp.attrs.get("readPermission")
                         or effective)
            write_p = str(comp.attrs.get("writePermission")
                          or effective)
            return guard_protects(read_p) \
                and guard_protects(write_p)
        return guard_protects(effective)

    # AH164: showWhenLocked / turnScreenOn on an exported
    # activity. Alarm/clock apps show over the lock screen on
    # purpose, launched by themselves — that shape (exported=
    # false) is quiet. Exported + unguarded means any app can
    # wake the screen and put this UI over the keyguard, which
    # is the fake-unlock / lock-screen phishing shape.
    if app_enabled:
        for comp in m.components:
            if comp.kind not in ("activity", "activity-alias") \
                    or as_bool(comp.attrs.get("enabled")) is False:
                continue
            flags = [a for a in ("showWhenLocked", "turnScreenOn")
                     if as_bool(comp.attrs.get(a))]
            if not flags or not _effectively_exported(comp) \
                    or _guarded(comp):
                continue
            findings.append(_f(
                "AH164", "medium",
                f"Exported activity shows over lock screen: "
                f"{comp.name}",
                f"{comp.name} sets "
                + " + ".join(f"android:{a}=true" for a in flags)
                + " and is exported without a signature-level "
                "guard. Any app can launch it over the keyguard "
                "(waking the screen too, with turnScreenOn) — "
                "fine for an alarm the user set, not fine as a "
                "surface other apps can summon past the lock "
                "screen.",
                f"{comp.kind} {comp.name} "
                + " ".join(f"{a}=true" for a in flags)
                + " exported",
                "Set android:exported=false and launch it "
                "yourself, or guard it with a signature-level "
                "permission.",
            ))

    # AH165: directBootAware + exported. Direct-boot components
    # run before the user first unlocks, on device-protected
    # storage, with no credential in play. Non-exported is the
    # normal alarm/boot shape and stays quiet; exported and
    # unguarded means other apps can reach a component in that
    # pre-unlock state too. An application-level
    # directBootAware=true is inherited unless the component
    # explicitly opts out.
    if app_enabled:
        app_dba = as_bool(app.get("directBootAware"))
        for comp in m.components:
            if as_bool(comp.attrs.get("enabled")) is False:
                continue
            own = as_bool(comp.attrs.get("directBootAware"))
            dba = own if own is not None else app_dba
            if not dba or not _effectively_exported(comp) \
                    or _guarded(comp):
                continue
            findings.append(_f(
                "AH165", "medium",
                f"Exported direct-boot component: {comp.name}",
                f"{comp.name} is android:directBootAware=true "
                "and exported without a signature-level guard. "
                "It can be reached before first unlock, when "
                "only device-protected storage exists and the "
                "user's credential hasn't entered the picture. "
                "Boot alarms do this on purpose behind "
                "exported=false; an open door in that state "
                "needs a reason.",
                f"{comp.kind} {comp.name} "
                "directBootAware=true exported",
                "Set android:exported=false, or guard it with "
                "a signature-level permission; keep pre-unlock "
                "data in device-protected storage only.",
            ))

    # AH166: <permission-tree>. Declaring a tree lets the app
    # add new permissions dynamically under that prefix at
    # runtime (PackageManager.addPermission) — permission
    # surface that never shows in the manifest reviewers read.
    # Under the app's own package it's low (still worth
    # knowing); a tree rooted in someone else's namespace is
    # squatting / merge-collision shaped, medium.
    for tree in m.permission_trees:
        name = str(tree.get("name") or "").strip()
        if not name:
            continue
        own = bool(m.package) and (
            name == m.package
            or name.startswith(m.package + "."))
        findings.append(_f(
            "AH166", "low" if own else "medium",
            f"Permission tree declared: {name}",
            f"<permission-tree android:name=\"{name}\"> lets "
            "this app create new permissions under that prefix "
            "at runtime, so the full permission surface isn't "
            "in the manifest. "
            + ("It's rooted in the app's own package, which "
               "is the sane shape — still, dynamic permissions "
               "are easy to forget in review."
               if own else
               "The prefix isn't under this app's package "
               f"({m.package or 'unknown'}), so it's claiming "
               "a namespace that isn't its own."),
            f"permission-tree name={name}",
            "Declare permissions statically with <permission> "
            "signature protection; drop the tree if nothing "
            "adds permissions at runtime.",
        ))

    # AH167: SDK window that can't be right. maxSdkVersion
    # below minSdkVersion installs on no device at all;
    # targetSdkVersion below minSdkVersion means the app
    # claims legacy behaviour for Android versions it can't
    # even install on — usually a merge/flavour mistake that
    # also keeps old platform behaviours switched on. Equal
    # values are a deliberate pin and stay quiet. (A missing
    # targetSdk defaults to minSdk in the parser, so only an
    # explicitly lower one lands here.)
    sdk_problems = []
    if m.min_sdk is not None and m.max_sdk is not None \
            and m.max_sdk < m.min_sdk:
        sdk_problems.append(
            f"maxSdkVersion {m.max_sdk} < minSdkVersion "
            f"{m.min_sdk} (installs nowhere)")
    if m.min_sdk is not None and m.target_sdk is not None \
            and m.target_sdk < m.min_sdk:
        sdk_problems.append(
            f"targetSdkVersion {m.target_sdk} < minSdkVersion "
            f"{m.min_sdk} (legacy behaviour claimed for "
            "versions it can't install on)")
    if sdk_problems:
        findings.append(_f(
            "AH167", "medium",
            "SDK version window is impossible",
            "uses-sdk declares " + "; ".join(sdk_problems)
            + ". That's a manifest-merge or flavour mistake, "
            "not a support policy — and the targetSdk half "
            "keeps legacy platform behaviours alive.",
            "uses-sdk " + "; ".join(sdk_problems),
            "Fix the uses-sdk values: min <= target, and "
            "maxSdkVersion at or above minSdkVersion (or drop "
            "maxSdkVersion, it usually only causes harm).",
        ))

    # ---- visibility / capture surface (AH188-AH191) -------------------
    # AH188: forceQueryable opts out of Android 11 package
    # visibility for everyone: any app can discover this package
    # (and probe its version) without declaring <queries>.
    # Application-level is the whole package, medium; a single
    # component is low. Default/absent/false is the normal shape.
    if app_enabled:
        fq_where = []
        if as_bool(app.get("forceQueryable")):
            fq_where.append("application")
        for comp in m.components:
            if as_bool(comp.attrs.get("enabled")) is False:
                continue
            if as_bool(comp.attrs.get("forceQueryable")):
                fq_where.append(f"{comp.kind} {comp.name}")
        if fq_where:
            findings.append(_f(
                "AH188",
                "medium" if "application" in fq_where else "low",
                "Package force-queryable by every app",
                "android:forceQueryable=true on "
                + ", ".join(fq_where[:4])
                + ": this package opts out of Android 11 package "
                "visibility, so any installed app can discover it "
                "and read its version without declaring <queries>. "
                "That is a fingerprinting gift (banking/security "
                "apps are the usual target) unless interop really "
                "needs strangers to find you.",
                "forceQueryable=true on " + ", ".join(fq_where[:4]),
                "Drop forceQueryable; let partners declare "
                "<queries> for you instead.",
            ))

    # AH189: allowAudioPlaybackCapture=true. Explicit opt-in
    # only: unset already allows capture at targetSdk 29+ for
    # MEDIA/GAME/UNKNOWN usage, so absent is not graded (that
    # would fire on every modern app). Capture still needs
    # RECORD_AUDIO + a MediaProjection prompt on the capturing
    # side, and voice-communication usage is never capturable,
    # so this is low, not a wiretap claim.
    if app_enabled and as_bool(
            app.get("allowAudioPlaybackCapture")):
        findings.append(_f(
            "AH189", "low",
            "Audio playback capture explicitly allowed",
            "android:allowAudioPlaybackCapture=true lets other "
            "apps capture this app's media/game/unknown-usage "
            "audio via AudioPlaybackCapture (they still need "
            "RECORD_AUDIO and a MediaProjection consent prompt; "
            "voice-call usage is never capturable). Fine for "
            "games/music that want clipping; a media app "
            "playing sensitive content should say false.",
            "application/@allowAudioPlaybackCapture=true",
            "Set android:allowAudioPlaybackCapture=false, or "
            "scope it per-player with setAllowedCapturePolicy.",
        ))

    # AH190: broad <queries> intent. Naming a package/provider
    # is scoped visibility and stays quiet. MAIN+LAUNCHER makes
    # every launchable app visible (launcher shape, medium);
    # browsable http/https with no host makes every browser/
    # handler visible (low -- a host-scoped query is the
    # Custom-Tabs shape and stays quiet). Custom actions quiet.
    if app_enabled:
        broad = []
        for entry in m.queries_intents:
            actions = set(entry.get("actions") or [])
            categories = set(entry.get("categories") or [])
            schemes = set(entry.get("schemes") or [])
            hosts = entry.get("hosts") or []
            if _MAIN in actions and _LAUNCHER in categories:
                broad.append(("medium",
                              "MAIN+LAUNCHER (every launchable "
                              "app visible)"))
            elif _VIEW in actions and _BROWSABLE in categories \
                    and schemes & {"http", "https"} and not hosts:
                broad.append(("low",
                              "VIEW+BROWSABLE http/https with "
                              "no host (every handler visible)"))
        if broad:
            severity = "medium" if any(
                sev == "medium" for sev, _ in broad) else "low"
            shapes = sorted({shape for _sev, shape in broad})
            findings.append(_f(
                "AH190", severity,
                "Broad <queries> intent visibility",
                "<queries> declares " + "; ".join(shapes)
                + ". Package visibility is supposed to be "
                "need-to-know; a signature this broad enumerates "
                "what else is installed (banking apps included) "
                "without QUERY_ALL_PACKAGES ever showing up. "
                "Launchers/browsers have a reason; most apps "
                "should name the package they integrate with.",
                "queries intent: " + "; ".join(shapes),
                "Scope <queries> to named packages, provider "
                "authorities, or a host-specific intent.",
            ))

    # AH191: exported provider with multiprocess=true. The
    # provider instance can be created inside each client
    # process instead of only the owner's, so provider code
    # runs in a process the caller controls -- process-local
    # checks, caches and identity assumptions stop meaning
    # much. Non-exported multiprocess is the own-processes
    # shape and stays quiet; disabled too.
    if app_enabled:
        for comp in m.components:
            if comp.kind != "provider" \
                    or as_bool(comp.attrs.get("enabled")) is False:
                continue
            if not as_bool(comp.attrs.get("multiprocess")):
                continue
            if not _effectively_exported(comp):
                continue
            findings.append(_f(
                "AH191", "medium",
                f"Exported multiprocess provider: {comp.name}",
                f"{comp.name} is exported with "
                "android:multiprocess=true, so an instance can "
                "be created inside each client process. "
                "Provider code then runs in a process the "
                "caller controls: don't trust process-local "
                "state or identity checks in it, and expect "
                "per-process copies of whatever it caches.",
                f"provider {comp.name} multiprocess=true "
                f"authorities={comp.attrs.get('authorities', '')}",
                "Drop multiprocess (one instance in your own "
                "process), or set android:exported=false.",
            ))

    # ---- odds and ends -------------------------------------------------------
    if not m.package:
        findings.append(_f(
            "AH040", "info", "No package name in manifest",
            "The manifest declares no package attribute (normal for split "
            "APKs, odd otherwise).",
        ))
    if "android.hardware.telephony" in m.features and "android.permission.SEND_SMS" in perms:
        findings.append(_f(
            "AH041", "info", "Telephony + SEND_SMS",
            "The app declares telephony hardware and can send SMS; confirm "
            "that's a feature, not a premium-SMS surprise.",
        ))
    return findings
