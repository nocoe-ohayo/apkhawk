"""DEX API-reference scanning (AH090-AH099, AH119, AH124-AH125,
AH131-AH134, AH144-AH147, AH152-AH155, AH168-AH171,
AH192-AH195, AH200-AH207).

This parses the dex id tables — string_ids, type_ids, field_ids,
method_ids, plus class_defs for implemented interfaces — and matches
*references* against a small list of dangerous APIs. It is not a
decompiler and it does not follow calls: a method_id says "this dex
refers to Runtime.exec", not "this code path runs it". That is still
a much stronger signal than grepping strings, because the match is on
the exact owner class + method name the linker would resolve. A plain
string that happens to say "exec", or an app class that happens to be
named Runtime, does not fire. Reflection, native code and packed dex
stay invisible, same as everywhere else in apkhawk.

Severity is calibrated for "referenced, maybe by a library, maybe
dead code": most of these are medium/low on purpose. The exceptions
(SslErrorHandler.proceed, ALLOW_ALL_HOSTNAME_VERIFIER) have basically
no innocent use, so they are high.
"""

from __future__ import annotations

import struct
import zlib
from array import array
from dataclasses import dataclass, field

from .models import Finding

_HEADER_SIZE = 112
# A descriptor / method name longer than this is not one of ours;
# capping the scan keeps a corrupt string table from turning into
# a long walk to the next NUL.
_MAX_STRING_SCAN = 8192
# Algorithm strings ("AES/ECB/PKCS5Padding") are short. Only strings
# this short get compared against the weak-crypto watchlist.
_MAX_ALGO_STRING = 48
# Descriptors/names we match are far shorter than this; a longer
# string is never a rule hit, so don't copy it out of the blob.
_MAX_NAME_CHARS = 1024
# Total decoded descriptor/name chars per dex. String ids can all
# point at overlapping suffixes of one long string, so per-string
# caps alone still allow a small file to decode to gigabytes.
_MAX_DECODED_CHARS = 32_000_000
# Id-table caps. Bounds-checking against file size is not enough:
# a 64MiB entry can declare 8M method ids and the Python set of
# tuples for them is several hundred MB. Real dex files are orders
# of magnitude below these (invoke indices are u16, after all).
_MAX_STRING_IDS = 2_000_000
_MAX_TYPE_IDS = 1_000_000
_MAX_FIELD_IDS = 1_000_000
_MAX_METHOD_IDS = 1_000_000
_MAX_CLASS_DEFS = 200_000
# Interfaces per class. The file-size bound alone was a blowup:
# every class_def can point at the same interface list, so a
# 900KB dex with 2000 classes sharing one 400k-entry list made
# the parser walk 800M entries. Real classes implement dozens
# of interfaces at most; lists are also cached by offset below.
_MAX_INTERFACES = 1024
_NO_INDEX = 0xFFFFFFFF
_ACC_INTERFACE = 0x200

# Only method/field refs with these names can ever fire a rule, so
# only those are retained (counts keep the totals). Retaining every
# ref was the memory blowup above; owner resolution happens in
# dex_findings, where the class hierarchy from every dex is known.
_RELEVANT_METHOD_NAMES = {
    "exec", "start", "<init>", "loadDex", "addJavascriptInterface",
    "setJavaScriptEnabled", "setAllowUniversalAccessFromFileURLs",
    "setAllowFileAccessFromFileURLs", "getInstance", "proceed",
    "getDeviceId", "getImei", "getMeid", "getSubscriberId",
    "getSimSerialNumber", "getLine1Number", "getSerial",
    "getMacAddress", "getAddress", "readObject",
    "load", "setAllowFileAccess",
    "getIccId", "getVoiceMailNumber",
    # AH097 WebView deep / AH098 storage / AH099 SMS / AH119 PI
    "setWebContentsDebuggingEnabled", "setSavePassword",
    "setSaveFormData", "setMixedContentMode",
    "setAcceptThirdPartyCookies",
    "getExternalStorageDirectory", "getExternalStoragePublicDirectory",
    "sendTextMessage", "sendMultipartTextMessage", "sendDataMessage",
    "getActivity", "getActivities", "getService", "getBroadcast",
    "getForegroundService",
    # AH124 device admin / AH125 package installer. "commit" is a
    # common name (SharedPreferences.Editor.commit in every app);
    # retaining the (owner, name) tuple is cheap, owner decides.
    "wipeData", "resetPassword", "lockNow", "setCameraDisabled",
    "commit", "installPackage",
    # AH131 clipboard / AH132 screen capture / AH134 usage+notif.
    # "getText"/"query" are everywhere; owner decides, as usual.
    "getPrimaryClip", "getText", "setPrimaryClip", "setText",
    "createScreenCaptureIntent", "createVirtualDisplay",
    "takeScreenshot",
    "queryUsageStats", "queryEvents", "queryAndAggregateUsageStats",
    "getActiveNotifications",
    # AH133 pairing: ContentResolver verbs next to a sensitive
    # content:// string in the same dex.
    "query", "insert", "update", "delete",
    # AH144-AH147 location / accessibility injection / overlay
    # window / account credentials. "addView" and "performAction"
    # are everywhere; owner decides, as usual.
    "requestLocationUpdates", "requestSingleUpdate",
    "getLastKnownLocation", "getLastLocation", "getCurrentLocation",
    "performGlobalAction", "dispatchGesture", "performAction",
    "addView",
    "getPassword", "peekAuthToken", "getAuthToken",
    "getAccounts", "getAccountsByType",
    "getAccountsByTypeAndFeatures",
    # AH152-AH155 tracking ids / capture / package enumeration /
    # wifi+bluetooth scan. "start" is already retained for
    # ProcessBuilder; owner decides which start it is.
    "getAdvertisingIdInfo", "getAppSetIdInfo",
    "getPropertyByteArray",
    "startRecording", "setAudioSource", "openCamera", "open",
    "getInstalledPackages", "getInstalledApplications",
    "queryIntentActivities", "queryIntentServices",
    "getScanResults", "getConnectionInfo", "getBSSID",
    "startScan", "startDiscovery",
    # AH168-AH171 reflection access bypass / vpn establish /
    # keyguard dismiss / key export. "prepare" and "getEncoded"
    # are common names; owner decides, as usual.
    "setAccessible", "getDeclaredField", "getDeclaredMethod",
    "getDeclaredConstructor", "establish", "prepare",
    "requestDismissKeyguard", "disableKeyguard", "getEncoded",
    # AH193 accessibility screen reading / AH194 package
    # hide+disable / AH195 uri-permission granting.
    "getRootInActiveWindow", "findAccessibilityNodeInfosByText",
    "findAccessibilityNodeInfosByViewId",
    "setComponentEnabledSetting", "setApplicationEnabledSetting",
    "deletePackage", "grantUriPermission",
    # AH200-AH203 predictable random / zip extraction / webview
    # intent-url / call-state recording. "copy"/"write"/"listen"/
    # "getData" are everywhere; owner decides, as usual.
    "setSeed", "getNextEntry", "getNextJarEntry", "getInputStream",
    "copy", "write", "newOutputStream",
    "loadUrl", "loadDataWithBaseURL",
    "getStringExtra", "getData", "getDataString", "getIntent",
    "listen", "registerTelephonyCallback", "onCallStateChanged",
    # AH204-AH207 intent forwarding / plaintext prefs / download
    # manager / biometric without crypto. "create"/"authenticate"/
    # "putString" are common names; owner decides, as usual.
    "getParcelableExtra", "getSerializableExtra",
    "startActivity", "startActivityForResult", "startService",
    "startForegroundService", "sendBroadcast",
    "putString", "create", "enqueue",
    "addRequestHeader", "setDestinationInExternalPublicDir",
    "authenticate",
}
_RELEVANT_FIELD_NAMES = {
    "ALLOW_ALL_HOSTNAME_VERIFIER",
    "MIXED_CONTENT_ALWAYS_ALLOW",
    "MODE_WORLD_READABLE", "MODE_WORLD_WRITEABLE",
    "FLAG_MUTABLE",
    # AH146 overlay window types (WindowManager.LayoutParams).
    "TYPE_APPLICATION_OVERLAY", "TYPE_SYSTEM_ALERT", "TYPE_PHONE",
    # AH152 Settings.Secure.ANDROID_ID constant.
    "ANDROID_ID",
    # AH195 write-grant flag pairing with grantUriPermission.
    "FLAG_GRANT_WRITE_URI_PERMISSION",
}


class DexError(ValueError):
    """The blob claims to be a dex but its tables don't parse."""


@dataclass
class DexRefs:
    # Rule-relevant refs only (see _RELEVANT_METHOD_NAMES); the
    # *_count fields keep the real table sizes for metadata.
    methods: set[tuple[str, str]] = field(default_factory=set)   # (owner, name)
    fields: set[tuple[str, str]] = field(default_factory=set)    # (owner, name)
    types: set[str] = field(default_factory=set)                 # interesting descriptors
    # descriptor -> direct interfaces (defined classes/interfaces)
    implements: dict[str, set[str]] = field(default_factory=dict)
    # descriptor -> superclass descriptor (defined classes only).
    # This is what lets a method ref owned by an app subclass of
    # WebView/DexClassLoader/ObjectInputStream resolve to the
    # dangerous API it actually invokes.
    supers: dict[str, str] = field(default_factory=dict)
    interface_classes: set[str] = field(default_factory=set)
    # short strings that matched the weak-crypto watchlist, verbatim
    algo_strings: set[str] = field(default_factory=set)
    # sensitive content:// authorities seen as string constants
    # (AH133), normalized to scheme+authority — the path can
    # carry ids and isn't evidence anyone needs.
    content_uris: set[str] = field(default_factory=set)
    # exact su/root command strings (AH192), verbatim short forms
    root_strings: set[str] = field(default_factory=set)
    string_count: int = 0
    type_count: int = 0
    field_count: int = 0
    method_count: int = 0
    checksum_ok: bool = True


def _uleb128(blob: bytes, off: int) -> tuple[int, int]:
    """(value, next_off). Raises DexError on truncation/overflow."""
    result = 0
    shift = 0
    for _ in range(5):
        if off >= len(blob):
            raise DexError("truncated uleb128")
        byte = blob[off]
        off += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, off
        shift += 7
    raise DexError("uleb128 too long")


def _section(blob: bytes, size: int, off: int, item: int, what: str) -> int:
    """Validate an id-table section, return its offset."""
    if size == 0:
        return off
    if off == 0 or off > len(blob) or size > (len(blob) - off) // item:
        raise DexError(f"{what} table out of bounds "
                       f"(size={size}, off={off}, file={len(blob)})")
    return off


def parse_dex(blob: bytes) -> DexRefs:
    """Parse the id tables of one dex file. Raises DexError if the
    header/tables are structurally broken; callers decide whether
    that is a finding. Only strings actually referenced by a type /
    field / method id (plus short watchlist candidates) are decoded,
    so a 100k-string dex stays cheap."""
    if len(blob) < _HEADER_SIZE:
        raise DexError(f"too small for a dex header ({len(blob)} bytes)")
    magic = blob[:8]
    if not (magic[:4] == b"dex\n" and magic[7] == 0
            and magic[4:7].isdigit()):
        raise DexError("not a dex file (bad magic)")
    (file_size, header_size, endian,
     _link_size, _link_off, _map_off,
     string_ids_size, string_ids_off,
     type_ids_size, type_ids_off,
     _proto_size, _proto_off,
     field_ids_size, field_ids_off,
     method_ids_size, method_ids_off,
     class_defs_size, class_defs_off,
     _data_size, _data_off) = struct.unpack_from("<20I", blob, 32)
    if header_size < _HEADER_SIZE:
        raise DexError(f"bad header_size {header_size}")
    if endian != 0x12345678:
        # Big-endian dex exists on paper; in the wild it's a corrupt
        # or crafted file. Say so instead of misparsing it.
        raise DexError(f"unsupported endian tag {endian:#x}")
    if file_size > len(blob):
        raise DexError(f"truncated dex (header says {file_size} bytes, "
                       f"entry has {len(blob)})")
    if file_size < _HEADER_SIZE:
        raise DexError(f"bad file_size {file_size}")
    # Tables live inside the declared file_size. Bytes past it are
    # appended junk Android never reads; scanning them fabricated
    # refs (and hid real ones behind a second set of tables).
    blob = blob[:file_size]
    for what, size, cap in (
            ("string_ids", string_ids_size, _MAX_STRING_IDS),
            ("type_ids", type_ids_size, _MAX_TYPE_IDS),
            ("field_ids", field_ids_size, _MAX_FIELD_IDS),
            ("method_ids", method_ids_size, _MAX_METHOD_IDS),
            ("class_defs", class_defs_size, _MAX_CLASS_DEFS)):
        if size > cap:
            raise DexError(f"{what} table implausibly large ({size})")

    string_ids_off = _section(blob, string_ids_size, string_ids_off, 4,
                              "string_ids")
    type_ids_off = _section(blob, type_ids_size, type_ids_off, 4, "type_ids")
    field_ids_off = _section(blob, field_ids_size, field_ids_off, 8,
                             "field_ids")
    method_ids_off = _section(blob, method_ids_size, method_ids_off, 8,
                              "method_ids")
    class_defs_off = _section(blob, class_defs_size, class_defs_off, 32,
                              "class_defs")

    if string_ids_size and array("I").itemsize == 4:
        string_offsets = array(
            "I", blob[string_ids_off:string_ids_off + 4 * string_ids_size])
    elif string_ids_size:
        string_offsets = struct.unpack_from(
            f"<{string_ids_size}I", blob, string_ids_off)
    else:
        string_offsets = ()

    # Cache by offset, not index: 50k string ids pointing at the
    # same 8k string used to decode (and retain) 50k copies.
    cache: dict[int, str] = {}
    decoded = [0]

    def string_at(idx: int) -> str:
        if idx >= len(string_offsets):
            raise DexError(f"string index {idx} out of range")
        off = string_offsets[idx]
        if off in cache:
            return cache[off]
        if off >= len(blob):
            raise DexError(f"string offset {off} out of bounds")
        _utf16_len, pos = _uleb128(blob, off)
        # Don't trust the length prefix to decide whether to look:
        # an inflated utf16_len in front of a short "exec" used to
        # make the name invisible. The NUL-terminated bytes are
        # what we compare, capped as before.
        end = blob.find(b"\x00", pos, pos + _MAX_STRING_SCAN)
        if end == -1:
            text = ""
        else:
            # MUTF-8: plain utf-8 decoding with replacement is
            # fine for the ASCII descriptors/names we compare.
            text = blob[pos:end].decode("utf-8", errors="replace")
        decoded[0] += len(text)
        if decoded[0] > _MAX_DECODED_CHARS:
            raise DexError("dex strings decode to too much text")
        if len(text) > _MAX_NAME_CHARS:
            text = ""   # never a descriptor/name we match on
        cache[off] = text
        return text

    refs = DexRefs(
        string_count=string_ids_size, type_count=type_ids_size,
        field_count=field_ids_size, method_count=method_ids_size,
        # ART rejects a dex whose Adler-32 doesn't match; a mismatch
        # means tampered/packed/hand-built, worth an info finding
        # even though the tables still parse.
        checksum_ok=zlib.adler32(blob[12:]) & 0xFFFFFFFF
        == struct.unpack_from("<I", blob, 8)[0])

    type_descriptors: list[str] = []
    for i in range(type_ids_size):
        (descriptor_idx,) = struct.unpack_from(
            "<I", blob, type_ids_off + 4 * i)
        descriptor = string_at(descriptor_idx)
        type_descriptors.append(descriptor)
        if descriptor.endswith("/NoopHostnameVerifier;") or descriptor in (
                "Ljavax/net/ssl/X509TrustManager;",
                "Ljavax/net/ssl/HostnameVerifier;"):
            refs.types.add(descriptor)

    def type_at(idx: int) -> str:
        if idx >= len(type_descriptors):
            raise DexError(f"type index {idx} out of range")
        return type_descriptors[idx]

    for i in range(field_ids_size):
        class_idx, _type_idx, name_idx = struct.unpack_from(
            "<HHI", blob, field_ids_off + 8 * i)
        name = string_at(name_idx)
        if name in _RELEVANT_FIELD_NAMES:
            refs.fields.add((type_at(class_idx), name))

    for i in range(method_ids_size):
        class_idx, _proto_idx, name_idx = struct.unpack_from(
            "<HHI", blob, method_ids_off + 8 * i)
        name = string_at(name_idx)
        if name in _RELEVANT_METHOD_NAMES:
            refs.methods.add((type_at(class_idx), name))

    # Defined classes: superclass + direct interfaces. This is how
    # a custom TrustManager is spotted precisely (the type alone
    # shows up in any OkHttp app's proto table, but a class in *this*
    # dex implementing X509TrustManager is a deliberate act), and
    # how subclass-owned method refs resolve to their real API.
    iface_cache: dict[int, set[str]] = {}
    for i in range(class_defs_size):
        (class_idx, access, super_idx, interfaces_off) = \
            struct.unpack_from("<IIII", blob, class_defs_off + 32 * i)
        cls = type_at(class_idx)
        if not cls:
            continue
        if access & _ACC_INTERFACE:
            refs.interface_classes.add(cls)
        if super_idx != _NO_INDEX:
            superclass = type_at(super_idx)
            if superclass:
                refs.supers.setdefault(cls, superclass)
        if not interfaces_off:
            continue
        if interfaces_off in iface_cache:
            ifaces = iface_cache[interfaces_off]
        else:
            if interfaces_off + 4 > len(blob):
                raise DexError("interfaces list out of bounds")
            (count,) = struct.unpack_from("<I", blob, interfaces_off)
            if count > _MAX_INTERFACES or \
                    count > (len(blob) - interfaces_off - 4) // 2:
                raise DexError("interfaces list out of bounds")
            ifaces = {type_at(struct.unpack_from(
                "<H", blob, interfaces_off + 4 + 2 * j)[0])
                for j in range(count)}
            ifaces.discard("")
            iface_cache[interfaces_off] = ifaces
        if ifaces:
            refs.implements.setdefault(cls, set()).update(ifaces)

    # Weak-crypto watchlist, only when a getInstance ref exists to
    # pair with (scanning every string in every dex was pure cost
    # for apps with no crypto calls). Compare raw bytes of short
    # strings; the utf16 length prefix skips long ones cheaply.
    if any(name == "getInstance" for _owner, name in refs.methods):
        for off in string_offsets:
            # Skip, don't raise, on a bad offset -- same deal as the
            # content-URI scan below. One unreferenced string id
            # pointing past EOF used to kill the whole dex (every
            # API finding lost, AH080 medium) but only when a
            # getInstance ref happened to be present.
            if off >= len(blob):
                continue
            # Length prefix not trusted here either (see string_at):
            # an inflated prefix in front of "DES" hid the string.
            try:
                _utf16_len, pos = _uleb128(blob, off)
            except DexError:
                continue
            end = blob.find(b"\x00", pos, pos + _MAX_ALGO_STRING + 1)
            if end == -1:
                continue
            raw = blob[pos:end]
            if _is_weak_algo_string(raw):
                refs.algo_strings.add(raw.decode("ascii", errors="replace"))

    # Sensitive content-provider URIs as string constants (AH133).
    # Raw prefix check per string id, no decode unless it matches;
    # a bad offset in an unreferenced string id must not turn a
    # parseable dex into an error, so this scan skips instead of
    # raising (the id tables above already validated what they
    # actually reference).
    for off in string_offsets:
        if off >= len(blob):
            continue
        try:
            _utf16_len, pos = _uleb128(blob, off)
        except DexError:
            continue
        # AH192: exact su shapes only. "su" as a substring of
        # some longer word/string is not root; a whole string
        # constant that is a su path or "su -c ..." command is.
        end = blob.find(b"\x00", pos, pos + 96)
        if end != -1:
            raw = blob[pos:end]
            if raw in _ROOT_STRINGS or raw.startswith(
                    (b"su -c ", b"/system/bin/su -c ",
                     b"/system/xbin/su -c ")):
                refs.root_strings.add(
                    raw.decode("ascii", errors="replace"))
        if blob[pos:pos + 10] != b"content://":
            continue
        end = blob.find(b"\x00", pos, pos + 160)
        if end == -1:
            continue
        uri = blob[pos:end].decode("utf-8", errors="replace")
        authority = uri[len("content://"):].split("/", 1)[0] \
            .split("?", 1)[0].lower()
        if authority in _SENSITIVE_AUTHORITIES:
            refs.content_uris.add("content://" + authority)
    return refs


# Content-provider authorities whose rows are other people's
# private data: SMS/MMS, call log, contacts, calendar, browser
# history, system settings. content://media is deliberately not
# here — gallery access is a normal feature with its own
# permission story. AH133.
_ROOT_STRINGS = {
    b"su", b"/system/bin/su", b"/system/xbin/su", b"/sbin/su",
    b"/data/local/su", b"/data/local/bin/su", b"su -c",
    b"/system/bin/su -c", b"/system/xbin/su -c",
}

_SENSITIVE_AUTHORITIES = {
    "sms", "mms", "mms-sms", "call_log",
    "com.android.contacts", "contacts",
    "com.android.calendar", "calendar",
    "browser", "com.android.browser",
    "settings", "com.android.providers.telephony",
}

# ---- weak-crypto string watchlist ----------------------------------------
# Exact transformation/algorithm names. "RSA/ECB/PKCS1Padding" is the
# standard RSA naming and must NOT fire — ECB only counts for
# symmetric ciphers. Bare "AES"/"DES" count because Cipher.getInstance
# ("AES") defaults to ECB on Android; the finding text owns up to the
# fact that co-occurrence in one dex is not a call site.
_CIPHER_WEAK = {
    b"DES", b"DESEDE", b"3DES", b"RC4", b"ARCFOUR", b"RC2",
    b"AES",  # bare AES -> ECB default
}
_CIPHER_WEAK_PREFIXES = (b"DES/", b"DESEDE/", b"RC4/", b"ARCFOUR/",
                         b"BLOWFISH/", b"RC2/")
# "SHA" is the JCA alias for SHA-1; MD2 is still in the provider list.
_DIGEST_WEAK = {b"MD5", b"MD2", b"SHA1", b"SHA-1", b"SHA"}
_MAC_WEAK = {b"HMACMD5", b"HMACSHA1", b"HMAC-SHA1", b"HMAC-MD5"}

_CIPHER_OWNER = "Ljavax/crypto/Cipher;"
_DIGEST_OWNER = "Ljava/security/MessageDigest;"
_MAC_OWNER = "Ljavax/crypto/Mac;"
_KDF_OWNER = "Ljavax/crypto/SecretKeyFactory;"
_KEYGEN_OWNER = "Ljavax/crypto/KeyGenerator;"


def _weak_algo_owners(raw: bytes) -> set[str]:
    """getInstance owners that make this string a weak-crypto hit.

    Pairing matters: KeyGenerator.getInstance("AES") is fine,
    Cipher.getInstance("AES") defaults to ECB; "DES" is weak from
    either Cipher or KeyGenerator; HmacMD5 only means anything
    next to Mac, PBEWithMD5AndDES only next to SecretKeyFactory.
    The old cipher/digest split missed Mac/KDF entirely."""
    upper = raw.upper()
    owners: set[str] = set()
    if upper == b"SHA1PRNG":
        # AH200, not AH093: the owner is SecureRandom, and the
        # AH093 pairing only intersects its own owner labels, so
        # this string rides the same scan without double-firing.
        owners.add("Ljava/security/SecureRandom;")
    if upper in _DIGEST_WEAK:
        owners.add(_DIGEST_OWNER)
    if upper in _MAC_WEAK:
        owners.add(_MAC_OWNER)
    if upper.startswith(b"PBEWITH") and (
            b"MD5" in upper or b"SHA1" in upper):
        # PBEWithMD5AndDES, PBEWithSHA1AndRC2_128, ... PBKDF2With*
        # doesn't start with PBEWITH and stays out on purpose.
        owners.add(_KDF_OWNER)
    if upper in _CIPHER_WEAK or upper == b"BLOWFISH" \
            or upper.startswith(_CIPHER_WEAK_PREFIXES) \
            or (upper.startswith(b"AES/") and b"/ECB" in upper):
        owners.add(_CIPHER_OWNER)
        if upper in (b"DES", b"DESEDE", b"3DES", b"RC4", b"ARCFOUR",
                     b"RC2"):
            owners.add(_KEYGEN_OWNER)
    return owners


def _is_weak_algo_string(raw: bytes) -> bool:
    return bool(_weak_algo_owners(raw))


# ---- rules ----------------------------------------------------------------

def _pretty(owner: str, name: str) -> str:
    """Ljava/lang/Runtime; + exec -> java.lang.Runtime.exec"""
    cls = owner[1:-1].replace("/", ".") if owner.startswith("L") \
        and owner.endswith(";") else owner
    return f"{cls}.{name}"


class _Hits:
    """API hits for one rule, remembering which dex files they were
    seen in so the evidence can name them."""

    def __init__(self):
        self.apis: dict[str, set[str]] = {}   # pretty api -> dex files

    def add(self, api: str, where: str) -> None:
        self.apis.setdefault(api, set()).add(where)

    def __bool__(self) -> bool:
        return bool(self.apis)

    def evidence(self) -> str:
        parts = []
        for api in sorted(self.apis):
            files = ", ".join(sorted(self.apis[api])[:3])
            parts.append(f"{api} ({files})")
        return "; ".join(parts[:6]) + \
            (f"; +{len(parts) - 6} more" if len(parts) > 6 else "")


# (owner, name) -> severity contribution. One finding per rule, at
# the highest severity any of its APIs earned, so a library that
# references five exec-ish things costs one medium, not five.
_EXEC_APIS = {
    ("Ljava/lang/Runtime;", "exec"): "medium",
    ("Ljava/lang/ProcessBuilder;", "start"): "medium",
    ("Ljava/lang/ProcessBuilder;", "<init>"): "low",
}
_DYNLOAD_APIS = {
    ("Ldalvik/system/DexClassLoader;", "<init>"): "medium",
    ("Ldalvik/system/InMemoryDexClassLoader;", "<init>"): "medium",
    ("Ldalvik/system/DexFile;", "loadDex"): "medium",
    ("Ldalvik/system/DexFile;", "<init>"): "medium",
    # A custom classloader's super(...) call lands here, not on
    # DexClassLoader — that shape was invisible before.
    ("Ldalvik/system/BaseDexClassLoader;", "<init>"): "medium",
    # PathClassLoader is what plugin frameworks use, but also shows
    # up in perfectly ordinary library loading. Low on its own.
    ("Ldalvik/system/PathClassLoader;", "<init>"): "low",
    # Loading a native lib by absolute path is dynamic code too.
    # (loadLibrary by name is in every app that ships a .so, so
    # that one stays out — it would just be noise.)
    ("Ljava/lang/System;", "load"): "low",
    ("Ljava/lang/Runtime;", "load"): "low",
}
_DEVICE_ID_APIS = {
    ("Landroid/telephony/TelephonyManager;", "getDeviceId"): "medium",
    ("Landroid/telephony/TelephonyManager;", "getImei"): "medium",
    ("Landroid/telephony/TelephonyManager;", "getMeid"): "medium",
    ("Landroid/telephony/TelephonyManager;", "getSubscriberId"): "medium",
    ("Landroid/telephony/TelephonyManager;", "getSimSerialNumber"): "medium",
    ("Landroid/telephony/TelephonyManager;", "getLine1Number"): "medium",
    ("Landroid/telephony/TelephonyManager;", "getVoiceMailNumber"): "medium",
    ("Landroid/telephony/SubscriptionInfo;", "getIccId"): "medium",
    ("Landroid/os/Build;", "getSerial"): "medium",
    ("Landroid/net/wifi/WifiInfo;", "getMacAddress"): "low",
    ("Landroid/bluetooth/BluetoothAdapter;", "getAddress"): "low",
}
_DESERIALIZE_APIS = {
    ("Ljava/io/ObjectInputStream;", "readObject"): "medium",
    ("Ljava/beans/XMLDecoder;", "readObject"): "medium",
}
_SMS_APIS = {
    ("Landroid/telephony/SmsManager;", "sendTextMessage"): "medium",
    ("Landroid/telephony/SmsManager;", "sendMultipartTextMessage"): "medium",
    ("Landroid/telephony/SmsManager;", "sendDataMessage"): "medium",
    # pre-Android-4.4 spelling, still resolves on old devices
    ("Landroid/telephony/gsm/SmsManager;", "sendTextMessage"): "medium",
    ("Landroid/telephony/gsm/SmsManager;",
     "sendMultipartTextMessage"): "medium",
    ("Landroid/telephony/gsm/SmsManager;", "sendDataMessage"): "medium",
}
# Device-admin actions. isAdminActive and friends are reads and
# stay out; these change the device. wipe/reset are the ones that
# ruin someone's day, lock/camera are policy enforcement.
_DEVICE_ADMIN_APIS = {
    ("Landroid/app/admin/DevicePolicyManager;", "wipeData"): "medium",
    ("Landroid/app/admin/DevicePolicyManager;",
     "resetPassword"): "medium",
    ("Landroid/app/admin/DevicePolicyManager;", "lockNow"): "low",
    ("Landroid/app/admin/DevicePolicyManager;",
     "setCameraDisabled"): "low",
}
# Actually installing a package, as opposed to asking nicely with
# REQUEST_INSTALL_PACKAGES (AH020). Session.commit is the modern
# PackageInstaller path; installPackage is the deprecated
# signature-level one that only works for privileged builds.
# createSession/abandon alone are setup/cleanup, not graded.
_INSTALL_APIS = {
    ("Landroid/content/pm/PackageInstaller$Session;",
     "commit"): "medium",
    ("Landroid/content/pm/PackageManager;",
     "installPackage"): "medium",
}


# Clipboard. Reading is the steal (passwords, OTPs, wallet
# addresses people copied); writing is the swap (replace a copied
# crypto address with the attacker's). Android 10+ restricts
# background reads, foreground reads still work fine.
_CLIPBOARD_APIS = {
    ("Landroid/content/ClipboardManager;", "getPrimaryClip"): "medium",
    ("Landroid/content/ClipboardManager;", "getText"): "medium",
    ("Landroid/text/ClipboardManager;", "getText"): "medium",
    ("Landroid/content/ClipboardManager;", "setPrimaryClip"): "low",
    ("Landroid/content/ClipboardManager;", "setText"): "low",
    ("Landroid/text/ClipboardManager;", "setText"): "low",
}
# Screen capture. createScreenCaptureIntent is just asking;
# MediaProjection.createVirtualDisplay is the capture running.
# DisplayManager.createVirtualDisplay is casting/virtual-display
# plumbing and deliberately not here. AccessibilityService.
# takeScreenshot needs an enabled accessibility service (AH020
# grades the declaration; this is the code actually grabbing).
_SCREEN_CAPTURE_APIS = {
    ("Landroid/media/projection/MediaProjectionManager;",
     "createScreenCaptureIntent"): "low",
    ("Landroid/media/projection/MediaProjection;",
     "createVirtualDisplay"): "medium",
    ("Landroid/accessibilityservice/AccessibilityService;",
     "takeScreenshot"): "medium",
}
# App-usage + notification-content reading. PACKAGE_USAGE_STATS
# (AH020) and the notification-listener declaration say the app
# may; these refs say the code does. Which apps the user runs
# and what their notifications say is profiling-grade data.
_SURVEILLANCE_APIS = {
    ("Landroid/app/usage/UsageStatsManager;",
     "queryUsageStats"): "medium",
    ("Landroid/app/usage/UsageStatsManager;",
     "queryEvents"): "medium",
    ("Landroid/app/usage/UsageStatsManager;",
     "queryAndAggregateUsageStats"): "medium",
    ("Landroid/service/notification/NotificationListenerService;",
     "getActiveNotifications"): "medium",
}

# Location. Subscribing to updates is the tracking shape
# (medium); a one-shot last-known/current fix is low — weather
# widgets do that. The runtime permission still gates both, and
# getProviders/removeUpdates-style plumbing stays out.
_LOCATION_APIS = {
    ("Landroid/location/LocationManager;",
     "requestLocationUpdates"): "medium",
    ("Landroid/location/LocationManager;",
     "requestSingleUpdate"): "medium",
    ("Lcom/google/android/gms/location/FusedLocationProviderClient;",
     "requestLocationUpdates"): "medium",
    ("Landroid/location/LocationManager;",
     "getLastKnownLocation"): "low",
    ("Landroid/location/LocationManager;",
     "getCurrentLocation"): "low",
    ("Lcom/google/android/gms/location/FusedLocationProviderClient;",
     "getLastLocation"): "low",
    ("Lcom/google/android/gms/location/FusedLocationProviderClient;",
     "getCurrentLocation"): "low",
}
# Accessibility injection, as opposed to reading: global actions
# (back/home/recents), dispatched gestures and node performAction
# clicks are the code driving other apps' UI. Reading the tree
# (getRootInActiveWindow, findFocus) is not graded here — AH020
# already grades declaring the service at all.
_ACCESSIBILITY_ACTION_APIS = {
    ("Landroid/accessibilityservice/AccessibilityService;",
     "performGlobalAction"): "medium",
    ("Landroid/accessibilityservice/AccessibilityService;",
     "dispatchGesture"): "medium",
    ("Landroid/view/accessibility/AccessibilityNodeInfo;",
     "performAction"): "medium",
}
# Account credentials. getPassword/peekAuthToken hand back the
# stored secret itself; getAuthToken mints a token for an
# account. Enumerating accounts is the softer version. All of
# it needs the account type's cooperation / permissions, which
# is why this is medium, not high.
_ACCOUNT_APIS = {
    ("Landroid/accounts/AccountManager;", "getPassword"): "medium",
    ("Landroid/accounts/AccountManager;", "peekAuthToken"): "medium",
    ("Landroid/accounts/AccountManager;", "getAuthToken"): "medium",
    ("Landroid/accounts/AccountManager;", "getAccounts"): "low",
    ("Landroid/accounts/AccountManager;",
     "getAccountsByType"): "low",
    ("Landroid/accounts/AccountManager;",
     "getAccountsByTypeAndFeatures"): "low",
}

# Tracking identifiers AH095 walked past: it grades telephony /
# hardware ids, not the advertising id, the app-set id, or the
# Widevine device id people reach for when IMEI got gated.
# ANDROID_ID is a field constant, handled next to this table.
# MediaDrm.getPropertyByteArray is medium because the property
# name isn't visible — "deviceUniqueId" is the fingerprinting
# one, "vendor"/"version" are not, and reference level can't
# tell them apart. The finding says so.
_TRACKING_ID_APIS = {
    ("Lcom/google/android/gms/ads/identifier/"
     "AdvertisingIdClient;", "getAdvertisingIdInfo"): "low",
    ("Lcom/google/android/gms/appset/AppSetIdClient;",
     "getAppSetIdInfo"): "low",
    ("Landroid/media/MediaDrm;", "getPropertyByteArray"): "medium",
}
# Actually recording, as opposed to holding CAMERA/RECORD_AUDIO
# (AH021 grades the declaration). AudioRecord.startRecording and
# MediaRecorder.start are capture running; setAudioSource is
# wiring it up. Opening a camera is low — preview is a feature,
# and the permission prompt still gates it. MediaRecorder.start
# is also how video recording starts, same story either way.
_CAPTURE_APIS = {
    ("Landroid/media/AudioRecord;", "startRecording"): "medium",
    ("Landroid/media/MediaRecorder;", "start"): "medium",
    ("Landroid/media/MediaRecorder;", "setAudioSource"): "low",
    ("Landroid/hardware/camera2/CameraManager;",
     "openCamera"): "low",
    ("Landroid/hardware/Camera;", "open"): "low",
}
# Enumerating what's installed. QUERY_ALL_PACKAGES (AH020) says
# the app may look; these say the code does. Full list is
# medium (banking-app detection, competitor sniffing, target
# selection), intent queries are low — a share sheet does that.
# getPackageInfo for one named package is ordinary and stays out.
_PACKAGE_ENUM_APIS = {
    ("Landroid/content/pm/PackageManager;",
     "getInstalledPackages"): "medium",
    ("Landroid/content/pm/PackageManager;",
     "getInstalledApplications"): "medium",
    ("Landroid/content/pm/PackageManager;",
     "queryIntentActivities"): "low",
    ("Landroid/content/pm/PackageManager;",
     "queryIntentServices"): "low",
}
# Wifi / bluetooth scan results are location by another name:
# the BSSIDs around you place you within metres, which is why
# Android gates scans behind location permission. Connected
# SSID/BSSID is the softer version. startDiscovery/startScan
# alone is low, results are where the data is.
_SCAN_APIS = {
    ("Landroid/net/wifi/WifiManager;", "getScanResults"): "medium",
    ("Landroid/net/wifi/WifiManager;",
     "getConnectionInfo"): "low",
    ("Landroid/net/wifi/WifiInfo;", "getBSSID"): "low",
    ("Landroid/bluetooth/le/BluetoothLeScanner;",
     "startScan"): "low",
    ("Landroid/bluetooth/BluetoothAdapter;",
     "startDiscovery"): "low",
}

# Reflection access bypass. setAccessible(true) turns private
# fields/methods (own, library, or hidden platform API) into
# callable surface. Alone it's low — Gson and friends do it to
# their own models all day. Paired in one dex with
# getDeclaredField/Method/Constructor (reaching for members
# that weren't offered) it's the hidden-API / tamper shape,
# medium. getDeclared* alone is quiet: looking isn't touching.
_REFLECTION_ACCESS_APIS = {
    ("Ljava/lang/reflect/AccessibleObject;", "setAccessible"): "low",
    ("Ljava/lang/reflect/Field;", "setAccessible"): "low",
    ("Ljava/lang/reflect/Method;", "setAccessible"): "low",
    ("Ljava/lang/reflect/Constructor;", "setAccessible"): "low",
}
_DECLARED_MEMBER_APIS = {
    ("Ljava/lang/Class;", "getDeclaredField"),
    ("Ljava/lang/Class;", "getDeclaredMethod"),
    ("Ljava/lang/Class;", "getDeclaredConstructor"),
}
# VPN establishment. Builder.establish() is the tunnel actually
# coming up — all device traffic can route through this app.
# VpnService.prepare() is just asking the user for consent, low.
# AH020/AH162 grade declaring the service/entitlement; this is
# the code doing it.
_VPN_APIS = {
    ("Landroid/net/VpnService$Builder;", "establish"): "medium",
    ("Landroid/net/VpnService;", "prepare"): "low",
}
# Keyguard dismissal. requestDismissKeyguard asks the system
# to drop the lock screen for this activity;
# KeyguardLock.disableKeyguard is the deprecated brute-force
# version. AH164 grades the manifest half (showWhenLocked);
# this is code actively pushing past the lock. Re-enabling
# (reenableKeyguard) is the polite half and stays out.
_KEYGUARD_APIS = {
    ("Landroid/app/KeyguardManager;",
     "requestDismissKeyguard"): "medium",
    ("Landroid/app/KeyguardManager$KeyguardLock;",
     "disableKeyguard"): "medium",
}
# Key material export. PrivateKey/SecretKey.getEncoded() hands
# back the raw key bytes — the thing AndroidKeyStore exists to
# prevent. PublicKey.getEncoded() is how you share a public
# key and stays quiet, and the Key interface owner is excluded
# for the same reason (a ref through Key could be either).
_KEY_EXPORT_APIS = {
    ("Ljava/security/PrivateKey;", "getEncoded"): "medium",
    ("Ljavax/crypto/SecretKey;", "getEncoded"): "medium",
}

# Accessibility screen reading. AH145 grades injection
# (performGlobalAction/dispatchGesture); this is the read half:
# walking the active window's node tree and searching it by
# text/view-id is how OTPs and chat content get harvested.
# Needs an enabled accessibility service (AH020 grades the
# declaration); this says the code actually reads.
_ACCESSIBILITY_READ_APIS = {
    ("Landroid/accessibilityservice/AccessibilityService;",
     "getRootInActiveWindow"): "medium",
    ("Landroid/view/accessibility/AccessibilityNodeInfo;",
     "findAccessibilityNodeInfosByText"): "medium",
    ("Landroid/view/accessibility/AccessibilityNodeInfo;",
     "findAccessibilityNodeInfosByViewId"): "medium",
}
# Package hide/disable. setComponentEnabledSetting on the
# launcher alias is how an app hides its own icon (icon-pack /
# alias switching does it too, hence low); disabling or
# deleting other packages needs privileged permissions most
# apps never get, so those refs are medium intent signals.
_PACKAGE_TAMPER_APIS = {
    ("Landroid/content/pm/PackageManager;",
     "setComponentEnabledSetting"): "low",
    ("Landroid/content/pm/PackageManager;",
     "setApplicationEnabledSetting"): "medium",
    ("Landroid/content/pm/PackageManager;",
     "deletePackage"): "medium",
}
# URI permission granting (AH195, pairing handled in
# dex_findings): grantUriPermission alone is low -- sharing a
# file with a picker result is normal. Paired in one dex with
# FLAG_GRANT_WRITE_URI_PERMISSION it hands another app write
# access to a provider URI, medium. The flag constant alone
# (intent flags for a share sheet) is not graded.
_GRANT_URI_APIS = {
    (owner, "grantUriPermission"): "low"
    # refs compile against the receiver type the code held,
    # which is usually a wrapper/activity/service, not Context
    # itself; platform classes aren't defined in the dex, so the
    # hierarchy walk can't resolve them back to Context
    for owner in ("Landroid/content/Context;",
                  "Landroid/content/ContextWrapper;",
                  "Landroid/view/ContextThemeWrapper;",
                  "Landroid/app/Activity;",
                  "Landroid/app/Service;",
                  "Landroid/app/Application;")
}

# Predictable-random shape (AH200, pairing in dex_findings):
# SecureRandom.setSeed alone is low -- on modern Android it
# supplements entropy rather than replacing it, and the seed
# bytes aren't visible at reference level. The string
# "SHA1PRNG" next to SecureRandom.getInstance in one dex is
# medium: that provider is the historic seeded-PRNG footgun.
# Plain Random / Math.random stay out, games use those fine,
# and SecureRandom.<init>/nextBytes is the correct API.
_RANDOM_SEED_APIS = {
    ("Ljava/security/SecureRandom;", "setSeed"): "low",
}
# Zip extraction (AH201): reading entries alone is low (every
# unzip feature does it), writing files alone is nothing.
# Entry source + file-write sink in one dex is the zip-slip
# shape, medium -- whether the entry name gets canonicalized
# before it becomes a path is exactly what reference level
# can't see, and the finding says so.
_ZIP_ENTRY_APIS = {
    ("Ljava/util/zip/ZipInputStream;", "getNextEntry"): "low",
    ("Ljava/util/jar/JarInputStream;", "getNextEntry"): "low",
    ("Ljava/util/jar/JarInputStream;", "getNextJarEntry"): "low",
    ("Ljava/util/zip/ZipFile;", "getInputStream"): "low",
}
_ZIP_WRITE_APIS = {
    ("Ljava/io/FileOutputStream;", "<init>"): None,
    ("Ljava/nio/file/Files;", "copy"): None,
    ("Ljava/nio/file/Files;", "write"): None,
    ("Ljava/nio/file/Files;", "newOutputStream"): None,
}
# Intent-fed WebView (AH202): loadUrl alone is every hybrid
# app, reading intent extras alone is every deep link. Both
# in one dex is the shape where an exported activity takes a
# url extra and loads it -- medium, pairing per-dex, not a
# data-flow claim. loadData (local html) stays out.
_WEBVIEW_LOAD_APIS = {
    ("Landroid/webkit/WebView;", "loadUrl"): None,
    ("Landroid/webkit/WebView;", "loadDataWithBaseURL"): None,
}
_INTENT_READ_APIS = {
    ("Landroid/content/Intent;", "getStringExtra"): None,
    ("Landroid/content/Intent;", "getData"): None,
    ("Landroid/content/Intent;", "getDataString"): None,
    ("Landroid/app/Activity;", "getIntent"): None,
    # refs compile against the receiver type the code held
    ("Landroidx/appcompat/app/AppCompatActivity;",
     "getIntent"): None,
    ("Landroidx/activity/ComponentActivity;", "getIntent"): None,
}
# Call-state + recording (AH203): watching call state alone
# is low (dialers, voip, pause-on-call). Paired in one dex
# with a recorder actually starting it's the call-recording
# shape, medium. The audio source (VOICE_CALL vs MIC) is an
# argument, invisible here; AH153 grades recording alone.
_CALL_STATE_APIS = {
    ("Landroid/telephony/TelephonyManager;", "listen"): "low",
    ("Landroid/telephony/TelephonyManager;",
     "registerTelephonyCallback"): "low",
    ("Landroid/telephony/PhoneStateListener;",
     "onCallStateChanged"): "low",
}
_RECORD_START_APIS = {
    ("Landroid/media/MediaRecorder;", "start"): None,
    ("Landroid/media/AudioRecord;", "startRecording"): None,
}
# Intent forwarding (AH204): reading a whole object out of an
# intent extra and launching components are both ordinary. In
# one dex it's the intent-redirection shape -- an exported
# activity that takes an Intent (or a component name wrapped in
# one) from the caller and startActivity()s it hands the caller
# its own identity, non-exported components included. The extra
# may just be the app's own parcelable model and the launch its
# own screen; reference level can't tell, finding says check.
# getStringExtra is AH202's half, not this one: a string extra
# alone doesn't carry a component.
_INTENT_OBJECT_READ_APIS = {
    ("Landroid/content/Intent;", "getParcelableExtra"): None,
    ("Landroid/content/Intent;", "getSerializableExtra"): None,
}
# Launch owners are enumerated because platform classes aren't
# defined in the dex: a ref owned by Service/Application/Fragment
# never hierarchy-resolves back to Context/Activity, and those are
# exactly the receivers real code launches from. Per-owner method
# sets stay honest -- Fragment has no startService, ContextCompat
# is static helpers only. startForegroundService is the modern
# startService and was missing entirely (not even retained).
_COMPONENT_LAUNCH_APIS = {
    (owner, name): None
    for owner in ("Landroid/content/Context;",
                  "Landroid/content/ContextWrapper;",
                  "Landroid/view/ContextThemeWrapper;",
                  "Landroid/app/Activity;",
                  "Landroid/app/Service;",
                  "Landroid/app/Application;",
                  "Landroidx/appcompat/app/AppCompatActivity;",
                  "Landroidx/activity/ComponentActivity;")
    for name in ("startActivity", "startService",
                 "startForegroundService", "sendBroadcast")
}
_COMPONENT_LAUNCH_APIS.update({
    (owner, name): None
    for owner in ("Landroid/app/Activity;",
                  "Landroidx/appcompat/app/AppCompatActivity;",
                  "Landroidx/activity/ComponentActivity;",
                  "Landroidx/fragment/app/Fragment;",
                  "Landroid/app/Fragment;")
    for name in ("startActivity", "startActivityForResult")
})
_COMPONENT_LAUNCH_APIS.update({
    ("Landroidx/core/content/ContextCompat;", name): None
    for name in ("startActivity", "startForegroundService")
})
# Plaintext credential storage shape (AH205): an EditText read
# and a SharedPreferences string write in one dex is how a
# password/token typed by the user ends up in a plaintext xml
# file (backup rules AH076 grade whether it then leaves).
# Either half alone is every settings screen ever, quiet. The
# EditText may be a search box and the putString a theme name,
# so medium with the caveat spelled out. EncryptedShared-
# Preferences/MasterKey in the same dex downgrades to low: the
# editor ref looks identical either way, and that may well be
# the sink doing the right thing.
_TEXT_INPUT_APIS = {
    ("Landroid/widget/EditText;", "getText"): None,
}
_PREFS_WRITE_APIS = {
    ("Landroid/content/SharedPreferences$Editor;",
     "putString"): None,
}
_ENCRYPTED_PREFS_APIS = {
    ("Landroidx/security/crypto/EncryptedSharedPreferences;",
     "create"): None,
    ("Landroidx/security/crypto/MasterKey$Builder;",
     "<init>"): None,
}
# DownloadManager (AH206): enqueue alone is low -- a download
# happening, destination not visible. Paired in one dex with
# addRequestHeader it's the credentialed-download shape
# (Authorization/Cookie header riding a system download, where
# the url and headers sit in the downloads provider), and
# paired with setDestinationInExternalPublicDir the file lands
# in shared storage every app can read. Header/public-dir refs
# with no enqueue in the dex stay quiet, no download runs.
_DOWNLOAD_APIS = {
    ("Landroid/app/DownloadManager;", "enqueue"): "low",
}
_DOWNLOAD_REQUEST_APIS = {
    ("Landroid/app/DownloadManager$Request;",
     "addRequestHeader"): None,
    ("Landroid/app/DownloadManager$Request;",
     "setDestinationInExternalPublicDir"): None,
}
# Biometric auth without a CryptoObject (AH207): authenticate()
# with nothing cryptographic bound to the result is a boolean
# the app checks -- hook onAuthenticationSucceeded (or flip the
# branch) and the fingerprint never mattered. Bound to a
# CryptoObject, success unlocks a keystore key and the check
# can't be faked in-process. So: authenticate in a dex with no
# CryptoObject construction in the same dex is medium, with
# one it's quiet (the correct pattern, or at least present).
# FingerprintManager.authenticate is deliberately out: its
# signature always takes a CryptoObject, possibly null, and
# reference level can't see the null. canAuthenticate is
# plumbing and stays out too.
_BIOMETRIC_AUTH_APIS = {
    ("Landroidx/biometric/BiometricPrompt;",
     "authenticate"): None,
    ("Landroid/hardware/biometrics/BiometricPrompt;",
     "authenticate"): None,
}
_CRYPTO_OBJECT_APIS = {
    ("Landroidx/biometric/BiometricPrompt$CryptoObject;",
     "<init>"): None,
    ("Landroid/hardware/biometrics/BiometricPrompt$CryptoObject;",
     "<init>"): None,
}

# Public shared storage: anything written there is readable by
# every app with storage access (and survives uninstall). The
# app-specific getExternalFilesDir is the safe one and stays out.
_PUBLIC_STORAGE_APIS = {
    ("Landroid/os/Environment;", "getExternalStorageDirectory"): "low",
    ("Landroid/os/Environment;",
     "getExternalStoragePublicDirectory"): "low",
}

# Library implementations of the TLS interfaces that are the
# platform behaviour, not a shortcut: OkHttp ships its own
# HostnameVerifier in every app that uses it, and flagging that
# would make AH094 fire on half the Play Store. (Verified against
# real APKs — this was the first false positive the rule produced.)
# The real ALLOW_ALL_HOSTNAME_VERIFIER lives on Apache HttpClient's
# SSLSocketFactory. The same field name on an app's own constants
# class is just a name; that used to fire high.
_ALLOW_ALL_OWNERS = {
    "Lorg/apache/http/conn/ssl/SSLSocketFactory;",
    "Lorg/apache/http/conn/ssl/AllowAllHostnameVerifier;",
}

_KNOWN_GOOD_TLS_IMPLS = {
    "Lokhttp3/internal/tls/OkHostnameVerifier;",
    "Lcom/android/org/conscrypt/TrustManagerImpl;",
}

_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _max_severity(severities) -> str:
    return max(severities, key=lambda s: _SEVERITY_RANK[s])


class _Hierarchy:
    """Defined-class hierarchy merged across every dex in the APK.

    Method refs name the receiver type the compiler saw, so calling
    addJavascriptInterface on an app subclass of WebView produces a
    method_id owned by the subclass, not by WebView. Matching only
    the exact owner missed every such call. Walking the superclass
    chain (defined classes only, cycle-safe) resolves it back."""

    def __init__(self, per_file: dict[str, DexRefs]):
        self.supers: dict[str, str] = {}
        self.implements: dict[str, set[str]] = {}
        self.interface_classes: set[str] = set()
        for refs in per_file.values():
            for cls, superclass in refs.supers.items():
                self.supers.setdefault(cls, superclass)
            for cls, ifaces in refs.implements.items():
                self.implements.setdefault(cls, set()).update(ifaces)
            self.interface_classes |= refs.interface_classes
        self._tls_memo: dict[str, set[str]] = {}

    def chain(self, owner: str):
        seen = set()
        current = owner
        while current and current not in seen and len(seen) < 128:
            yield current
            seen.add(current)
            current = self.supers.get(current, "")

    def resolve(self, owner: str, name: str, table: dict) -> str | None:
        """The table owner this ref resolves to, if any."""
        for candidate in self.chain(owner):
            if (candidate, name) in table:
                return candidate
        return None

    def has_method(self, refs: DexRefs, owner: str, name: str) -> bool:
        table = {(owner, name): None}
        return any(self.resolve(o, n, table)
                   for o, n in refs.methods if n == name)

    def tls_interfaces(self, cls: str) -> set[str]:
        """X509TrustManager/HostnameVerifier reachable from cls via
        superclasses and superinterfaces, memoised so a crafted
        100k-deep chain stays linear."""
        relevant = {"Ljavax/net/ssl/X509TrustManager;",
                    "Ljavax/net/ssl/HostnameVerifier;"}
        if cls in self._tls_memo:
            return self._tls_memo[cls]
        # iterative post-order over supers + interface-extends
        stack = [(cls, False)]
        visiting = set()
        while stack:
            node, expanded = stack.pop()
            if node in self._tls_memo:
                continue
            if not expanded:
                if node in visiting:
                    self._tls_memo[node] = set()
                    continue
                visiting.add(node)
                stack.append((node, True))
                parent = self.supers.get(node)
                if parent and parent not in self._tls_memo:
                    stack.append((parent, False))
                for iface in self.implements.get(node, ()):
                    if iface not in relevant \
                            and iface not in self._tls_memo:
                        stack.append((iface, False))
            else:
                visiting.discard(node)
                found = set()
                parent = self.supers.get(node)
                if parent:
                    found |= self._tls_memo.get(parent, set())
                for iface in self.implements.get(node, ()):
                    if iface in relevant:
                        found.add(iface)
                    else:
                        found |= self._tls_memo.get(iface, set())
                self._tls_memo[node] = found
        return self._tls_memo.get(cls, set())


def _evidence_api(owner: str, name: str, resolved: str) -> str:
    if resolved == owner:
        return _pretty(owner, name)
    return f"{_pretty(resolved, name)} via {_pretty(owner, name)}"


def _method_rule(rule_id, title, detail, remediation, table, per_file,
                 hierarchy: _Hierarchy):
    hits = _Hits()
    severities = []
    for where, refs in per_file.items():
        for owner, name in refs.methods:
            resolved = hierarchy.resolve(owner, name, table)
            if resolved is not None:
                hits.add(_evidence_api(owner, name, resolved), where)
                severities.append(table[(resolved, name)])
    if not hits:
        return None
    return Finding(rule_id, _max_severity(severities), title, detail,
                   hits.evidence(), remediation)


def dex_findings(per_file: dict[str, DexRefs]) -> list[Finding]:
    """AH090-AH096 over every parsed dex in the APK, aggregated so
    each rule fires at most once per APK."""
    findings: list[Finding] = []
    if not per_file:
        return findings
    hierarchy = _Hierarchy(per_file)

    finding = _method_rule(
        "AH090", "Command execution APIs referenced in dex",
        "The dex references Runtime.exec / ProcessBuilder. Sometimes "
        "that's a root check or a ping; sometimes it's a shell waiting "
        "for input it shouldn't trust. Reference-level signal: it "
        "doesn't prove the call is reachable, so go read the call site.",
        "Avoid shelling out; if you must, never build the command "
        "from untrusted input.",
        _EXEC_APIS, per_file, hierarchy)
    if finding:
        findings.append(finding)

    finding = _method_rule(
        "AH091", "Dynamic code loading APIs referenced in dex",
        "The dex references DexClassLoader / InMemoryDexClassLoader / "
        "DexFile loading. Loading code at runtime bypasses store "
        "review and signature checks on the loaded code — plugin "
        "frameworks do this legitimately, droppers do it too.",
        "Ship code in the APK; if you load plugins, verify their "
        "signatures before loading and never load from writable storage.",
        _DYNLOAD_APIS, per_file, hierarchy)
    if finding:
        findings.append(finding)

    # AH092 WebView. setJavaScriptEnabled on its own is not a
    # finding — half the WebViews on earth enable JS legitimately.
    # The bridge (addJavascriptInterface) is the risky part, and it
    # gets worse when JS is enabled in the same app; the file-url
    # access setters are dangerous regardless.
    bridge, js_enabled, file_access = _Hits(), False, _Hits()
    # setAllowFileAccess alone is a low: plenty of apps turn it on
    # for local content, and the reference doesn't show the boolean.
    # It used to be invisible entirely, though.
    plain_file_access = _Hits()
    for where, refs in per_file.items():
        for owner, name in refs.methods:
            if name == "addJavascriptInterface" and hierarchy.resolve(
                    owner, name,
                    {("Landroid/webkit/WebView;", name): None}):
                bridge.add(_evidence_api(
                    owner, name, "Landroid/webkit/WebView;"), where)
            elif name == "setJavaScriptEnabled" and hierarchy.resolve(
                    owner, name,
                    {("Landroid/webkit/WebSettings;", name): None}):
                js_enabled = True
            elif name in ("setAllowUniversalAccessFromFileURLs",
                          "setAllowFileAccessFromFileURLs") \
                    and hierarchy.resolve(
                        owner, name,
                        {("Landroid/webkit/WebSettings;", name): None}):
                file_access.add(_evidence_api(
                    owner, name, "Landroid/webkit/WebSettings;"), where)
            elif name == "setAllowFileAccess" and hierarchy.resolve(
                    owner, name,
                    {("Landroid/webkit/WebSettings;", name): None}):
                plain_file_access.add(_evidence_api(
                    owner, name, "Landroid/webkit/WebSettings;"), where)
    if bridge or file_access or plain_file_access:
        hits = _Hits()
        hits.apis.update(bridge.apis)
        hits.apis.update(file_access.apis)
        hits.apis.update(plain_file_access.apis)
        if file_access or (bridge and js_enabled):
            severity = "medium"
        else:
            severity = "low"
        detail_bits = []
        if bridge:
            detail_bits.append(
                "addJavascriptInterface exposes native objects to "
                "whatever the WebView loads"
                + (" and setJavaScriptEnabled is referenced too, so "
                   "the bridge is reachable from page JS"
                   if js_enabled else
                   " (no setJavaScriptEnabled reference found, which "
                   "limits reachability — unless JS is enabled "
                   "another way)"))
        if file_access:
            detail_bits.append(
                "the file-URL access setters let file:// pages read "
                "other local files / origins")
        if plain_file_access:
            detail_bits.append(
                "setAllowFileAccess is referenced (the boolean isn't "
                "visible at reference level; true lets the WebView "
                "read file:// content)")
        findings.append(Finding(
            "AH092", severity, "Risky WebView APIs referenced in dex",
            "The dex references WebView APIs worth a second look: "
            + "; ".join(detail_bits) + ". Only load content you "
            "control into a bridged WebView.",
            hits.evidence(),
            "Remove the JS bridge or restrict it to first-party "
            "pages; leave file-URL access off."))

    # AH093 weak crypto. String and getInstance must co-occur in the
    # same dex file — an "MD5" string in classes2.dex and
    # MessageDigest in classes.dex is not evidence about either.
    cipher_hits, digest_hits = _Hits(), _Hits()
    _OWNER_LABEL = {_CIPHER_OWNER: "Cipher", _DIGEST_OWNER: "MessageDigest",
                    _MAC_OWNER: "Mac", _KDF_OWNER: "SecretKeyFactory",
                    _KEYGEN_OWNER: "KeyGenerator"}
    for where, refs in per_file.items():
        present = {owner for owner in _OWNER_LABEL
                   if hierarchy.has_method(refs, owner, "getInstance")}
        if not present:
            continue
        # "AES" and "aes" in one dex are one piece of evidence
        seen_algos = set()
        for algo in sorted(refs.algo_strings):
            if algo.upper() in seen_algos:
                continue
            seen_algos.add(algo.upper())
            for owner in sorted(_weak_algo_owners(algo.encode())
                                & present):
                hit = (f'{_OWNER_LABEL[owner]}.getInstance("{algo}")'
                       "-shaped string")
                if owner == _DIGEST_OWNER:
                    digest_hits.add(hit, where)
                else:
                    cipher_hits.add(hit, where)
    if cipher_hits or digest_hits:
        hits = _Hits()
        hits.apis.update(cipher_hits.apis)
        hits.apis.update(digest_hits.apis)
        detail = (
            "Weak algorithm strings sit in the same dex as the "
            "matching getInstance call. That's co-occurrence, not a "
            "traced call site — confirm which string actually reaches "
            "getInstance before treating it as proven. ")
        if cipher_hits:
            detail += ("DES/RC4/ECB (bare \"AES\" defaults to ECB on "
                       "Android), HmacMD5/SHA1 and MD5/SHA1-based PBE "
                       "don't protect data. ")
        if digest_hits:
            detail += ("MD5/SHA-1 are fine for fingerprints, not for "
                       "anything security-shaped.")
        findings.append(Finding(
            "AH093", "medium" if cipher_hits else "low",
            "Weak crypto algorithm strings in dex",
            detail.strip(), hits.evidence(),
            "Use AES-GCM (or ChaCha20-Poly1305) via AndroidKeyStore; "
            "SHA-256+ for digests that matter."))

    # AH094 TLS verification. proceed()/ALLOW_ALL are high (no
    # innocent use), a NoopHostnameVerifier reference is medium, a
    # home-grown TrustManager/HostnameVerifier implementation is low
    # — pinning code looks exactly like trust-all code from here.
    tls_hits, tls_severities, tls_notes = _Hits(), [], []
    for where, refs in per_file.items():
        for owner, name in refs.methods:
            if name == "proceed" and hierarchy.resolve(
                    owner, name,
                    {("Landroid/webkit/SslErrorHandler;", name): None}):
                tls_hits.add(_evidence_api(
                    owner, name, "Landroid/webkit/SslErrorHandler;"),
                    where)
                tls_severities.append("high")
                tls_notes.append(
                    "SslErrorHandler.proceed() tells the WebView to load "
                    "the page despite the certificate error")
        for (owner, name) in refs.fields:
            if name != "ALLOW_ALL_HOSTNAME_VERIFIER":
                continue
            resolved = next(
                (c for c in hierarchy.chain(owner)
                 if c in _ALLOW_ALL_OWNERS), None)
            if resolved:
                tls_hits.add(_evidence_api(owner, name, resolved), where)
                tls_severities.append("high")
                tls_notes.append(
                    "ALLOW_ALL_HOSTNAME_VERIFIER accepts any hostname")
            else:
                # Same name, unknown class: could be an app constant
                # that happens to share the name. Low, not high.
                tls_hits.add(_pretty(owner, name), where)
                tls_severities.append("low")
                tls_notes.append(
                    "a field named ALLOW_ALL_HOSTNAME_VERIFIER on a "
                    "class that isn't Apache's SSLSocketFactory — "
                    "check whether it really is a hostname verifier")
        for descriptor in refs.types:
            if descriptor.endswith("/NoopHostnameVerifier;"):
                tls_hits.add(
                    descriptor[1:-1].replace("/", "."), where)
                tls_severities.append("medium")
                tls_notes.append(
                    "NoopHostnameVerifier accepts any hostname")
    # Defined implementations, including via superclass or a
    # subinterface of X509TrustManager/HostnameVerifier. Interface
    # declarations themselves are not implementations.
    defined = set(hierarchy.supers) | set(hierarchy.implements)
    # attribute each class to a dex that defines it, for evidence
    defined_in: dict[str, str] = {}
    for where, refs in per_file.items():
        for cls in set(refs.supers) | set(refs.implements):
            defined_in.setdefault(cls, where)
    for cls in sorted(defined):
        if cls in _KNOWN_GOOD_TLS_IMPLS \
                or cls in hierarchy.interface_classes:
            continue
        for iface in sorted(hierarchy.tls_interfaces(cls)):
            tls_hits.add(
                f"{cls[1:-1].replace('/', '.')} implements "
                f"{iface[1:-1].replace('/', '.')}",
                defined_in.get(cls, "classes.dex"))
            tls_severities.append("low")
            tls_notes.append(
                "a custom TrustManager/HostnameVerifier is "
                "defined in the dex — pinning and trust-all "
                "look the same at reference level, read the "
                "implementation")
    if tls_hits:
        findings.append(Finding(
            "AH094", _max_severity(tls_severities),
            "TLS verification shortcuts referenced in dex",
            "TLS checks may be weakened: "
            + "; ".join(dict.fromkeys(tls_notes)) + ".",
            tls_hits.evidence(),
            "Never proceed past certificate errors; use platform "
            "verification plus pinning if you need more."))

    finding = _method_rule(
        "AH095", "Device identifier APIs referenced in dex",
        "The dex references telephony/hardware identifier APIs "
        "(IMEI, subscriber id, serial, MAC). These are persistent "
        "identifiers — store policy and privacy law both care, and "
        "most apps don't need them.",
        "Use an app-scoped id (or the advertising id with consent) "
        "instead of hardware identifiers.",
        _DEVICE_ID_APIS, per_file, hierarchy)
    if finding:
        findings.append(finding)

    finding = _method_rule(
        "AH096", "Java deserialization APIs referenced in dex",
        "The dex references ObjectInputStream.readObject. Deserializing "
        "untrusted bytes is a classic remote-code-execution shape if "
        "any gadget chain is on the classpath.",
        "Don't deserialize untrusted input; use a data format "
        "(JSON/protobuf) with explicit schemas.",
        _DESERIALIZE_APIS, per_file, hierarchy)
    if finding:
        findings.append(finding)

    # AH097 WebView, deeper than the AH092 bridge. The boolean
    # argument isn't visible at reference level — setSavePassword
    # (false) is hardening, setWebContentsDebuggingEnabled(
    # BuildConfig.DEBUG) is normal dev wiring — so those are low
    # with the caveat spelled out. Mixed content is different:
    # the MIXED_CONTENT_ALWAYS_ALLOW constant only gets referenced
    # to be passed in, so method + constant in one dex is medium.
    # Either half alone says nothing (the setter with
    # NEVER_ALLOW is the safe call) and doesn't fire.
    wv_hits, wv_severities, wv_notes = _Hits(), [], []
    _WV_METHODS = {
        ("Landroid/webkit/WebView;", "setWebContentsDebuggingEnabled"): (
            "low", "setWebContentsDebuggingEnabled is referenced; if "
                   "it ever runs with true in a release build, "
                   "anyone with USB/adb can inspect and script "
                   "every WebView (the boolean isn't visible here)"),
        ("Landroid/webkit/WebSettings;", "setSavePassword"): (
            "low", "setSavePassword is referenced; with true the "
                   "WebView stores passwords in plaintext (deprecated "
                   "since API 18), with false it's the hardening call "
                   "— check the argument"),
        ("Landroid/webkit/WebSettings;", "setSaveFormData"): (
            "low", "setSaveFormData is referenced; form data saved "
                   "by the WebView is readable by other pages in "
                   "the same WebView"),
        ("Landroid/webkit/CookieManager;",
         "setAcceptThirdPartyCookies"): (
            "low", "setAcceptThirdPartyCookies is referenced; "
                   "third-party cookies in the WebView are a "
                   "tracking surface (argument not visible)"),
    }
    for where, refs in per_file.items():
        for owner, name in refs.methods:
            resolved = hierarchy.resolve(owner, name, _WV_METHODS)
            if resolved is not None:
                severity, note = _WV_METHODS[(resolved, name)]
                wv_hits.add(_evidence_api(owner, name, resolved), where)
                wv_severities.append(severity)
                wv_notes.append(note)
        mixed_method = hierarchy.has_method(
            refs, "Landroid/webkit/WebSettings;", "setMixedContentMode")
        mixed_const = any(
            name == "MIXED_CONTENT_ALWAYS_ALLOW" and
            "Landroid/webkit/WebSettings;" in hierarchy.chain(owner)
            for owner, name in refs.fields)
        if mixed_method and mixed_const:
            wv_hits.add(
                "android.webkit.WebSettings.setMixedContentMode("
                "MIXED_CONTENT_ALWAYS_ALLOW)-shaped refs", where)
            wv_severities.append("medium")
            wv_notes.append(
                "setMixedContentMode and MIXED_CONTENT_ALWAYS_ALLOW "
                "sit in the same dex: https pages may load http "
                "subresources, so a network attacker can inject "
                "script into a page the user thinks is secure")
    if wv_hits:
        findings.append(Finding(
            "AH097", _max_severity(wv_severities),
            "WebView debugging / storage / mixed-content APIs in dex",
            "Deeper WebView surface: "
            + "; ".join(dict.fromkeys(wv_notes)) + ".",
            wv_hits.evidence(),
            "Keep WebView debugging off in release, don't save "
            "passwords/form data, and leave mixed content blocked."))

    # AH098 world-accessible storage. MODE_WORLD_* throws on
    # targetSdk 24+ but the constant reference says the code tried
    # (or still tries on old devices) to make private files
    # readable/writable by every app. Public external storage is
    # the softer version of the same idea.
    storage_hits, storage_severities, storage_notes = _Hits(), [], []
    for where, refs in per_file.items():
        for owner, name in refs.fields:
            if name not in ("MODE_WORLD_READABLE", "MODE_WORLD_WRITEABLE"):
                continue
            resolved = next(
                (c for c in hierarchy.chain(owner) if c in (
                    "Landroid/content/Context;",
                    "Landroid/content/ContextWrapper;")), None)
            if resolved:
                storage_hits.add(
                    _evidence_api(owner, name, resolved), where)
                storage_severities.append("medium")
                storage_notes.append(
                    f"{name} makes app-private files accessible to "
                    "every other app (and throws SecurityException "
                    "on targetSdk 24+, so this path is either dead "
                    "or a crash)")
        for owner, name in refs.methods:
            resolved = hierarchy.resolve(
                owner, name, _PUBLIC_STORAGE_APIS)
            if resolved is not None:
                storage_hits.add(
                    _evidence_api(owner, name, resolved), where)
                storage_severities.append(
                    _PUBLIC_STORAGE_APIS[(resolved, name)])
                storage_notes.append(
                    "public external storage is readable by other "
                    "apps and survives uninstall; don't put tokens "
                    "or user data there")
    if storage_hits:
        findings.append(Finding(
            "AH098", _max_severity(storage_severities),
            "World-accessible / public storage APIs in dex",
            "Storage other apps can reach: "
            + "; ".join(dict.fromkeys(storage_notes)) + ".",
            storage_hits.evidence(),
            "Use MODE_PRIVATE internal storage or app-specific "
            "external dirs; share through a FileProvider."))

    finding = _method_rule(
        "AH099", "SMS sending APIs referenced in dex",
        "The dex references SmsManager send APIs — the app can send "
        "SMS as the user, premium-rate included, without opening a "
        "messaging UI. The SEND_SMS permission alone (AH021/AH024) "
        "says it may; this says the code path exists. Default-SMS "
        "and OTP-relay apps have a reason; most apps don't.",
        "Send through an intent to the user's messaging app, or "
        "justify SEND_SMS in the Play declaration.",
        _SMS_APIS, per_file, hierarchy)
    if finding:
        findings.append(finding)

    # AH119 mutable PendingIntent. FLAG_IMMUTABLE is the safe
    # default since Android 12; FLAG_MUTABLE lets whoever holds
    # the PendingIntent fill in / alter the underlying intent,
    # which is an intent-hijack primitive when it leaves the app
    # (notifications, widgets, alarms). Inline-reply and bubbles
    # genuinely need mutable, so medium with the reason named,
    # not high. Constant + a PendingIntent factory in one dex is
    # the strong shape; the constant alone is low.
    pi_hits, pi_severities, pi_notes = _Hits(), [], []
    _PI_FACTORIES = {"getActivity", "getActivities", "getService",
                     "getBroadcast", "getForegroundService"}
    for where, refs in per_file.items():
        mutable = any(
            name == "FLAG_MUTABLE" and
            "Landroid/app/PendingIntent;" in hierarchy.chain(owner)
            for owner, name in refs.fields)
        if not mutable:
            continue
        factories = sorted({
            name for owner, name in refs.methods
            if name in _PI_FACTORIES and hierarchy.resolve(
                owner, name,
                {("Landroid/app/PendingIntent;", name): None})})
        pi_hits.add("android.app.PendingIntent.FLAG_MUTABLE", where)
        if factories:
            pi_severities.append("medium")
            pi_notes.append(
                "FLAG_MUTABLE sits in the same dex as PendingIntent."
                + "/".join(factories)
                + ": a mutable PendingIntent handed to another app "
                "(notification action, widget, alarm) can have its "
                "intent filled in by the holder")
        else:
            pi_severities.append("low")
            pi_notes.append(
                "FLAG_MUTABLE is referenced; mutable PendingIntents "
                "can be altered by whoever holds them")
    if pi_hits:
        findings.append(Finding(
            "AH119", _max_severity(pi_severities),
            "Mutable PendingIntent referenced in dex",
            "PendingIntent mutability: "
            + "; ".join(dict.fromkeys(pi_notes))
            + ". Inline reply / bubbles are the usual legit reason.",
            pi_hits.evidence(),
            "Use FLAG_IMMUTABLE unless the holder must fill in the "
            "intent, and scope mutable ones to explicit components."))

    finding = _method_rule(
        "AH124", "Device-admin action APIs referenced in dex",
        "The dex references DevicePolicyManager actions (wipe, "
        "password reset, lock, camera disable). These only work "
        "for an active device/profile admin, so the code path is "
        "either an MDM feature or dead weight — but if the user "
        "ever grants admin, this is what it can do to the device.",
        "Keep only the policies the product enforces; wipe/reset "
        "deserve an explicit user-facing explanation.",
        _DEVICE_ADMIN_APIS, per_file, hierarchy)
    if finding:
        findings.append(finding)

    finding = _method_rule(
        "AH125", "Package-install APIs referenced in dex",
        "The dex references PackageInstaller session commit / "
        "PackageManager.installPackage: code that installs other "
        "packages, not just a permission asking to. App stores, "
        "MDM agents and self-updaters do this on purpose; "
        "droppers do it too. Reference-level: it doesn't show "
        "where the APK being installed comes from.",
        "Install only packages you fetched over pinned HTTPS and "
        "verified; expect Play policy questions.",
        _INSTALL_APIS, per_file, hierarchy)
    if finding:
        findings.append(finding)


    finding = _method_rule(
        "AH131", "Clipboard access APIs referenced in dex",
        "The dex references ClipboardManager read/write APIs. "
        "Reading the clipboard harvests whatever the user last "
        "copied — passwords, OTPs, wallet addresses; writing it "
        "is how copied crypto addresses get swapped. Paste "
        "features and password managers have a reason, and "
        "Android 10+ blocks background reads, but a foreground "
        "read still sees everything.",
        "Only touch the clipboard on an explicit user action "
        "(paste button), and never read it on launch/resume.",
        _CLIPBOARD_APIS, per_file, hierarchy)
    if finding:
        findings.append(finding)

    finding = _method_rule(
        "AH132", "Screen capture APIs referenced in dex",
        "The dex references MediaProjection / accessibility "
        "screenshot APIs — code that can capture the screen, "
        "other apps included. Screen recording and remote-"
        "support apps do this on purpose (with the system "
        "consent dialog); spyware does it too. Reference-level: "
        "it doesn't show whether the consent flow is honoured.",
        "Capture only behind the system consent dialog, show a "
        "persistent indicator while capturing, and stop when "
        "the feature ends.",
        _SCREEN_CAPTURE_APIS, per_file, hierarchy)
    if finding:
        findings.append(finding)

    # AH133 sensitive content-provider URIs. The string alone is
    # a constant somebody shipped (low); the same dex also
    # referencing ContentResolver query/insert/update/delete is
    # the shape of actually reading SMS/contacts/call-log rows
    # (medium). Pairing is per-dex, same as AH093 — a URI in
    # classes2.dex and a resolver call in classes.dex is not
    # evidence about either.
    uri_hits, uri_severities, uri_notes = _Hits(), [], []
    _RESOLVER_VERBS = ("query", "insert", "update", "delete")
    for where, refs in per_file.items():
        if not refs.content_uris:
            continue
        verbs = sorted({
            name for owner, name in refs.methods
            if name in _RESOLVER_VERBS and hierarchy.resolve(
                owner, name,
                {("Landroid/content/ContentResolver;", name): None})})
        for uri in sorted(refs.content_uris):
            uri_hits.add(uri, where)
        if verbs:
            uri_severities.append("medium")
            uri_notes.append(
                "sensitive content:// authorities sit in the same "
                "dex as ContentResolver."
                + "/".join(verbs)
                + " — that is code shaped to read/write SMS, "
                "contacts, call log or similar provider rows")
        else:
            uri_severities.append("low")
            uri_notes.append(
                "sensitive content:// authority strings are "
                "shipped in the dex (no ContentResolver call in "
                "the same dex, so it may be a dead constant)")
    if uri_hits:
        findings.append(Finding(
            "AH133", _max_severity(uri_severities),
            "Sensitive content-provider URIs in dex",
            "Provider access worth a look: "
            + "; ".join(dict.fromkeys(uri_notes))
            + ". The matching runtime permission still gates the "
            "rows; this says the code path exists.",
            uri_hits.evidence(),
            "Read only the provider your feature needs, with "
            "the permission declared and consented; drop dead "
            "URI constants."))

    finding = _method_rule(
        "AH134", "App-usage / notification reading APIs in dex",
        "The dex references UsageStatsManager queries or "
        "NotificationListenerService.getActiveNotifications: "
        "code that reads which apps the user runs, or the "
        "content of their notifications (OTPs included). "
        "Digital-wellbeing and notification-mirroring apps have "
        "a reason; ad SDKs quietly profiling app usage are the "
        "other common story.",
        "Collect usage/notification data only for a feature "
        "the user turned on, keep it on-device where possible, "
        "and say so in the privacy policy.",
        _SURVEILLANCE_APIS, per_file, hierarchy)
    if finding:
        findings.append(finding)

    finding = _method_rule(
        "AH144", "Location tracking APIs referenced in dex",
        "The dex references location APIs. Subscribing to "
        "requestLocationUpdates is the tracking shape — a stream "
        "of fixes, background included if the permission allows; "
        "a one-shot last-known/current fix is the softer version. "
        "Navigation and weather have a reason; an SDK quietly "
        "collecting where the user goes is the other story. "
        "Reference-level: it doesn't show the update interval, "
        "the accuracy, or whether updates ever stop.",
        "Request the coarsest accuracy and slowest interval the "
        "feature needs, stop updates when it ends, and keep "
        "background location out unless it's the product.",
        _LOCATION_APIS, per_file, hierarchy)
    if finding:
        findings.append(finding)

    finding = _method_rule(
        "AH145", "Accessibility input-injection APIs in dex",
        "The dex references accessibility actions that drive "
        "other apps' UI: performGlobalAction (back/home/recents), "
        "dispatchGesture, or AccessibilityNodeInfo.performAction "
        "clicks. AH020 grades declaring the service; this is the "
        "code pressing buttons in apps the user didn't touch. "
        "Automation and switch-access tools do this on purpose; "
        "banking trojans approve their own transfers with it.",
        "Inject input only for a feature the user explicitly "
        "turned on, and never into banking/payment flows.",
        _ACCESSIBILITY_ACTION_APIS, per_file, hierarchy)
    if finding:
        findings.append(finding)

    # AH146 overlay window. SYSTEM_ALERT_WINDOW (AH020) says the
    # app may draw over others; WindowManager.addView with an
    # overlay LayoutParams type in the same dex is the code
    # doing it. Either half alone is low: addView also serves
    # ordinary window plumbing, and the type constant alone may
    # be a dead reference. ViewGroup.addView is a different
    # owner and stays quiet.
    overlay_hits, overlay_severities, overlay_notes = _Hits(), [], []
    _OVERLAY_TYPES = {"TYPE_APPLICATION_OVERLAY", "TYPE_SYSTEM_ALERT",
                      "TYPE_PHONE"}
    for where, refs in per_file.items():
        types = sorted({
            name for owner, name in refs.fields
            if name in _OVERLAY_TYPES and
            "Landroid/view/WindowManager$LayoutParams;"
            in hierarchy.chain(owner)})
        add_view = any(
            name == "addView" and hierarchy.resolve(
                owner, name,
                {("Landroid/view/WindowManager;", name): None})
            for owner, name in refs.methods)
        for type_name in types:
            overlay_hits.add(
                "android.view.WindowManager.LayoutParams."
                + type_name, where)
        if add_view:
            overlay_hits.add(
                "android.view.WindowManager.addView", where)
        if types and add_view:
            overlay_severities.append("medium")
            overlay_notes.append(
                "WindowManager.addView and overlay window type "
                + "/".join(types)
                + " sit in the same dex: code that puts a window "
                "over other apps (chat heads and screen filters "
                "do this; fake login screens do too)")
        elif types or add_view:
            overlay_severities.append("low")
            overlay_notes.append(
                "an overlay window type is referenced without "
                "WindowManager.addView in the same dex"
                if types else
                "WindowManager.addView is referenced without an "
                "overlay window type in the same dex")
    if overlay_hits:
        findings.append(Finding(
            "AH146", _max_severity(overlay_severities),
            "Overlay window APIs referenced in dex",
            "Draw-over-other-apps surface: "
            + "; ".join(dict.fromkeys(overlay_notes)) + ".",
            overlay_hits.evidence(),
            "Draw over other apps only for a feature the user "
            "turned on; never overlay credential entry."))

    finding = _method_rule(
        "AH147", "Account credential APIs referenced in dex",
        "The dex references AccountManager credential APIs: "
        "getPassword / peekAuthToken read the stored secret, "
        "getAuthToken mints a token for an account, "
        "getAccounts(ByType) enumerates the user's accounts. "
        "Sync adapters and authenticators do this on purpose; "
        "an app harvesting account names for fingerprinting is "
        "the other common story.",
        "Touch only your own account type, and prefer a "
        "token flow over reading stored passwords.",
        _ACCOUNT_APIS, per_file, hierarchy)
    if finding:
        findings.append(finding)

    # AH152 tracking identifiers AH095 doesn't cover. The
    # ANDROID_ID constant only counts on Settings.Secure — an
    # app constant that shares the name is just a name (same
    # discipline as ALLOW_ALL_HOSTNAME_VERIFIER). Method half
    # goes through the usual owner+subclass resolution.
    id_hits, id_severities = _Hits(), []
    for where, refs in per_file.items():
        for owner, name in refs.methods:
            resolved = hierarchy.resolve(
                owner, name, _TRACKING_ID_APIS)
            if resolved is not None:
                id_hits.add(_evidence_api(owner, name, resolved),
                            where)
                id_severities.append(
                    _TRACKING_ID_APIS[(resolved, name)])
        for owner, name in refs.fields:
            if name == "ANDROID_ID" and \
                    "Landroid/provider/Settings$Secure;" in \
                    hierarchy.chain(owner):
                id_hits.add(
                    "android.provider.Settings.Secure.ANDROID_ID",
                    where)
                id_severities.append("low")
    if id_hits:
        findings.append(Finding(
            "AH152", _max_severity(id_severities),
            "Tracking identifier APIs referenced in dex",
            "The dex references advertising / app-set / Widevine "
            "or ANDROID_ID identifiers — the ids apps reach for "
            "to recognise a device across installs and apps. "
            "ANDROID_ID and the ad id are scoped and resettable, "
            "hence low; MediaDrm.getPropertyByteArray is medium "
            "because the property name isn't visible here and "
            "\"deviceUniqueId\" is a persistent hardware id that "
            "survives factory reset. Check which property is "
            "actually read before treating it as proven.",
            id_hits.evidence(),
            "Use an app-scoped random id stored locally; if you "
            "must use the ad id, honour limit-ad-tracking and "
            "say so in the privacy label."))

    finding = _method_rule(
        "AH153", "Audio/camera capture APIs referenced in dex",
        "The dex references capture APIs: AudioRecord."
        "startRecording / MediaRecorder.start is recording "
        "actually starting, setAudioSource is wiring it up, "
        "openCamera is the camera opening. CAMERA/RECORD_AUDIO "
        "(AH021) grade the permission declaration; this says "
        "the code path exists. Voice notes and camera features "
        "have a reason; an SDK recording in the background is "
        "the other story. Reference-level: it doesn't show "
        "whether capture runs only on a user tap.",
        "Capture only on an explicit user action with the "
        "system indicator visible, and stop when it ends.",
        _CAPTURE_APIS, per_file, hierarchy)
    if finding:
        findings.append(finding)

    finding = _method_rule(
        "AH154", "Installed-package enumeration APIs in dex",
        "The dex references PackageManager enumeration: "
        "getInstalledPackages/getInstalledApplications list "
        "everything on the device (banking-app detection and "
        "target selection look exactly like this), intent "
        "queries are the softer share-sheet version. "
        "QUERY_ALL_PACKAGES (AH020) says the app may look; "
        "this says the code does. Since Android 11 the full "
        "list is filtered unless that permission is held, so "
        "check whether the two ship together.",
        "Query only the packages/intents the feature needs "
        "via <queries>; don't inventory the device.",
        _PACKAGE_ENUM_APIS, per_file, hierarchy)
    if finding:
        findings.append(finding)

    finding = _method_rule(
        "AH155", "Wi-Fi/Bluetooth scan APIs referenced in dex",
        "The dex references Wi-Fi/Bluetooth scanning: "
        "getScanResults returns nearby BSSIDs, which place "
        "the user within metres — location by another name, "
        "and why Android gates scans behind location "
        "permission. Connected SSID/BSSID and starting a "
        "scan are the softer version. Indoor positioning and "
        "device pairing have a reason; quiet location "
        "collection without ACCESS_FINE_LOCATION is the "
        "other story.",
        "Scan only for a feature the user turned on, and "
        "don't upload BSSIDs as a location substitute.",
        _SCAN_APIS, per_file, hierarchy)
    if finding:
        findings.append(finding)

    # AH168 reflection access bypass: setAccessible paired with
    # getDeclared* in the same dex is medium, setAccessible
    # alone low (see table comment). Pairing is per-dex, same
    # discipline as AH146/AH133.
    refl_hits, refl_severities, refl_notes = _Hits(), [], []
    for where, refs in per_file.items():
        access = []
        for owner, name in refs.methods:
            resolved = hierarchy.resolve(
                owner, name, _REFLECTION_ACCESS_APIS)
            if resolved is not None:
                access.append(_evidence_api(owner, name, resolved))
        declared = []
        for owner, name in refs.methods:
            if name in ("getDeclaredField", "getDeclaredMethod",
                        "getDeclaredConstructor") \
                    and hierarchy.resolve(
                        owner, name,
                        {("Ljava/lang/Class;", name): None}):
                declared.append(f"java.lang.Class.{name}")
        for api in access:
            refl_hits.add(api, where)
        if access and declared:
            for api in sorted(set(declared)):
                refl_hits.add(api, where)
            refl_severities.append("medium")
            refl_notes.append(
                "setAccessible and getDeclared* sit in the same "
                "dex: code reaching for private/hidden members "
                "and switching access checks off")
        elif access:
            refl_severities.append("low")
            refl_notes.append(
                "setAccessible is referenced without getDeclared* "
                "in the same dex (serializers do this to their "
                "own models; the boolean argument isn't visible "
                "here either)")
    if refl_hits:
        findings.append(Finding(
            "AH168", _max_severity(refl_severities),
            "Reflection access-bypass APIs in dex",
            "Private-member access surface: "
            + "; ".join(dict.fromkeys(refl_notes))
            + ". Reference-level: it doesn't show whose members "
            "or whether the target is a hidden platform API.",
            refl_hits.evidence(),
            "Use public APIs; if reflection is for your own "
            "models, keep it scoped there and expect hidden-API "
            "enforcement to break the rest."))

    finding = _method_rule(
        "AH169", "VPN tunnel APIs referenced in dex",
        "The dex references VpnService APIs: Builder.establish() "
        "brings a VPN tunnel up, after which device traffic can "
        "route through this app; prepare() is the consent "
        "request. VPN/filter apps do this on purpose; an SDK "
        "quietly tunnelling traffic is the other story. "
        "Reference-level: it doesn't show where traffic goes.",
        "Tunnel only for a feature the user turned on, and say "
        "plainly where traffic is routed.",
        _VPN_APIS, per_file, hierarchy)
    if finding:
        findings.append(finding)

    finding = _method_rule(
        "AH170", "Keyguard-dismiss APIs referenced in dex",
        "The dex references lock-screen dismissal: "
        "requestDismissKeyguard asks the system to drop the "
        "keyguard for this app, disableKeyguard is the "
        "deprecated force version. Alarm/call apps have a "
        "reason; combined with an exported showWhenLocked "
        "activity (AH164) it's a surface other apps can push "
        "past the lock screen.",
        "Dismiss the keyguard only for a user-initiated "
        "alarm/call flow, never on a background trigger.",
        _KEYGUARD_APIS, per_file, hierarchy)
    if finding:
        findings.append(finding)

    finding = _method_rule(
        "AH171", "Private/secret key export APIs in dex",
        "The dex references PrivateKey/SecretKey.getEncoded(), "
        "which returns raw key bytes. Keys that can be read "
        "out can be copied out — AndroidKeyStore keys are "
        "non-exportable precisely so this returns null there, "
        "so a working call means the key lives in app memory. "
        "PublicKey.getEncoded() is normal sharing and isn't "
        "graded.",
        "Keep private/secret keys in AndroidKeyStore and use "
        "them through Cipher/Signature instead of exporting "
        "the bytes.",
        _KEY_EXPORT_APIS, per_file, hierarchy)
    if finding:
        findings.append(finding)

    # AH192 root/su shape: an exact su string constant paired
    # in one dex with command execution (AH090's APIs) is
    # medium; the string alone is low (root-check libraries
    # probe for su without running it). Substring "su" inside
    # a longer string never reaches root_strings.
    root_hits, root_severities, root_notes = _Hits(), [], []
    for where, refs in per_file.items():
        if not refs.root_strings:
            continue
        for text in sorted(refs.root_strings):
            root_hits.add(f'string "{text}"', where)
        executes = any(
            hierarchy.resolve(owner, name, _EXEC_APIS)
            for owner, name in refs.methods)
        if executes:
            root_severities.append("medium")
            root_notes.append(
                "su string and command execution sit in the "
                "same dex")
        else:
            root_severities.append("low")
            root_notes.append(
                "su string with no execution API in the same "
                "dex (root detection probes look like this)")
    if root_hits:
        findings.append(Finding(
            "AH192", _max_severity(root_severities),
            "Root (su) command strings in dex",
            "Root-execution surface: "
            + "; ".join(dict.fromkeys(root_notes))
            + ". Reference-level: it doesn't show the command "
            "actually ran, or that the device is rooted.",
            root_hits.evidence(),
            "Drop su execution; if this is a root check, keep "
            "it read-only and say so in the privacy label."))

    finding = _method_rule(
        "AH193", "Accessibility screen-reading APIs in dex",
        "The dex references accessibility tree reading "
        "(getRootInActiveWindow / findAccessibilityNodeInfos*): "
        "walking other apps' UI and searching it by text or "
        "view-id. That is the read half of the accessibility "
        "abuse shape -- OTPs, balances, chat content -- and "
        "needs an enabled accessibility service (AH020 grades "
        "declaring one; AH145 grades injecting input).",
        "Read the tree only for a user-enabled accessibility "
        "feature, and never harvest other apps' content.",
        _ACCESSIBILITY_READ_APIS, per_file, hierarchy)
    if finding:
        findings.append(finding)

    finding = _method_rule(
        "AH194", "Package hide/disable APIs in dex",
        "The dex references PackageManager state changes: "
        "setComponentEnabledSetting can hide the launcher "
        "icon (alias/icon switching does this too), while "
        "setApplicationEnabledSetting/deletePackage disable "
        "or remove other packages and need privileged "
        "permissions ordinary apps don't get. Hiding after "
        "install is a stalkerware/dropper shape; reference-"
        "level, it doesn't show which package was targeted.",
        "Don't hide the icon or touch other packages' state "
        "outside a device-owner feature the user enabled.",
        _PACKAGE_TAMPER_APIS, per_file, hierarchy)
    if finding:
        findings.append(finding)

    # AH195 uri-permission granting, paired per dex with the
    # write flag (see table comment).
    grant_hits, grant_severities, grant_notes = _Hits(), [], []
    for where, refs in per_file.items():
        apis = []
        for owner, name in refs.methods:
            resolved = hierarchy.resolve(
                owner, name, _GRANT_URI_APIS)
            if resolved is not None:
                apis.append(_evidence_api(owner, name, resolved))
        if not apis:
            continue
        for api in apis:
            grant_hits.add(api, where)
        write_flag = any(
            name == "FLAG_GRANT_WRITE_URI_PERMISSION"
            and owner in ("Landroid/content/Intent;",
                          "Landroid/content/Context;")
            for owner, name in refs.fields)
        if write_flag:
            grant_hits.add(
                "Intent.FLAG_GRANT_WRITE_URI_PERMISSION", where)
            grant_severities.append("medium")
            grant_notes.append(
                "grantUriPermission paired with the write flag "
                "in the same dex: another app gets write access "
                "to a provider URI")
        else:
            grant_severities.append("low")
            grant_notes.append(
                "grantUriPermission without the write flag in "
                "the same dex (read sharing is ordinary)")
    if grant_hits:
        findings.append(Finding(
            "AH195", _max_severity(grant_severities),
            "URI permission granting APIs in dex",
            "Provider access handed to other apps: "
            + "; ".join(dict.fromkeys(grant_notes))
            + ". Reference-level: pairing is per-dex, not a "
            "call site, and the URI/mode arguments aren't "
            "visible here.",
            grant_hits.evidence(),
            "Grant read-only, per-URI, short-lived access; "
            "revoke with revokeUriPermission when done."))

    # ---- AH200-AH203: paired shapes. One half alone is
    # ordinary code, both halves in one dex is the shape worth
    # a look. Pairing is per-dex co-occurrence, never a traced
    # call site, and every detail below says so.
    def apis_in(refs, table):
        out = []
        for owner, name in refs.methods:
            resolved = hierarchy.resolve(owner, name, table)
            if resolved is not None:
                out.append(_evidence_api(owner, name, resolved))
        return sorted(set(out))

    # AH200 predictable random.
    rand_hits, rand_severities, rand_notes = _Hits(), [], []
    for where, refs in per_file.items():
        seed = apis_in(refs, _RANDOM_SEED_APIS)
        sha1prng = (
            any(a.upper() == "SHA1PRNG" for a in refs.algo_strings)
            and hierarchy.has_method(
                refs, "Ljava/security/SecureRandom;", "getInstance"))
        if not seed and not sha1prng:
            continue
        for api in seed:
            rand_hits.add(api, where)
        if sha1prng:
            rand_hits.add(
                'SecureRandom.getInstance("SHA1PRNG")-shaped string',
                where)
            rand_severities.append("medium")
            rand_notes.append(
                "\"SHA1PRNG\" string and SecureRandom.getInstance "
                "in the same dex")
        else:
            rand_severities.append("low")
            rand_notes.append(
                "SecureRandom.setSeed with no SHA1PRNG string in "
                "the same dex (seed source not visible; modern "
                "Android supplements entropy, so this can be "
                "harmless)")
    if rand_hits:
        findings.append(Finding(
            "AH200", _max_severity(rand_severities),
            "Predictable-random shape in dex",
            "Randomness that may not be random: "
            + "; ".join(dict.fromkeys(rand_notes))
            + ". Reference-level: the seed bytes and which string "
            "reaches getInstance aren't visible here. Keys/tokens "
            "from a seeded PRNG are guessable; a fixed test seed "
            "in a library is not.",
            rand_hits.evidence(),
            "Use SecureRandom with no explicit seed (or "
            "AndroidKeyStore) for anything security-shaped; "
            "drop SHA1PRNG."))

    # AH201 zip extraction.
    zip_hits, zip_severities, zip_notes = _Hits(), [], []
    for where, refs in per_file.items():
        entries = apis_in(refs, _ZIP_ENTRY_APIS)
        if not entries:
            continue
        writes = apis_in(refs, _ZIP_WRITE_APIS)
        for api in entries + writes:
            zip_hits.add(api, where)
        if writes:
            zip_severities.append("medium")
            zip_notes.append(
                "zip entry reading and file writing in the same "
                "dex (zip-slip shape)")
        else:
            zip_severities.append("low")
            zip_notes.append(
                "zip entry reading with no file-write sink in "
                "the same dex")
    if zip_hits:
        findings.append(Finding(
            "AH201", _max_severity(zip_severities),
            "Zip extraction APIs in dex",
            "Archive entries turned into files: "
            + "; ".join(dict.fromkeys(zip_notes))
            + ". Reference-level: it doesn't show whether entry "
            "names are canonicalized, so a careful extractor "
            "and a zip-slip look the same from here. Entry "
            "names like ../../ are the attack; check that path "
            "join.",
            zip_hits.evidence(),
            "Canonicalize each entry path and reject anything "
            "that escapes the target directory before writing."))

    # AH202 intent-fed WebView. Neither half alone fires.
    wv_hits = _Hits()
    for where, refs in per_file.items():
        loads = apis_in(refs, _WEBVIEW_LOAD_APIS)
        reads = apis_in(refs, _INTENT_READ_APIS)
        if loads and reads:
            for api in loads + reads:
                wv_hits.add(api, where)
    if wv_hits:
        findings.append(Finding(
            "AH202", "medium",
            "WebView load + intent read in same dex",
            "WebView.loadUrl/loadDataWithBaseURL and intent "
            "extra/data reading sit in the same dex: the shape "
            "where an exported activity takes a url from an "
            "intent and loads it, JS bridge and all (AH092 "
            "grades the bridge). Pairing is per-dex "
            "co-occurrence, not data flow -- the loaded url may "
            "be a hardcoded constant and the extra may be a "
            "title. Check what actually reaches loadUrl.",
            wv_hits.evidence(),
            "Allowlist hosts before loading intent-supplied "
            "urls, or don't load them in a bridged WebView."))

    # AH203 call-state watching + recording.
    call_hits, call_severities, call_notes = _Hits(), [], []
    for where, refs in per_file.items():
        state = apis_in(refs, _CALL_STATE_APIS)
        if not state:
            continue
        record = apis_in(refs, _RECORD_START_APIS)
        for api in state + record:
            call_hits.add(api, where)
        if record:
            call_severities.append("medium")
            call_notes.append(
                "call-state watching and a recorder starting "
                "in the same dex (call-recording shape)")
        else:
            call_severities.append("low")
            call_notes.append(
                "call-state watching with no recorder start in "
                "the same dex (pause-on-call looks like this)")
    if call_hits:
        findings.append(Finding(
            "AH203", _max_severity(call_severities),
            "Call-state / call-recording shape in dex",
            "Phone call state: "
            + "; ".join(dict.fromkeys(call_notes))
            + ". Reference-level: the audio source argument "
            "(VOICE_CALL vs MIC) and user consent aren't "
            "visible here, and pairing is per-dex, not a call "
            "site.",
            call_hits.evidence(),
            "Record only with explicit consent and a visible "
            "indicator; drop call-state watching you don't "
            "need."))

    # ---- AH204-AH207: same paired-shape deal. AH207 is the
    # odd one: the second half is an absence (no CryptoObject
    # next to authenticate), so its detail says exactly that.

    # AH204 intent forwarding. Neither half alone fires.
    fwd_hits = _Hits()
    for where, refs in per_file.items():
        reads = apis_in(refs, _INTENT_OBJECT_READ_APIS)
        launches = apis_in(refs, _COMPONENT_LAUNCH_APIS)
        if reads and launches:
            for api in reads + launches:
                fwd_hits.add(api, where)
    if fwd_hits:
        findings.append(Finding(
            "AH204", "medium",
            "Intent-object read + component launch in same dex",
            "getParcelableExtra/getSerializableExtra and a "
            "startActivity/startService/startForegroundService/"
            "sendBroadcast sit in "
            "the same dex: the intent-redirection shape, where "
            "an exported component takes an Intent object from "
            "the caller and launches it with its own identity, "
            "non-exported targets included. Pairing is per-dex "
            "co-occurrence, not data flow -- the extra may be "
            "the app's own model object and the launch its own "
            "screen. Check whether a caller-supplied intent or "
            "component reaches the launch, and whether the "
            "receiving component is exported.",
            fwd_hits.evidence(),
            "Never launch a caller-supplied intent as-is; "
            "allowlist target components, or strip the "
            "component/grant flags before forwarding."))

    # AH205 plaintext credential storage shape.
    prefs_hits, prefs_severities, prefs_notes = _Hits(), [], []
    for where, refs in per_file.items():
        typed = apis_in(refs, _TEXT_INPUT_APIS)
        writes = apis_in(refs, _PREFS_WRITE_APIS)
        if not (typed and writes):
            continue
        encrypted = apis_in(refs, _ENCRYPTED_PREFS_APIS)
        for api in typed + writes + encrypted:
            prefs_hits.add(api, where)
        if encrypted:
            prefs_severities.append("low")
            prefs_notes.append(
                "text input read and SharedPreferences write, "
                "but EncryptedSharedPreferences/MasterKey is "
                "in the same dex, so the sink may be the "
                "encrypted one (the editor ref looks the same)")
        else:
            prefs_severities.append("medium")
            prefs_notes.append(
                "text input read and SharedPreferences string "
                "write in the same dex, no "
                "EncryptedSharedPreferences/MasterKey in that "
                "dex (plaintext credential storage shape)")
    if prefs_hits:
        findings.append(Finding(
            "AH205", _max_severity(prefs_severities),
            "Text input + SharedPreferences write in dex",
            "What the user typed, stored: "
            + "; ".join(dict.fromkeys(prefs_notes))
            + ". Reference-level: the EditText may be a search "
            "box, the putString may store a theme name, and "
            "pairing is per-dex, not a call site. If a password "
            "or token goes through here it sits in a plaintext "
            "xml file in the app sandbox.",
            prefs_hits.evidence(),
            "Keep credentials in EncryptedSharedPreferences / "
            "AndroidKeyStore, or don't store them at all; "
            "session tokens belong in encrypted storage."))

    # AH206 DownloadManager with headers / public destination.
    dl_hits, dl_severities, dl_notes = _Hits(), [], []
    for where, refs in per_file.items():
        enqueue = apis_in(refs, _DOWNLOAD_APIS)
        if not enqueue:
            continue
        request = apis_in(refs, _DOWNLOAD_REQUEST_APIS)
        for api in enqueue + request:
            dl_hits.add(api, where)
        if any("addRequestHeader" in api for api in request):
            dl_severities.append("medium")
            dl_notes.append(
                "DownloadManager.enqueue and addRequestHeader "
                "in the same dex (credentialed download shape; "
                "the header name/value aren't visible here)")
        if any("setDestinationInExternalPublicDir" in api
               for api in request):
            dl_severities.append("medium")
            dl_notes.append(
                "download destination is a public external "
                "directory, readable by other apps")
        if not request:
            dl_severities.append("low")
            dl_notes.append(
                "DownloadManager.enqueue with no request "
                "header or public destination in the same dex "
                "(destination not visible here)")
    if dl_hits:
        findings.append(Finding(
            "AH206", _max_severity(dl_severities),
            "DownloadManager download in dex",
            "System downloads: "
            + "; ".join(dict.fromkeys(dl_notes))
            + ". Reference-level: pairing is per-dex, and the "
            "url, header values and exact destination aren't "
            "visible here. A credential header on a download "
            "also lands in the downloads provider database.",
            dl_hits.evidence(),
            "Download credentialed files yourself into "
            "app-private storage; public directories are for "
            "files meant to be shared."))

    # AH207 biometric authenticate with no CryptoObject.
    bio_hits = _Hits()
    for where, refs in per_file.items():
        auth = apis_in(refs, _BIOMETRIC_AUTH_APIS)
        if auth and not apis_in(refs, _CRYPTO_OBJECT_APIS):
            for api in auth:
                bio_hits.add(api, where)
    if bio_hits:
        findings.append(Finding(
            "AH207", "medium",
            "Biometric authenticate with no CryptoObject in dex",
            "BiometricPrompt.authenticate is referenced and "
            "no CryptoObject is constructed in the same dex: "
            "the prompt result is a boolean the app checks, "
            "not a keystore key being unlocked, so hooking "
            "the success callback (or flipping the branch) "
            "skips the fingerprint entirely. Reference-level: "
            "the CryptoObject may be built in another dex, "
            "and a prompt that only gates a UI screen is a "
            "smaller deal than one guarding keys or payments. "
            "Check what success actually unlocks.",
            bio_hits.evidence(),
            "Bind authentication to a CryptoObject wrapping "
            "an AndroidKeyStore key that requires user "
            "authentication, so success is cryptographic, "
            "not a callback."))

    return findings
