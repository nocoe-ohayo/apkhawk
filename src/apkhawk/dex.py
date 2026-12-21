"""DEX API-reference scanning (AH090-AH096).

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


class DexError(ValueError):
    """The blob claims to be a dex but its tables don't parse."""


@dataclass
class DexRefs:
    methods: set[tuple[str, str]] = field(default_factory=set)   # (owner, name)
    fields: set[tuple[str, str]] = field(default_factory=set)    # (owner, name)
    types: set[str] = field(default_factory=set)                 # descriptors
    # descriptor -> interfaces it implements (defined classes only)
    implements: dict[str, set[str]] = field(default_factory=dict)
    # short strings that matched the weak-crypto watchlist, verbatim
    algo_strings: set[str] = field(default_factory=set)
    string_count: int = 0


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

    string_ids_off = _section(blob, string_ids_size, string_ids_off, 4,
                              "string_ids")
    type_ids_off = _section(blob, type_ids_size, type_ids_off, 4, "type_ids")
    field_ids_off = _section(blob, field_ids_size, field_ids_off, 8,
                             "field_ids")
    method_ids_off = _section(blob, method_ids_size, method_ids_off, 8,
                              "method_ids")
    class_defs_off = _section(blob, class_defs_size, class_defs_off, 32,
                              "class_defs")

    string_offsets = struct.unpack_from(f"<{string_ids_size}I", blob,
                                        string_ids_off) \
        if string_ids_size else ()

    cache: dict[int, str] = {}

    def string_at(idx: int) -> str:
        if idx in cache:
            return cache[idx]
        if idx >= len(string_offsets):
            raise DexError(f"string index {idx} out of range")
        off = string_offsets[idx]
        if off >= len(blob):
            raise DexError(f"string offset {off} out of bounds")
        _utf16_len, pos = _uleb128(blob, off)
        end = blob.find(b"\x00", pos, pos + _MAX_STRING_SCAN)
        if end == -1:
            # Absurdly long string: not a descriptor/name we match
            # on. Empty string simply never matches a rule.
            text = ""
        else:
            # MUTF-8: plain utf-8 decoding with replacement is fine
            # for the ASCII descriptors/names we compare against.
            text = blob[pos:end].decode("utf-8", errors="replace")
        cache[idx] = text
        return text

    refs = DexRefs(string_count=string_ids_size)

    # Weak-crypto watchlist: compare raw bytes of short strings, no
    # decode of the whole string table. The utf16 length prefix lets
    # us skip long strings without even looking for the NUL.
    for off in string_offsets:
        if off >= len(blob):
            raise DexError(f"string offset {off} out of bounds")
        try:
            utf16_len, pos = _uleb128(blob, off)
        except DexError:
            raise
        if utf16_len > _MAX_ALGO_STRING:
            continue
        end = blob.find(b"\x00", pos, pos + _MAX_ALGO_STRING + 1)
        if end == -1:
            continue
        raw = blob[pos:end]
        if _is_weak_algo_string(raw):
            refs.algo_strings.add(raw.decode("ascii", errors="replace"))

    type_descriptors: list[str] = []
    for i in range(type_ids_size):
        (descriptor_idx,) = struct.unpack_from(
            "<I", blob, type_ids_off + 4 * i)
        descriptor = string_at(descriptor_idx)
        type_descriptors.append(descriptor)
        if descriptor:
            refs.types.add(descriptor)

    def type_at(idx: int) -> str:
        if idx >= len(type_descriptors):
            raise DexError(f"type index {idx} out of range")
        return type_descriptors[idx]

    for i in range(field_ids_size):
        class_idx, _type_idx, name_idx = struct.unpack_from(
            "<HHI", blob, field_ids_off + 8 * i)
        refs.fields.add((type_at(class_idx), string_at(name_idx)))

    for i in range(method_ids_size):
        class_idx, _proto_idx, name_idx = struct.unpack_from(
            "<HHI", blob, method_ids_off + 8 * i)
        refs.methods.add((type_at(class_idx), string_at(name_idx)))

    # Defined classes and the interfaces they implement. This is how
    # a custom TrustManager is spotted precisely: the type alone
    # shows up in any OkHttp app's proto table, but a class in *this*
    # dex implementing X509TrustManager is a deliberate act.
    for i in range(class_defs_size):
        (class_idx, _access, _super_idx, interfaces_off) = \
            struct.unpack_from("<IIII", blob, class_defs_off + 32 * i)
        if not interfaces_off:
            continue
        if interfaces_off + 4 > len(blob):
            raise DexError("interfaces list out of bounds")
        (count,) = struct.unpack_from("<I", blob, interfaces_off)
        if count > (len(blob) - interfaces_off - 4) // 2:
            raise DexError("interfaces list out of bounds")
        ifaces = set()
        for j in range(count):
            (type_idx,) = struct.unpack_from(
                "<H", blob, interfaces_off + 4 + 2 * j)
            ifaces.add(type_at(type_idx))
        if ifaces:
            refs.implements.setdefault(type_at(class_idx), set()) \
                .update(ifaces)
    return refs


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
_CIPHER_WEAK_PREFIXES = (b"DES/", b"DESEDE/", b"RC4/", b"ARCFOUR/")
_DIGEST_WEAK = {b"MD5", b"SHA1", b"SHA-1"}


def _is_weak_algo_string(raw: bytes) -> bool:
    upper = raw.upper()
    if upper in _CIPHER_WEAK or upper in _DIGEST_WEAK:
        return True
    if upper.startswith(_CIPHER_WEAK_PREFIXES):
        return True
    # AES/ECB/... (but not RSA/ECB/...)
    return upper.startswith(b"AES/") and b"/ECB" in upper


def _classify_algo(text: str) -> str:
    """'cipher' | 'digest' for a watchlist string."""
    return "digest" if text.upper().encode() in _DIGEST_WEAK else "cipher"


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
    # PathClassLoader is what plugin frameworks use, but also shows
    # up in perfectly ordinary library loading. Low on its own.
    ("Ldalvik/system/PathClassLoader;", "<init>"): "low",
}
_DEVICE_ID_APIS = {
    ("Landroid/telephony/TelephonyManager;", "getDeviceId"): "medium",
    ("Landroid/telephony/TelephonyManager;", "getImei"): "medium",
    ("Landroid/telephony/TelephonyManager;", "getMeid"): "medium",
    ("Landroid/telephony/TelephonyManager;", "getSubscriberId"): "medium",
    ("Landroid/telephony/TelephonyManager;", "getSimSerialNumber"): "medium",
    ("Landroid/telephony/TelephonyManager;", "getLine1Number"): "medium",
    ("Landroid/os/Build;", "getSerial"): "medium",
    ("Landroid/net/wifi/WifiInfo;", "getMacAddress"): "low",
    ("Landroid/bluetooth/BluetoothAdapter;", "getAddress"): "low",
}
_DESERIALIZE_APIS = {
    ("Ljava/io/ObjectInputStream;", "readObject"): "medium",
    ("Ljava/beans/XMLDecoder;", "readObject"): "medium",
}

# Library implementations of the TLS interfaces that are the
# platform behaviour, not a shortcut: OkHttp ships its own
# HostnameVerifier in every app that uses it, and flagging that
# would make AH094 fire on half the Play Store. (Verified against
# real APKs — this was the first false positive the rule produced.)
_KNOWN_GOOD_TLS_IMPLS = {
    "Lokhttp3/internal/tls/OkHostnameVerifier;",
    "Lcom/android/org/conscrypt/TrustManagerImpl;",
}

_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _max_severity(severities) -> str:
    return max(severities, key=lambda s: _SEVERITY_RANK[s])


def _method_rule(rule_id, title, detail, remediation, table, per_file):
    hits = _Hits()
    severities = []
    for where, refs in per_file.items():
        for (owner, name), severity in table.items():
            if (owner, name) in refs.methods:
                hits.add(_pretty(owner, name), where)
                severities.append(severity)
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

    finding = _method_rule(
        "AH090", "Command execution APIs referenced in dex",
        "The dex references Runtime.exec / ProcessBuilder. Sometimes "
        "that's a root check or a ping; sometimes it's a shell waiting "
        "for input it shouldn't trust. Reference-level signal: it "
        "doesn't prove the call is reachable, so go read the call site.",
        "Avoid shelling out; if you must, never build the command "
        "from untrusted input.",
        _EXEC_APIS, per_file)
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
        _DYNLOAD_APIS, per_file)
    if finding:
        findings.append(finding)

    # AH092 WebView. setJavaScriptEnabled on its own is not a
    # finding — half the WebViews on earth enable JS legitimately.
    # The bridge (addJavascriptInterface) is the risky part, and it
    # gets worse when JS is enabled in the same app; the file-url
    # access setters are dangerous regardless.
    bridge, js_enabled, file_access = _Hits(), False, _Hits()
    for where, refs in per_file.items():
        if ("Landroid/webkit/WebView;", "addJavascriptInterface") \
                in refs.methods:
            bridge.add("android.webkit.WebView.addJavascriptInterface",
                       where)
        if ("Landroid/webkit/WebSettings;", "setJavaScriptEnabled") \
                in refs.methods:
            js_enabled = True
        for setter in ("setAllowUniversalAccessFromFileURLs",
                       "setAllowFileAccessFromFileURLs"):
            if ("Landroid/webkit/WebSettings;", setter) in refs.methods:
                file_access.add(f"android.webkit.WebSettings.{setter}",
                                where)
    if bridge or file_access:
        hits = _Hits()
        hits.apis.update(bridge.apis)
        hits.apis.update(file_access.apis)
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
    for where, refs in per_file.items():
        cipher = ("Ljavax/crypto/Cipher;", "getInstance") in refs.methods
        digest = ("Ljava/security/MessageDigest;", "getInstance") \
            in refs.methods
        # "AES" and "aes" in one dex are one piece of evidence
        seen_algos = set()
        for algo in sorted(refs.algo_strings):
            if algo.upper() in seen_algos:
                continue
            seen_algos.add(algo.upper())
            if _classify_algo(algo) == "cipher" and cipher:
                cipher_hits.add(
                    f'Cipher.getInstance("{algo}")-shaped string', where)
            elif _classify_algo(algo) == "digest" and digest:
                digest_hits.add(
                    f'MessageDigest.getInstance("{algo}")-shaped string',
                    where)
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
                       "Android) don't protect data. ")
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
        if ("Landroid/webkit/SslErrorHandler;", "proceed") in refs.methods:
            tls_hits.add("android.webkit.SslErrorHandler.proceed", where)
            tls_severities.append("high")
            tls_notes.append(
                "SslErrorHandler.proceed() tells the WebView to load "
                "the page despite the certificate error")
        for (owner, name) in refs.fields:
            if name == "ALLOW_ALL_HOSTNAME_VERIFIER":
                tls_hits.add(_pretty(owner, name), where)
                tls_severities.append("high")
                tls_notes.append(
                    "ALLOW_ALL_HOSTNAME_VERIFIER accepts any hostname")
        for descriptor in refs.types:
            if descriptor.endswith("/NoopHostnameVerifier;"):
                tls_hits.add(
                    descriptor[1:-1].replace("/", "."), where)
                tls_severities.append("medium")
                tls_notes.append(
                    "NoopHostnameVerifier accepts any hostname")
        for cls, ifaces in refs.implements.items():
            if cls in _KNOWN_GOOD_TLS_IMPLS:
                continue
            for iface in sorted(ifaces):
                if iface in ("Ljavax/net/ssl/X509TrustManager;",
                             "Ljavax/net/ssl/HostnameVerifier;"):
                    tls_hits.add(
                        f"{cls[1:-1].replace('/', '.')} implements "
                        f"{iface[1:-1].replace('/', '.')}", where)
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
        _DEVICE_ID_APIS, per_file)
    if finding:
        findings.append(finding)

    finding = _method_rule(
        "AH096", "Java deserialization APIs referenced in dex",
        "The dex references ObjectInputStream.readObject. Deserializing "
        "untrusted bytes is a classic remote-code-execution shape if "
        "any gadget chain is on the classpath.",
        "Don't deserialize untrusted input; use a data format "
        "(JSON/protobuf) with explicit schemas.",
        _DESERIALIZE_APIS, per_file)
    if finding:
        findings.append(finding)

    return findings
