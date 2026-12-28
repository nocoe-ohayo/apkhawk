"""Top-level scanning: open the APK (it's just a zip), parse the manifest,
run the checks, then look at the bits around the manifest — network
security config, signing, bundled secrets.

.IPA files go through here too (also just a zip): Info.plist instead
of AndroidManifest.xml, ATS/entitlements instead of exported
components, same secret/endpoint pass over the bundle.

The APK/IPA is untrusted input, so every decompression path here is
budgeted: a 200 KiB zip must not turn into gigabytes of RAM in CI.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import io
import ipaddress
import json
import plistlib
import re
import struct
import zipfile
import zlib
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Callable, NamedTuple
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from .arsc import ArscError, parse_resources
from .axml import AxmlError, parse_xml_bytes
from .checks import run_manifest_checks
from .dex import DexError, dex_findings, parse_dex
from .elf import (EM_AARCH64, EM_X86_64, ET_DYN, ET_EXEC, PAGE_16K,
                  PF_W, PF_X, PT_GNU_RELRO, PT_LOAD, ElfError,
                  ElfInfo, elf_info, read_ehdr, read_segments)
from .manifest import manifest_from_tree
from .models import Component, Finding, Manifest, ScanResult, as_bool
from .x509 import parse_certificate, parse_pkcs7

# Decompression budgets. Per-entry caps alone don't stop a zip bomb
# made of many medium entries, so the secrets/NSC scans also share a
# running total and stop (loudly, via metadata) when it's spent.
_MAX_MANIFEST_BYTES = 16 * 1024 * 1024
_MAX_NSC_BYTES = 1024 * 1024
# was 64 files, which is nothing: 64 dummy res/xml files and the
# real config never got looked at. budget bytes instead, file count
# is just a backstop now
_MAX_NSC_FILES = 4096
_MAX_NSC_TOTAL_BYTES = 32 * 1024 * 1024
_MAX_SIGNING_FILE_BYTES = 4 * 1024 * 1024
_MAX_ENTRY_SCAN = 64 * 1024 * 1024       # per entry, streamed
_MAX_TOTAL_SCAN = 256 * 1024 * 1024      # all entries, secrets+http
_MAX_ENTRIES = 100_000
_MAX_NESTED_BYTES = 8 * 1024 * 1024      # nested zip/jar/apk entry
_MAX_DEX_TOTAL = 128 * 1024 * 1024       # all dex entries, API scan
_CHUNK = 1024 * 1024
# Regex matches straddling a chunk boundary. 8KiB was not enough:
# a JWT longer than the overlap that started before the boundary
# and ended after it matched in neither chunk. 64KiB covers any
# realistic token; the rescan cost is ~6% of the chunk.
_OVERLAP = 64 * 1024

# Media we skip only when the magic bytes agree with the suffix —
# a secret renamed to .png is exactly the trick this defeats.
_MEDIA_MAGIC: list[tuple[tuple[str, ...], tuple[bytes, ...]]] = [
    ((".png",), (b"\x89PNG\r\n\x1a\n",)),
    ((".jpg", ".jpeg"), (b"\xff\xd8\xff",)),
    ((".gif",), (b"GIF87a", b"GIF89a")),
    ((".webp",), (b"RIFF",)),
    ((".mp3",), (b"ID3", b"\xff\xfb", b"\xff\xf3", b"\xff\xf2")),
    ((".ogg",), (b"OggS",)),
    ((".ttf",), (b"\x00\x01\x00\x00", b"true")),
    ((".otf",), (b"OTTO",)),
    ((".woff",), (b"wOFF",)),
    ((".woff2",), (b"wOF2",)),
    ((".mp4",), (b"ftyp",)),  # at offset 4, handled below
]

class SecretPattern(NamedTuple):
    """One credential shape. `severity` is per-pattern, not per-rule:
    a Stripe test key and a Stripe live key share AH057 but are not
    the same story, and a hardcoded JWT (AH058) may be expired or
    public, so it starts at medium. `shaped=False` marks the generic
    AH055 assignment patterns, which need a key *name* next to the
    value and so don't apply to bare manifest meta-data values.
    `validator` gets the whole match and can veto shapes that regex
    alone can't tell from noise (a JWT whose header isn't JSON, a
    basic-auth URL pointing at example.com)."""

    rule_id: str
    label: str
    pattern: re.Pattern[bytes]
    severity: str = "high"
    shaped: bool = True
    validator: Callable[[re.Match[bytes]], bool] | None = None
    note: str = ""


def _b64url_json(segment: bytes) -> dict | None:
    try:
        padded = segment + b"=" * (-len(segment) % 4)
        decoded = base64.urlsafe_b64decode(padded)
        value = json.loads(decoded.decode("utf-8"))
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None
    return value if isinstance(value, dict) else None


def _valid_jwt(match: re.Match[bytes]) -> bool:
    """eyJ... . ... . ... is only a JWT if the first two segments
    actually decode to JSON objects and the header names an alg.
    Random base64-ish dex strings starting with eyJ fail here, which
    is most of the false-positive control for AH058. The jwt.io demo
    token (sub=1234567890, name=John Doe) is documentation, not a
    leaked credential, so it is vetoed too."""
    parts = match.group(0).split(b".")
    if len(parts) != 3:
        return False
    header = _b64url_json(parts[0])
    payload = _b64url_json(parts[1])
    if not header or not payload or "alg" not in header:
        return False
    if (str(payload.get("sub")) == "1234567890"
            and payload.get("name") == "John Doe"):
        return False
    return True


def _valid_basic_auth_url(match: re.Match[bytes]) -> bool:
    """Veto documentation URLs: example hosts, placeholder passwords,
    and template values (${...}, %s, {{...}}) that a build step was
    supposed to substitute."""
    whole = match.group(0).lower()
    password = (match.group(1) or b"").lower()
    if b"example." in whole or b"example-" in whole:
        return False
    if password.startswith((b"${", b"{{", b"%", b"<")):
        return False
    return password not in (b"password", b"passwd", b"secret",
                            b"changeme", b"xxxx", b"your-password")


def _valid_generic_value(match: re.Match[bytes]) -> bool:
    """AH055 values that are one repeated character or use almost no
    alphabet (aaaaaaaaaaaa, abcabcabcabc) are fixtures and masks,
    not credentials. Quoted values may carry symbols now, so also
    veto the obvious non-secrets that shape lets in: URLs, dotted
    package/class names, and config filenames."""
    secret = next((g for g in match.groups() if g), b"")
    if len(set(secret.lower())) < 4:
        return False
    if b"://" in secret:
        return False
    if re.fullmatch(rb"[a-z][a-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+",
                    secret):
        return False
    return not secret.lower().endswith(
        (b".xml", b".json", b".properties", b".yaml", b".yml",
         b".txt", b".gradle", b".keystore", b".jks"))


# Rule ids: AH050-AH056 are the original secret block; AH057-AH059
# extend it (AH060+ is signing, AH070+ network config, AH080
# incomplete-scan). Within AH057 the label names the vendor, so a
# report still says exactly what shape was found.
_SECRET_PATTERNS: list[SecretPattern] = [
    SecretPattern("AH050", "AWS access key id",
                  re.compile(rb"(?<![0-9A-Z])(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}(?![0-9A-Z])")),
    # AIza... is both a Google API key and the Firebase web/Android
    # API key from google-services.json. The latter is designed to
    # ship; context (file name, meta-data name) downgrades it to low
    # with a restrict-it note instead of crying "leaked secret".
    SecretPattern("AH051", "Google/Firebase API key",
                  re.compile(rb"(?<![0-9A-Za-z_\-])AIza[0-9A-Za-z_\-]{35}(?![0-9A-Za-z_\-])")),
    SecretPattern("AH052", "Private key block",
                  re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----")),
    SecretPattern("AH053", "Slack token",
                  re.compile(rb"xox[baprs]-[0-9A-Za-z-]{10,}")),
    SecretPattern("AH053", "Slack app token",
                  re.compile(rb"xapp-[0-9A-Za-z-]{10,}")),
    SecretPattern("AH054", "GitHub token",
                  re.compile(rb"gh[pousr]_[0-9A-Za-z]{36,}")),
    SecretPattern("AH054", "GitHub fine-grained token",
                  re.compile(rb"github_pat_[0-9A-Za-z_]{50,}")),
    # ---- AH057: vendor tokens with distinctive shapes -------------
    # Stripe publishable keys (pk_live_/pk_test_) are deliberately
    # absent: they are designed to ship in client code. Only the
    # secret/restricted keys (sk_/rk_) are findings, and test-mode
    # keys are medium — real credential, fake money.
    SecretPattern("AH057", "Stripe live secret key",
                  re.compile(rb"(?<![0-9A-Za-z_])(?:sk|rk)_live_[0-9A-Za-z]{16,}")),
    SecretPattern("AH057", "Stripe test secret key",
                  re.compile(rb"(?<![0-9A-Za-z_])(?:sk|rk)_test_[0-9A-Za-z]{16,}"),
                  severity="medium",
                  note="This is a test-mode key: no real charges, but "
                       "it still shouldn't ship and often sits next "
                       "to the live one."),
    SecretPattern("AH057", "Telegram bot token",
                  re.compile(rb"(?<![0-9])[0-9]{8,10}:AA[0-9A-Za-z_\-]{32,34}(?![0-9A-Za-z_\-])")),
    SecretPattern("AH057", "Firebase Cloud Messaging server key",
                  re.compile(rb"AAAA[0-9A-Za-z_\-]{7}:APA91b[0-9A-Za-z_\-]{80,}")),
    SecretPattern("AH057", "Google OAuth client secret",
                  re.compile(rb"GOCSPX-[0-9A-Za-z_\-]{20,}")),
    SecretPattern("AH057", "SendGrid API key",
                  re.compile(rb"(?<![0-9A-Za-z_])SG\.[0-9A-Za-z_\-]{16,32}\.[0-9A-Za-z_\-]{32,64}(?![0-9A-Za-z_\-])")),
    SecretPattern("AH057", "Mailgun API key",
                  re.compile(rb"(?<![0-9A-Za-z_\-])key-[0-9a-f]{32}(?![0-9a-f])")),
    SecretPattern("AH057", "Twilio API key",
                  re.compile(rb"(?<![0-9A-Za-z])SK[0-9a-f]{32}(?![0-9a-f])")),
    SecretPattern("AH057", "Square access token",
                  re.compile(rb"sq0(?:atp|csp)-[0-9A-Za-z_\-]{22,}")),
    SecretPattern("AH057", "Shopify access token",
                  re.compile(rb"shp(?:at|ca|pa|ss)_[0-9a-fA-F]{32}(?![0-9a-fA-F])")),
    SecretPattern("AH057", "npm access token",
                  re.compile(rb"(?<![0-9A-Za-z_])npm_[0-9A-Za-z]{36}(?![0-9A-Za-z])")),
    SecretPattern("AH057", "PyPI upload token",
                  re.compile(rb"pypi-AgEIcHlwaS5vcmc[0-9A-Za-z_\-]{50,}")),
    SecretPattern("AH057", "GitLab personal access token",
                  re.compile(rb"(?<![0-9A-Za-z_])glpat-[0-9A-Za-z_\-]{20}(?![0-9A-Za-z_\-])")),
    SecretPattern("AH057", "Anthropic API key",
                  re.compile(rb"sk-ant-(?:api[0-9]{2}-)?[0-9A-Za-z_\-]{40,}")),
    # OpenAI legacy keys carry a T3BlbkFJ marker mid-key; requiring
    # it (or the sk-proj- prefix) keeps generic sk-... strings out.
    SecretPattern("AH057", "OpenAI API key",
                  re.compile(rb"sk-(?:proj-[0-9A-Za-z_\-]{40,}|[0-9A-Za-z]{20}T3BlbkFJ[0-9A-Za-z]{20})")),
    SecretPattern("AH057", "Hugging Face access token",
                  re.compile(rb"(?<![0-9A-Za-z_])hf_[0-9A-Za-z]{34}(?![0-9A-Za-z])")),
    SecretPattern("AH057", "age secret key",
                  re.compile(rb"AGE-SECRET-KEY-1[0-9A-Z]{58}")),
    # ---- AH058: hardcoded JWT --------------------------------------
    SecretPattern("AH058", "Hardcoded JWT",
                  re.compile(rb"(?<![0-9A-Za-z_\-])eyJ[0-9A-Za-z_\-]{10,}\."
                             rb"[0-9A-Za-z_\-]{10,}\.[0-9A-Za-z_\-]{10,}"
                             rb"(?![0-9A-Za-z_\-])"),
                  severity="medium", validator=_valid_jwt,
                  note="A JWT baked into the APK can be replayed until "
                       "it expires; check its exp/scope claims and "
                       "whether it was meant to be public."),
    # ---- AH059: credentials embedded in URLs ------------------------
    # The capture group is the secret part, so evidence redacts to
    # its first four characters instead of a useless "http***".
    SecretPattern("AH059", "Slack webhook URL",
                  re.compile(rb"https://hooks\.slack\.com/services/"
                             rb"T[0-9A-Z]{8,}/B[0-9A-Z]{8,}/([0-9A-Za-z]{24})")),
    SecretPattern("AH059", "Discord webhook URL",
                  re.compile(rb"https?://(?:discord\.com|discordapp\.com)"
                             rb"/api/webhooks/[0-9]{17,20}/([0-9A-Za-z_\-]{60,})")),
    SecretPattern("AH059", "Firebase database auth token in URL",
                  re.compile(rb"https://[0-9a-z\-]+\.(?:firebaseio\.com|"
                             rb"firebasedatabase\.app)/[^\s\"'<>]*[?&]auth="
                             rb"([0-9A-Za-z_.\-]{20,})")),
    SecretPattern("AH059", "Password embedded in URL",
                  re.compile(rb"(?i)https?://[^\s/@:\"'<>]+:([^\s/@\"'<>]{4,})@"
                             rb"(?:[A-Za-z0-9\-]+\.)+[A-Za-z]{2,}"),
                  severity="medium", validator=_valid_basic_auth_url,
                  note="Basic-auth credentials in a URL end up in "
                       "logs and proxies; move them to a header or "
                       "a token fetched at runtime."),
    # ---- AH055: generic name = value --------------------------------
    SecretPattern(
        "AH055", "Hardcoded credential assignment",
        # Covers key="v", "key": "v" (JSON), key=v (properties),
        # key: v (YAML-ish). Value quoted or bare token. Quoted
        # values may carry symbols (a password with @/! in it is
        # still a password — the old charset missed exactly the
        # strong-looking ones); spaces still break the match, so
        # password = "Enter your password" stays out. Names:
        # bare token / private_key / credential used to be
        # invisible while client_secret matched via "secret".
        re.compile(
            rb"(?i)[\"']?(?:api[_-]?key|secret|passwd|password"
            rb"|access[_-]?token|auth[_-]?token|refresh[_-]?token"
            rb"|private[_-]?key|encryption[_-]?key|signing[_-]?key"
            rb"|credential|token)"
            rb"[\"']?\s*[:=]\s*(?:[\"']([^\s\"']{12,})[\"']"
            rb"|([A-Za-z0-9_\-/+=.]{12,}))"
        ),
        shaped=False, validator=_valid_generic_value,
    ),
    SecretPattern(
        "AH055", "Hardcoded credential element",
        # <api_key>value</api_key> / <string name="api_key">value</string>
        re.compile(
            rb"(?i)<[^>]*(?:api[_-]?key|secret|password|passwd"
            rb"|private[_-]?key|token)[^>]*>"
            rb"\s*([^\s<>]{12,})\s*<"
        ),
        shaped=False, validator=_valid_generic_value,
    ),
]

_PLACEHOLDER = re.compile(
    rb"(?i)^(example|sample|test|demo|changeme|placeholder|your[_-]|"
    rb"xxxx|0000|1234|abcdef|redacted|null|none|true|false|todo)")

# Placeholder markers anywhere in the value, not just at the start:
# sk_live_example... is a documentation fixture. "example"/"sample"
# only count with a separator, so a key body that happens to contain
# those letters (AKIA...EXAMPLE) still flags. "test" is deliberately
# absent — sk_test_ is a real (medium) finding, and random key
# bodies contain "test" by chance.
_DUMMY_MARKERS = (b"placeholder", b"changeme", b"your-", b"your_",
                  b"xxxxxx", b"000000", b"redacted", b"todo-",
                  b"insert-", b"replace-", b"-example", b"_example",
                  b"example-", b"example_", b"-sample", b"_sample",
                  b"sample-", b"sample_")


# Cheap literal gates per pattern label (lowercase; checked against a
# lowercased copy of the chunk). Running ~30 regexes over every
# megabyte of dex is the scan's main cost; a memmem for "sk_live_"
# that misses is far cheaper than the regex that would also miss.
# Labels absent here always run.
_PATTERN_MARKERS: dict[str, tuple[bytes, ...]] = {
    "AWS access key id": (b"akia", b"asia", b"abia", b"acca"),
    "Google/Firebase API key": (b"aiza",),
    "Private key block": (b"private key",),
    "Slack token": (b"xox",),
    "Slack app token": (b"xapp-",),
    "GitHub token": (b"ghp_", b"gho_", b"ghu_", b"ghs_", b"ghr_"),
    "GitHub fine-grained token": (b"github_pat_",),
    "Stripe live secret key": (b"sk_live_", b"rk_live_"),
    "Stripe test secret key": (b"sk_test_", b"rk_test_"),
    "Telegram bot token": (b":aa",),
    "Firebase Cloud Messaging server key": (b"apa91b",),
    "Google OAuth client secret": (b"gocspx-",),
    "SendGrid API key": (b"sg.",),
    "Mailgun API key": (b"key-",),
    "Square access token": (b"sq0",),
    "Shopify access token": (b"shp",),
    "npm access token": (b"npm_",),
    "PyPI upload token": (b"pypi-",),
    "GitLab personal access token": (b"glpat-",),
    "Anthropic API key": (b"sk-ant-",),
    "OpenAI API key": (b"sk-",),
    "Hugging Face access token": (b"hf_",),
    "age secret key": (b"age-secret-key-",),
    "Hardcoded JWT": (b"eyj",),
    "Slack webhook URL": (b"hooks.slack.com",),
    "Discord webhook URL": (b"discord",),
    "Firebase database auth token in URL": (b"firebase",),
    "Password embedded in URL": (b"://",),
    "Hardcoded credential assignment":
        (b"api", b"secret", b"passwd", b"password", b"access",
         b"token", b"private", b"credential", b"encryption",
         b"signing"),
    "Hardcoded credential element":
        (b"api", b"secret", b"passwd", b"password", b"token",
         b"private"),
    # Twilio (SK + 32 hex) has no marker longer than "sk", which is
    # present in almost any large blob; its regex just runs.
}


def _is_dummy(secret: bytes, shaped: bool = False) -> bool:
    # The anchored placeholder check only applies to generic values:
    # a Telegram bot id legitimately starts with 1234..., and shaped
    # tokens have structural prefixes that aren't placeholders.
    if not shaped and _PLACEHOLDER.match(secret):
        return True
    lowered = secret.lower()
    if any(marker in lowered for marker in _DUMMY_MARKERS):
        return True
    # One character (or two alternating) repeated is a mask/fixture.
    return len(secret) >= 12 and len(set(lowered)) <= 2

# Manifest <meta-data> name shapes. Not every key in a manifest is a
# leaked secret: UMENG_APPKEY / JPUSH_APPKEY / a maps API_KEY are
# identifiers designed to ship inside the APK (the protection is
# supposed to come from package-name/signature restrictions on the
# vendor side), while *_SECRET / *_PASSWORD / tokens are credentials
# that should never have left the server. Same scan, very different
# severity — reporting every appkey as high just trains people to
# ignore the rule.
_META_SECRET_NAME = re.compile(
    r"(?i)(secret|password|passwd|private[_-]?key|token)")
_META_APPKEY_NAME = re.compile(
    r"(?i)(app[_-]?key|appkey|app[_-]?id|client[_-]?id)")
_META_MAPS_KEY_NAME = re.compile(
    r"(?i)(geo|maps?|amap|baidu|google|firebase)[^ ]*(api[_-]?key|apikey)|"
    r"(api[_-]?key|apikey)[^ ]*(geo|maps?|firebase)")
_META_API_KEY_NAME = re.compile(r"(?i)(api[_-]?key|apikey|access[_-]?key)")
_META_TOKEN_VALUE = re.compile(r"^[A-Za-z0-9_\-/+=.]{12,}$")

# http:// endpoints: hostnames, IPv4, localhost, any case, optional port.
_HTTP_RE = re.compile(
    rb"(?i)http://((?:[A-Za-z0-9\-]+\.)+[A-Za-z]{2,}"
    rb"|(?:\d{1,3}\.){3}\d{1,3}|localhost)(?::\d{1,5})?")
# XML namespace URIs look like http endpoints but are identifiers,
# never fetched. They are excluded from AH056 and from --endpoints.
_HTTP_IGNORE = {"schemas.android.com", "www.w3.org", "ns.adobe.com",
                "schemas.microsoft.com", "java.sun.com",
                "schemas.openxmlformats.org", "schemas.xmlsoap.org",
                "purl.org",
                # plist DOCTYPE: http://www.apple.com/DTDs/... is in
                # every XML plist ever written, never fetched
                "www.apple.com"}

# ---- endpoint inventory (--endpoints) -----------------------------------
# URLs are the easy part. Bare hosts are only counted when they carry
# a port or a path (api.example.com:8443, api.example.com/v1) — a bare
# dotted name in a dex is far more often a package/class name
# (com.example.app) than an endpoint. Bare IPs are counted as-is;
# a version string like 1.2.3.4 can slip in, which the README owns up
# to. IPv6 is only recognised inside URLs.
_MAX_ENDPOINTS = 500
_MAX_ENDPOINT_SOURCES = 5
# control bytes excluded too: in a dex the string after a url sits
# right behind a NUL + length prefix, and without this the match
# swallows it into the path (found by the apkleaks benchmark)
_URL_RE = re.compile(
    rb"(?i)\b(https?|wss?|ftp)://[^\s\"'<>\\^`{|}\x00-\x1f\x7f]{4,600}")
_BARE_HOST_RE = re.compile(
    rb"(?i)(?<![0-9A-Za-z_.\-/@])"
    rb"((?:[a-z0-9\-]+\.)+"
    # Any 2-letter TLD (ccTLDs are a closed-ish set and a bare
    # host still needs a port/path to count) plus the common
    # gTLDs. The old hand list missed .tech/.store/.edu/.gov
    # and most ccTLDs, so api.example.tech:8443 was invisible.
    rb"(?:[a-z]{2}|com|net|org|info|biz|xyz|top|site|online|"
    rb"cloud|tech|store|website|fun|live|pro|name|mobi|asia|"
    rb"travel|money|finance|health|digital|network|systems|"
    rb"company|solutions|services|global|world|today|life|"
    rb"group|center|agency|media|news|blog|shop|market|land|"
    rb"zone|works|design|studio|games|video|audio|email|chat|"
    rb"social|dev|app|edu|gov|mil|int|museum|aero|jobs|"
    rb"xxx|adult|casino|bet|poker|download|host|press|space|"
    rb"click|link|one|vip|club|icu|best|"
    rb"quest|bond|cfd|sbs|hair|beauty|skin|makeup|salon))"
    # TLD must end the label: without this, [a-z]{2} happily
    # matches the "ne" of ".net" and the real host is lost.
    rb"(?![a-z0-9-])"
    rb"(?::([0-9]{1,5}))?(/[^\s\"'<>\\^`{|}\x00-\x1f\x7f]*)?")
_BARE_IP_RE = re.compile(
    rb"(?<![0-9./@])((?:[0-9]{1,3}\.){3}[0-9]{1,3})"
    rb"(?::([0-9]{1,5}))?(?![0-9.])")
_HOST_LABEL_RE = re.compile(r"^[a-z0-9_\-]+(\.[a-z0-9_\-]+)+$")
# NB the bare key/pwd/pass/sig alternatives need segment boundaries,
# otherwise "monkey=banana" gets redacted too (funny, but no).
# compounds like accesskey/dbpass are listed out instead.
_SENSITIVE_QUERY_KEY = re.compile(
    r"(?i)(token|secret|password|passwd|passphrase|api[_-]?key|apikey|"
    r"access[_-]?key|secretkey|privatekey|encryptionkey|signingkey|"
    r"masterkey|sessionkey|appkey|auth|signature|credential|"
    r"session|private|dbpass|userpass|"
    r"(?:^|[_.\-])(?:key|pwd|pass|sig)\d*(?:$|[_.\-]))")
_DEFAULT_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443, "ftp": 21}

_ZIP_ERRORS = (zipfile.BadZipFile, RuntimeError, NotImplementedError,
               EOFError, zlib.error, OSError)


def _redact(raw: bytes) -> str:
    text = raw.decode("utf-8", errors="replace")
    return text[:4] + "***" if len(text) > 4 else "***"


_PRIVATE_NETWORKS = [ipaddress.ip_network(cidr) for cidr in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
    "169.254.0.0/16", "100.64.0.0/10", "::1/128", "fc00::/7",
    "fe80::/10")]


def _is_private_host(host: str) -> bool:
    if host == "localhost" or host.endswith((".local", ".internal",
                                             ".lan", ".intranet")):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    # Explicit ranges, not ip.is_private: that also claims the
    # documentation ranges (203.0.113.0/24 etc.), which aren't
    # "private endpoints" in any useful sense.
    return any(ip in network for network in _PRIVATE_NETWORKS)


def _valid_host(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    if host in _HTTP_IGNORE or len(host) > 253:
        return False
    if not _HOST_LABEL_RE.match(host):
        return False
    tld = host.rsplit(".", 1)[-1]
    return tld.isalpha() and len(tld) >= 2 or tld.startswith("xn--")


def _redact_query(query: str) -> str:
    if not query:
        return ""
    pairs = []
    for key, value in parse_qsl(query, keep_blank_values=True):
        if _SENSITIVE_QUERY_KEY.search(key):
            value = "***"
        pairs.append((key, value))
    # sorted so ?a=1&b=2 and ?b=2&a=1 dedupe to one endpoint
    return "&".join(f"{k}={v}" if v else k for k, v in sorted(pairs))


def _redact_url(raw: str) -> str:
    """Strip credential material out of a URL before it is stored:
    userinfo passwords, sensitive query values, and any recognisable
    secret shape in the path/query (a Telegram bot token lives in
    the path: api.telegram.org/bot<token>/sendMessage). The endpoint
    inventory must never become a second copy of the secrets."""
    try:
        parts = urlsplit(raw)
    except ValueError:
        return raw
    netloc = parts.netloc
    if "@" in netloc:
        userinfo, _, hostport = netloc.rpartition("@")
        user = userinfo.split(":", 1)[0]
        netloc = f"{user}:***@{hostport}" if ":" in userinfo \
            else f"{userinfo}@{hostport}"
    query = _redact_query(parts.query)
    # Fragments are never sent to the server; dropping them also
    # dedupes SPA routes that differ only after the #.
    cleaned = urlunsplit((parts.scheme, netloc, parts.path, query, ""))
    return _redact_secret_shapes(cleaned)


_SENSITIVE_ASSIGN_RE = re.compile(
    rb"(?i)\b(key|pwd|pass|sig|token|secret|password|passwd|"
    rb"api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|"
    rb"credential)\s*[:=]\s*([^\s&;,'\"<>\]]{4,})")

# redaction variants of the secret patterns with the lookbehinds
# stripped: detection wants word boundaries, redaction doesn't —
# MY_SECRET_sk_live_... in a meta-data name is still a live key
_REDACT_PATTERNS = [
    (pat, re.compile(re.sub(rb"\(\?<![^)]*\)", b"", pat.pattern.pattern)))
    for pat in _SECRET_PATTERNS
]


@lru_cache(maxsize=8192)
def _redact_secret_shapes(text: str) -> str:
    """Replace every recognisable credential shape in a string with
    its redacted form. For AH059 the capture group is the secret
    part of a larger URL, so only that part is masked and the rest
    of the endpoint stays readable.

    Also used to scrub filenames / meta-data names before they land
    in a report — a secret doesn't stop being a secret just because
    somebody named the file after it."""
    blob = text.encode("utf-8", errors="ignore")
    lowered = blob.lower()
    for pat, pattern in _REDACT_PATTERNS:
        # generic assignment patterns included: password=... in a
        # filename or URL path is still a password
        markers = _PATTERN_MARKERS.get(pat.label)
        if markers and not any(m in lowered for m in markers):
            continue

        def repl(match: re.Match[bytes]) -> bytes:
            secret = next((g for g in match.groups() if g), None)
            if secret is None:
                return _redact(match.group(0)).encode()
            return match.group(0).replace(
                secret, _redact(secret).encode(), 1)

        blob = pattern.sub(repl, blob)
    blob = _SENSITIVE_ASSIGN_RE.sub(
        lambda m: m.group(0).replace(
            m.group(2), _redact(m.group(2)).encode(), 1), blob)
    return blob.decode("utf-8", errors="replace")


def _safe_name(name: str) -> str:
    # entry names, meta-data names, labels: attacker-controlled and
    # report-bound, so scrub credential shapes out of them
    return _redact_secret_shapes(str(name))


def _traversal_findings(names: list[str]) -> list[Finding]:
    """AH163: zip entry names that walk out of the archive.

    A normal APK/IPA entry is a plain relative path. A name
    with a `..` segment, a leading `/`, a drive prefix or a
    `..\\` Windows segment is crafted: extractors that join
    the name onto a directory without checking write outside
    it (zip-slip), and different readers disagree about where
    the entry even lives. A filename that merely contains
    dots (`foo..bar`, `.../x`) is not traversal and is quiet.
    """
    bad = []
    for name in names:
        segments = name.split("/")
        if (".." in segments or name.startswith("/")
                or "..\\" in name or name.startswith("\\\\")
                or re.match(r"^[A-Za-z]:", name)):
            bad.append(name)
    if not bad:
        return []
    shown = ", ".join(_safe_name(n) for n in sorted(set(bad))[:5])
    return [Finding(
        "AH163", "medium",
        "Zip entry name escapes the archive (path traversal)",
        f"{len(set(bad))} entr"
        f"{'y has' if len(set(bad)) == 1 else 'ies have'} a "
        f"traversal-shaped name ({shown}). Extractors that "
        "join entry names onto a folder without checking "
        "write outside it, and readers disagree about where "
        "such an entry lives — a crafted-archive shape, not "
        "something a normal build produces.",
        shown,
        "Rebuild the archive with plain relative entry "
        "names; treat this file as crafted until explained.")]


def _normalize_url(raw: str) -> dict | None:
    raw = raw.rstrip(".,;:!?")
    # Trim unbalanced closers picked up from surrounding code/text.
    for closer, opener in ((")", "("), ("]", "["), ("}", "{")):
        while raw.endswith(closer) and raw.count(closer) > raw.count(opener):
            raw = raw[:-1]
    try:
        parts = urlsplit(raw)
        host = (parts.hostname or "").lower().rstrip(".")
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if scheme not in _DEFAULT_PORTS or not host or not _valid_host(host):
        return None
    if port is not None and not (1 <= port <= 65535):
        return None
    display_port = None if port == _DEFAULT_PORTS[scheme] else port
    path = "" if parts.path == "/" else parts.path
    # Rebuild from normalized parts, userinfo included (redacted
    # by _redact_url below). The old code kept the raw spelling
    # for userinfo URLs, so HTTP://User:pw@EXAMPLE.com:80/a and
    # http://user:pw@example.com/a were two endpoints, and the
    # default port / query order never normalized.
    userinfo = ""
    if "@" in parts.netloc:
        raw_userinfo = parts.netloc.rpartition("@")[0]
        userinfo = raw_userinfo + "@"
    rebuilt = urlunsplit((
        scheme,
        userinfo
        + (f"[{host}]" if ":" in host else host)
        + (f":{display_port}" if display_port else ""),
        path, parts.query, ""))
    endpoint = _redact_url(rebuilt)
    if "\ufffd" in endpoint:
        return None
    return {
        "endpoint": endpoint,
        "scheme": scheme,
        "host": host,
        "port": display_port,
        "kind": "url",
        "cleartext": scheme in ("http", "ws", "ftp"),
        "private": _is_private_host(host),
    }


def _normalize_bare(host: str, port: str | None, path: str | None,
                    kind: str) -> dict | None:
    host = host.lower().rstrip(".")
    if not _valid_host(host):
        return None
    port_num = int(port) if port else None
    if port_num is not None and not (1 <= port_num <= 65535):
        return None
    path = (path or "").rstrip(".,;:!?")
    if path == "/":
        path = ""
    if "?" in path:
        # bare hosts can drag a query string along too, same rules
        p, _, q = path.partition("?")
        path = p + ("?" + _redact_query(q.split("#", 1)[0]) if q else "")
    endpoint = host + (f":{port_num}" if port_num else "") + path
    if "\ufffd" in endpoint:
        return None
    return {
        "endpoint": _redact_secret_shapes(endpoint),
        "scheme": "",
        "host": host,
        "port": port_num,
        "kind": kind,
        "cleartext": False,
        "private": _is_private_host(host),
    }


class _EndpointCollector:
    """Deduped endpoint inventory. `count` is the number of distinct
    entries the endpoint was seen in (chunk-overlap rescans of the
    same entry don't inflate it); sources are capped for display."""

    def __init__(self):
        self._by_endpoint: dict[str, dict] = {}
        self.truncated = False
        # Raw string -> normalized item (or None). The same URL
        # repeated 50k times in an asset must not be re-normalized
        # and re-redacted 50k times.
        self._raw_cache: dict[bytes, dict | None] = {}

    def add(self, item: dict | None, source: str) -> None:
        if item is None:
            return
        key = item["endpoint"]
        existing = self._by_endpoint.get(key)
        if existing is None:
            if len(self._by_endpoint) >= _MAX_ENDPOINTS:
                self.truncated = True
                return
            existing = {**item, "_sources": set()}
            self._by_endpoint[key] = existing
        existing["_sources"].add(_safe_name(source))

    def _cached(self, raw: bytes, build) -> dict | None:
        if raw in self._raw_cache:
            return self._raw_cache[raw]
        item = build()
        if len(self._raw_cache) < 10_000:
            self._raw_cache[raw] = item
        return item

    def add_text(self, blob: bytes, source: str) -> None:
        if b"://" in blob:
            for match in _URL_RE.finditer(blob):
                raw = match.group(0)
                self.add(self._cached(raw, lambda raw=raw: _normalize_url(
                    raw.decode("utf-8", errors="replace"))), source)
        for match in _BARE_HOST_RE.finditer(blob):
            host, port, path = (g.decode("utf-8", errors="replace")
                                if g else None for g in match.groups())
            # Port or path required: a bare dotted name is usually a
            # package/class name, not an endpoint.
            if not port and not (path and len(path) > 1):
                continue
            raw = match.group(0)
            self.add(self._cached(raw, lambda: _normalize_bare(
                host, port, path, "host")), source)
        for match in _BARE_IP_RE.finditer(blob):
            ip = match.group(1).decode("ascii", errors="replace")
            port = match.group(2).decode() if match.group(2) else None
            try:
                ipaddress.IPv4Address(ip)
            except ValueError:
                continue
            raw = match.group(0)
            self.add(self._cached(raw, lambda: _normalize_bare(
                ip, port, None, "ip")), source)

    def finalize(self) -> list[dict]:
        out = []
        for item in self._by_endpoint.values():
            sources = sorted(item.pop("_sources"))
            out.append({**item, "count": len(sources),
                        "sources": sources[:_MAX_ENDPOINT_SOURCES]})
        out.sort(key=lambda e: (e["host"], e["endpoint"]))
        return out


def _add_meta_data_endpoints(collector: _EndpointCollector, manifest) -> None:
    """URLs hiding in manifest <meta-data> values (API base URLs are
    a classic). Source names the meta-data key, not just the file."""
    for entry in manifest.meta_data_entries:
        value = entry["value"].strip()
        if "://" in value or _BARE_IP_RE.search(value.encode()):
            collector.add_text(
                value.encode("utf-8", errors="ignore"),
                f"AndroidManifest.xml meta-data:{entry['name']}")


def scan_path(path: str | Path, *, scan_secrets: bool = True,
              include_sdks: bool = False,
              include_endpoints: bool = False,
              scan_dex: bool = True) -> ScanResult:
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(f"no such file: {path}")
    suffix = path.suffix.lower()
    if suffix == ".aab":
        # An .aab is a zip, but its manifest is protobuf, not AXML —
        # opening it as an APK only produces a confusing parse error.
        raise ValueError(
            f"{path} is an Android App Bundle (.aab), which apkhawk "
            "doesn't support yet (protobuf manifest). Extract the base "
            "APK with bundletool, or point apkhawk at a built .apk.")
    if suffix == ".ipa":
        return _scan_ipa(path, scan_secrets=scan_secrets,
                         include_sdks=include_sdks,
                         include_endpoints=include_endpoints)
    if suffix in (".apk", ".zip"):
        # A renamed .ipa is still an .ipa. Sniff the zip before
        # committing to the APK path and dying on "no manifest".
        if suffix == ".zip" and _looks_like_ipa(path):
            return _scan_ipa(path, scan_secrets=scan_secrets,
                             include_sdks=include_sdks,
                             include_endpoints=include_endpoints)
        return _scan_apk(path, scan_secrets=scan_secrets,
                         include_sdks=include_sdks,
                         include_endpoints=include_endpoints,
                         scan_dex=scan_dex)
    # Anything else is treated as a manifest (plain or binary XML),
    # which is handy for apktool output.
    if path.stat().st_size > _MAX_MANIFEST_BYTES:
        raise ValueError(f"{path} is too large to be a manifest "
                         f"(> {_MAX_MANIFEST_BYTES // (1024 * 1024)} MiB)")
    blob = path.read_bytes()
    root = parse_xml_bytes(blob)
    manifest = manifest_from_tree(root)
    _scrub_labels(manifest)
    result = ScanResult(target=str(path), manifest=manifest)
    result.findings = run_manifest_checks(manifest)
    if scan_secrets:
        result.findings.extend(_manifest_secret_findings(manifest))
    if include_endpoints:
        collector = _EndpointCollector()
        collector.add_text(blob, path.name)
        utf16 = _utf16_variants(blob)
        if utf16:
            collector.add_text(utf16, path.name)
        _add_meta_data_endpoints(collector, manifest)
        result.endpoints = collector.finalize()
        result.endpoints_truncated = collector.truncated
        result.endpoints_requested = True
    if include_sdks:
        from .sdks import detect_sdks_in_manifest_bytes

        matches, source = detect_sdks_in_manifest_bytes(
            blob, [c.name for c in manifest.components],
            meta_data_keys=manifest.meta_data)
        result.sdks = [m.to_dict() for m in matches]
        result.sdk_source = source
    result.metadata = {"kind": "manifest", "size_bytes": path.stat().st_size}
    _sort(result)
    return result


def _sort(result: ScanResult) -> None:
    from .models import SEVERITY_RANK

    result.findings.sort(key=lambda f: (-SEVERITY_RANK[f.severity], f.rule_id, f.title))


class _BoundedReadError(ValueError):
    """_read_bounded refusal; bytes_read is how much actually got
    decompressed before the refusal, for budget accounting."""

    def __init__(self, message: str, bytes_read: int = 0):
        super().__init__(message)
        self.bytes_read = bytes_read


def _read_bounded(archive: zipfile.ZipFile, info: zipfile.ZipInfo,
                  limit: int) -> bytes:
    """Decompress one entry, refusing anything over `limit` — checked
    against the declared size first and again while streaming, since
    the header can lie.

    The read request itself is capped at the declared size + 1,
    not just the accounting: zipfile truncates to the declared
    size and then CRC-fails, but only after decompressing the
    whole requested chunk -- an entry declaring 10 bytes with
    8 MiB of zeros behind it cost a full 1 MiB chunk of
    decompression per copy, charged to nobody. Callers with a
    total budget charge len(blob) on success and the exception's
    .bytes_read on failure."""
    limit = max(limit, 0)
    if info.file_size > limit:
        raise _BoundedReadError(
            f"entry {info.filename} decompresses to {info.file_size} "
            f"bytes (limit {limit})")
    out = bytearray()
    request = 0
    try:
        with archive.open(info) as fh:
            while True:
                request = min(_CHUNK, limit + 1 - len(out),
                              info.file_size + 1 - len(out))
                if request <= 0:
                    break
                chunk = fh.read(request)
                if not chunk:
                    break
                out += chunk
                if len(out) > limit:
                    raise _BoundedReadError(
                        f"entry {info.filename} exceeds {limit} bytes",
                        len(out))
    except _BoundedReadError:
        raise
    except Exception as exc:
        # CRC/zlib failure still cost the decompression of the
        # chunk that was asked for
        try:
            exc.bytes_read = len(out) + request  # type: ignore[attr-defined]
        except Exception:
            pass
        raise
    return bytes(out)


def _scrub_labels(manifest) -> None:
    # android:label is free text and ends up in JSON reports; if the
    # "label" is actually a credential, don't republish it
    label = manifest.application.get("label")
    if isinstance(label, str):
        manifest.application["label"] = _safe_name(label)


def _dedupe_findings(findings: list[Finding]) -> list[Finding]:
    seen, out = set(), []
    for f in findings:
        key = (f.rule_id, f.severity, f.title, f.evidence)
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


def _extra_manifest_findings(archive, infos, primary, scan_secrets):
    """Checks for the non-primary AndroidManifest.xml copies. Capped,
    and hitting the cap (or a copy that won't parse) is an AH080,
    not silence — padding with clean copies shouldn't bury a
    debuggable one."""
    copies = [i for i in infos
              if i.filename == "AndroidManifest.xml" and i is not primary]
    findings, spent = [], 0
    nsc_reference = None
    backup_refs = []
    backup_active = False
    fp_refs = []
    for n, info in enumerate(copies):
        if n >= 32 or spent + info.file_size > 32 * 1024 * 1024:
            findings.append(Finding(
                "AH080", "medium",
                "Scan incomplete: extra manifest copies not checked",
                "Too many/large duplicate AndroidManifest.xml copies; "
                "not all of them were checked.",
                "AndroidManifest.xml (duplicate copies)",
                "Rebuild without duplicate entries and rescan."))
            break
        try:
            blob = _read_bounded(
                archive, info,
                min(_MAX_MANIFEST_BYTES, 32 * 1024 * 1024 - spent))
            spent += len(blob)
            other = manifest_from_tree(parse_xml_bytes(blob))
        except (AxmlError, ValueError, *_ZIP_ERRORS) as exc:
            spent += getattr(exc, "bytes_read", 0)
            findings.append(Finding(
                "AH080", "medium",
                "Scan incomplete: duplicate manifest unreadable",
                "A duplicate AndroidManifest.xml copy could not be "
                "read/parsed, so whatever it declares went unchecked.",
                "AndroidManifest.xml (duplicate copy)",
                "Rebuild without duplicate entries and rescan."))
            continue
        findings.extend(run_manifest_checks(other))
        if scan_secrets:
            findings.extend(_manifest_secret_findings(other))
        if nsc_reference is None:
            nsc_reference = other.application.get(
                "networkSecurityConfig")
        for pair in other.backup_rule_refs:
            if pair not in backup_refs:
                backup_refs.append(pair)
        if as_bool(other.application.get("allowBackup")) is not False:
            backup_active = True
        for ref in other.file_provider_refs:
            if ref not in fp_refs:
                fp_refs.append(ref)
    return findings, nsc_reference, backup_refs, backup_active, fp_refs


def _scan_apk(path: Path, *, scan_secrets: bool,
              include_sdks: bool = False,
              include_endpoints: bool = False,
              scan_dex: bool = True) -> ScanResult:
    try:
        archive = zipfile.ZipFile(path)
    except _ZIP_ERRORS as exc:
        raise ValueError(f"{path} is not a zip/APK: {exc}") from exc

    with archive:
        infos = archive.infolist()
        if len(infos) > _MAX_ENTRIES:
            raise ValueError(f"APK has {len(infos)} entries "
                             f"(limit {_MAX_ENTRIES}); refusing to scan")
        # Duplicate names: readers disagree on which copy wins (some
        # take the first, Python's name lookup takes the last), so
        # scanning only the last copy is a hiding place. by_name is
        # just for picking the "main" manifest; every copy still gets
        # scanned below, inside the usual budgets.
        by_name: dict[str, zipfile.ZipInfo] = {}
        counts: dict[str, int] = {}
        for info in infos:
            by_name[info.filename] = info
            counts[info.filename] = counts.get(info.filename, 0) + 1
        names = list(by_name)
        dup_names = sorted(n for n, c in counts.items() if c > 1)

        manifest_info = by_name.get("AndroidManifest.xml")
        if manifest_info is None:
            raise ValueError("APK has no AndroidManifest.xml at its root")
        try:
            manifest_blob = _read_bounded(archive, manifest_info,
                                          _MAX_MANIFEST_BYTES)
        except _ZIP_ERRORS as exc:
            raise ValueError(f"cannot read AndroidManifest.xml: {exc}") from exc
        manifest = manifest_from_tree(parse_xml_bytes(manifest_blob))
        _scrub_labels(manifest)
        result = ScanResult(target=str(path), manifest=manifest)
        result.findings = run_manifest_checks(manifest)
        if scan_secrets:
            # The entry scan below skips AndroidManifest.xml (binary
            # AXML string pools would double-report), so meta-data
            # values are checked here, from the parsed manifest.
            result.findings.extend(_manifest_secret_findings(manifest))
        extra_nsc = None
        extra_backup_refs, extra_backup_active = [], False
        extra_fp_refs = []
        if dup_names:
            sample = ", ".join(_safe_name(n) for n in dup_names[:5])
            result.findings.append(Finding(
                "AH080", "info", "Duplicate zip entries",
                f"{len(dup_names)} entr{'y has' if len(dup_names) == 1 else 'ies have'} "
                f"more than one copy in the APK ({sample}). Readers "
                "disagree on which copy wins, so all copies were "
                "scanned and the worst result kept.",
                sample,
                "Rebuild the APK without duplicate entries."))
            (extra_findings, extra_nsc, extra_backup_refs,
             extra_backup_active, extra_fp_refs) = \
                _extra_manifest_findings(
                archive, infos, manifest_info, scan_secrets)
            result.findings.extend(extra_findings)
            result.findings = _dedupe_findings(result.findings)

        result.findings.extend(_traversal_findings(names))
        dex = [n for n in names if re.fullmatch(r"classes\d*\.dex", n)]
        native: dict[str, list[str]] = {}
        for name in names:
            match = re.fullmatch(r"lib/([^/]+)/([^/]+\.so)", name)
            if match:
                native.setdefault(_safe_name(match.group(1)), []).append(
                    _safe_name(match.group(2)))

        sha = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(_CHUNK), b""):
                sha.update(chunk)

        result.metadata = {
            "kind": "apk",
            "size_bytes": path.stat().st_size,
            "sha256": sha.hexdigest(),
            "entries": len(infos),
            "duplicate_entries": [_safe_name(n) for n in dup_names[:20]],
            "dex_files": dex,
            "native_libraries": native,
            "signing": _signing_info(path, infos, archive),
        }

        collector = _EndpointCollector() if include_endpoints else None
        if collector is not None:
            _add_meta_data_endpoints(collector, manifest)
        nsc_reference = manifest.network_security_configs \
            or manifest.application.get("networkSecurityConfig") \
            or extra_nsc
        # resources.arsc (AH176-AH179): resolve @7f.. references
        # to the exact res/xml file(s) instead of scanning every
        # candidate, and grade the table itself.
        resources, resource_findings, resource_meta = \
            _resource_table(archive, infos)
        result.metadata["resources"] = resource_meta
        config_refs = []
        for ref in (nsc_reference if isinstance(
                nsc_reference, list) else [nsc_reference]):
            if ref:
                config_refs.append(str(ref))
        config_refs += [ref for _kind, ref
                        in manifest.backup_rule_refs]
        config_refs += [ref for _kind, ref in extra_backup_refs]
        config_refs += list(manifest.file_provider_refs)
        config_refs += list(extra_fp_refs)
        if resources is not None:
            resource_findings.extend(_resource_findings(
                resources, manifest, config_refs))
            resource_meta["resolved"] = {
                ref: sorted({path for path, _cfg
                             in _resolved_paths(resources, ref)[0]})
                for ref in dict.fromkeys(config_refs)}
        result.findings.extend(resource_findings)
        nsc_findings, nsc_meta = _network_config_findings(
            archive, infos, endpoints=collector,
            reference=nsc_reference, resources=resources)
        result.findings.extend(nsc_findings)
        result.metadata["network_security"] = nsc_meta
        backup_findings, backup_meta = _backup_rule_findings(
            archive, infos, manifest,
            extra_refs=extra_backup_refs,
            extra_active=extra_backup_active,
            resources=resources)
        result.findings.extend(backup_findings)
        result.metadata["backup_rules"] = backup_meta
        fp_findings, fp_meta = _file_provider_findings(
            archive, infos, manifest, extra_refs=extra_fp_refs,
            resources=resources)
        result.findings.extend(fp_findings)
        result.metadata["file_provider_paths"] = fp_meta
        result.findings.extend(_signing_findings(result.metadata["signing"]))
        native_findings, native_meta, hardening_meta = \
            _native_findings(path, archive, infos, manifest)
        result.findings.extend(native_findings)
        result.metadata["page_size_16k"] = native_meta
        result.metadata["native_hardening"] = hardening_meta
        if scan_dex:
            dex_api_findings, dex_meta = _dex_api_findings(archive, infos)
            result.findings.extend(dex_api_findings)
            result.metadata["dex_api"] = dex_meta
        # AH139 embedded payload archives. A second APK/dex/jar
        # riding in assets (or a .so outside lib/<abi>/) is code
        # the manifest never declared: droppers extract and load
        # it after install, plugin frameworks too. Root
        # classes*.dex and lib/<abi>/*.so are the normal layout
        # and stay quiet. Presence only — the dex API scan
        # already reads payload dex files it can parse.
        payloads: list[str] = []
        payload_severity = "low"
        for name in sorted(set(names)):
            lower = name.lower()
            base_name = lower.rsplit("/", 1)[-1]
            kind = None
            if lower.endswith(".apk"):
                kind = "apk"
            elif lower.endswith(".dex") and not re.fullmatch(
                    r"classes\d*\.dex", base_name):
                kind = "dex"
            elif lower.endswith(".jar") and lower.startswith(
                    ("assets/", "res/raw/")):
                kind = "jar"
            elif lower.endswith(".so") and not re.fullmatch(
                    r"lib/[^/]+/[^/]+\.so", lower):
                kind = "so"
            if kind:
                payloads.append(_safe_name(name))
                if kind in ("apk", "dex", "jar"):
                    payload_severity = "medium"
        result.metadata["embedded_payloads"] = payloads[:50]
        if payloads:
            shown = ", ".join(payloads[:10]) + (
                f" (+{len(payloads) - 10} more)"
                if len(payloads) > 10 else "")
            result.findings.append(Finding(
                "AH139", payload_severity,
                "Embedded payload archive(s) in APK",
                f"The APK carries code outside the declared "
                f"layout: {shown}. A nested APK/dex/jar (or a "
                ".so outside lib/<abi>/) is extracted and loaded "
                "at runtime by droppers and plugin frameworks "
                "alike; store review and signature checks on "
                "the outer APK say nothing about the inner code.",
                shown,
                "Ship code in classes*.dex / lib/<abi>/ where "
                "it can be reviewed, or verify the payload's "
                "signature before loading it."))
        # AH056 (http endpoints) runs even with --no-secrets; that flag
        # is about credential-shaped strings, not cleartext hosts.
        # --endpoints shares this same streaming pass (and its
        # decompression budget) instead of re-reading the APK.
        secret_findings, budget_note = _secret_findings(
            archive, infos, scan_secrets=scan_secrets,
            endpoints=collector)
        result.findings.extend(secret_findings)
        if budget_note:
            result.metadata["scan_budget"] = budget_note
        if collector is not None:
            result.endpoints = collector.finalize()
            result.endpoints_truncated = collector.truncated
            result.endpoints_requested = True
            if collector.truncated:
                result.metadata["endpoints_truncated"] = (
                    f"endpoint inventory capped at {_MAX_ENDPOINTS}; "
                    "later endpoints were not listed")
        if include_sdks:
            from .sdks import detect_sdks_in_apk

            matches, source = detect_sdks_in_apk(path)
            result.sdks = [m.to_dict() for m in matches]
            result.sdk_source = source
    _sort(result)
    return result


# ---- native libs: 16 KB page size (AH113-AH115) ---------------------
# Android 15+ devices can run 16 KB pages. A 64-bit .so built for
# 4 KB pages can't be mmap'd in place there, and Play requires
# 16 KB alignment from apps targeting API 35+. Two things have to
# line up: the ELF PT_LOAD p_align inside the .so (AH113), and —
# when the .so is stored uncompressed and loaded straight out of
# the APK — its data offset in the zip (AH114). 32-bit libs are
# exempt (16 KB devices are 64-bit only) and skipped, counted in
# metadata. A .so that won't parse is AH115 info, not silence:
# "not checked" must not read as "ready". Headers only, the .so
# body is never decompressed for this.
_MAX_NATIVE_LIBS = 2048


def _read_upto(fh, count: int) -> bytes:
    out = bytearray()
    while len(out) < count:
        chunk = fh.read(count - len(out))
        if not chunk:
            break
        out += chunk
    return bytes(out)


# Prefix cap for one .so: phdrs are in the first kilobyte, but
# PT_DYNAMIC/.dynsym/.dynstr (AH135-AH137) can sit deeper. 8 MiB
# covers the tables of real-world libs; a lib whose tables live
# past that comes back dynamic.parsed=False and the negative
# claims (partial RELRO, no canary) are simply not made.
_MAX_ELF_PREFIX = 8 * 1024 * 1024


def _entry_elf(archive: zipfile.ZipFile,
               info: zipfile.ZipInfo) -> ElfInfo:
    """ELF header + phdrs + dynamic tables for one zip entry,
    streaming a bounded prefix (a .so can be 100 MB; its tables
    are up front or they don't get claimed about)."""
    with archive.open(info) as fh:
        head = _read_upto(fh, 64)
        ehdr = read_ehdr(head, info.file_size)
        if ehdr.table_end > _MAX_ELF_PREFIX:
            # phoff is attacker-controlled: max(table_end, cap)
            # here meant a header claiming phdrs at 400 MiB made
            # the scanner decompress 400 MiB of "prefix" per .so.
            # No real .so puts its phdr table past the prefix;
            # AH115 (not checked) is the honest answer.
            raise ElfError(
                "program header table past the "
                f"{_MAX_ELF_PREFIX // (1024 * 1024)} MiB read prefix")
        want = min(info.file_size, _MAX_ELF_PREFIX)
        if want > len(head):
            head += _read_upto(fh, want - len(head))
    return elf_info(ehdr, read_segments(head, ehdr), head)


def _zip_data_offset(fh, info: zipfile.ZipInfo) -> int | None:
    """Where a stored entry's data actually starts. The local
    header is the truth here — zipalign pads via a local extra
    field that the central directory doesn't mirror, so computing
    from central-directory lengths would flag aligned libs."""
    fh.seek(info.header_offset)
    local = fh.read(30)
    if len(local) < 30 or local[:4] != b"PK\x03\x04":
        return None
    name_len, extra_len = struct.unpack_from("<HH", local, 26)
    return info.header_offset + 30 + name_len + extra_len


def _hardening_findings(elf: ElfInfo, name: str,
                        base: str) -> tuple[list[Finding], list[str]]:
    """AH116-AH118 + AH135-AH137: the checksec basics.

    Unlike 16 KB alignment this applies to 32-bit libs too — an
    executable stack is an executable stack at any bitness.
    AH135-AH137 read PT_DYNAMIC/.dynsym (text relocations, full
    vs partial RELRO, stack canary) and only fire when those
    tables were actually parsed: dynamic.parsed=False means the
    prefix didn't reach them, and silence there is "not
    checked", never "not hardened".
    """
    findings: list[Finding] = []
    tags: list[str] = []
    stack = elf.gnu_stack_flags
    if elf.wx_loads or stack is None or stack & PF_X:
        tags.append("exec_stack_or_wx")
        bits = []
        if elf.wx_loads:
            bits.append(f"{elf.wx_loads} PT_LOAD segment(s) mapped "
                        "writable+executable (W+X)")
        if stack is not None and stack & PF_X:
            bits.append("PT_GNU_STACK is executable")
        if stack is None:
            bits.append("no PT_GNU_STACK segment, so nothing "
                        "promised the loader a non-executable stack")
        findings.append(Finding(
            "AH116", "high" if elf.wx_loads else "medium",
            f"Native library with executable stack / W+X mapping: {base}",
            f"{name}: " + "; ".join(bits) + ". Writable memory that "
            "also executes is where injected shellcode wants to "
            "live; modern NDK defaults give you NX for free, so "
            "this usually means an old toolchain or a deliberate "
            "-z execstack / custom linker script.",
            f"{name} " + "; ".join(bits),
            "Rebuild with a current NDK, drop -Wl,-z,execstack, "
            "and check for hand-written assembly missing "
            ".note.GNU-stack."))
    if not elf.has_relro:
        tags.append("no_relro")
        findings.append(Finding(
            "AH117", "medium",
            f"Native library without RELRO: {base}",
            f"{name} has no PT_GNU_RELRO segment, so its GOT stays "
            "writable after relocation — one stray write primitive "
            "away from hijacking a function pointer. (RELRO "
            "present but partial is AH136.)",
            f"{name} PT_GNU_RELRO absent",
            "Link with -Wl,-z,relro,-z,now (current NDK default) "
            "or update the SDK shipping this .so."))
    if elf.elf_type != ET_DYN:
        tags.append("not_dyn")
        kind = ("ET_EXEC (fixed load address, no ASLR for this "
                "library)" if elf.elf_type == ET_EXEC else
                f"e_type={elf.elf_type}, not ET_DYN")
        findings.append(Finding(
            "AH118", "medium",
            f"Native library is not position-independent: {base}",
            f"{name} is {kind}. A shared library should be ET_DYN "
            "so the loader can place it at a randomized address; "
            "anything else is an executable or relocatable object "
            "wearing a .so name, and Android's linker may refuse "
            "or load it without ASLR.",
            f"{name} e_type={elf.elf_type}",
            "Build it as a proper shared library (-shared -fPIC) "
            "with a current NDK."))
    dyn = elf.dynamic
    if dyn.parsed and dyn.textrel:
        tags.append("textrel")
        findings.append(Finding(
            "AH135", "medium",
            f"Native library with text relocations: {base}",
            f"{name} has DT_TEXTREL: the loader must patch its "
            "text pages writable at load time to apply "
            "relocations, so code pages don't stay read-only. "
            "Usually non-PIC objects linked into the .so, or a "
            "very old toolchain.",
            f"{name} DT_TEXTREL present",
            "Rebuild all objects with -fPIC and link "
            "-Wl,-z,text so this fails at build time instead."))
    if dyn.parsed and elf.has_relro and not dyn.bind_now:
        tags.append("partial_relro")
        findings.append(Finding(
            "AH136", "low",
            f"Native library with partial RELRO: {base}",
            f"{name} has PT_GNU_RELRO but no DT_BIND_NOW, so "
            "only part of the GOT goes read-only; .got.plt stays "
            "writable for lazy binding and a write primitive can "
            "still hijack a PLT entry. Full RELRO is one linker "
            "flag and the current NDK default.",
            f"{name} PT_GNU_RELRO present, DT_BIND_NOW absent",
            "Link with -Wl,-z,relro,-z,now (or update the SDK "
            "shipping this .so)."))
    # AH148 library search path. DT_RPATH/DT_RUNPATH entries that
    # are relative, empty (= current directory), or point at
    # shared-writable storage let whoever plants a .so there
    # win the load. $ORIGIN (the lib's own directory) and
    # absolute system paths are the normal shapes and stay
    # quiet. A DT_NEEDED name containing a slash is loaded by
    # path, bypassing the search — relative/writable is the
    # same hole, an absolute system path is just explicit.
    if dyn.parsed and (dyn.rpaths or dyn.needed):
        risky: list[str] = []
        writable = ("/sdcard", "/storage/emulated",
                    "/data/local/tmp", "/mnt/sdcard")
        for raw in dyn.rpaths:
            for part in raw.split(":"):
                part = part.strip()
                if not part:
                    risky.append("empty RPATH entry (= cwd)")
                elif part in (".", "..") or part.startswith(
                        ("./", "../")):
                    risky.append(f"RPATH {part!r} (relative)")
                elif part.startswith(("$ORIGIN", "${ORIGIN}")):
                    continue
                elif not part.startswith("/"):
                    risky.append(f"RPATH {part!r} (relative)")
                elif part.startswith(writable):
                    risky.append(f"RPATH {part!r} (shared storage)")
        for needed in dyn.needed:
            if "/" not in needed:
                continue
            if not needed.startswith("/") \
                    or needed.startswith(writable):
                risky.append(f"DT_NEEDED {needed!r} (by path)")
        if risky:
            tags.append("rpath")
            shown = "; ".join(risky[:6]) + (
                f"; +{len(risky) - 6} more" if len(risky) > 6
                else "")
            findings.append(Finding(
                "AH148", "medium",
                f"Native library with risky library search path: "
                f"{base}",
                f"{name}: {shown}. The loader searches these "
                "places for this library's dependencies, so "
                "anyone who can write there (another app, a "
                "download, the current directory) can plant a "
                ".so that gets loaded as part of this app.",
                f"{name} {shown}",
                "Drop the RPATH/RUNPATH, or keep it to $ORIGIN "
                "and absolute system paths; load dependencies "
                "by soname, not by relative path."))
    if dyn.parsed and dyn.unsafe_imports:
        tags.append("unsafe_imports")
        names = ", ".join(dyn.unsafe_imports)
        findings.append(Finding(
            "AH149",
            "medium" if "gets" in dyn.unsafe_imports else "low",
            f"Native library imports unbounded libc functions: "
            f"{base}",
            f"{name} .dynsym imports {names} — the unbounded "
            "string functions FORTIFY replaces with _chk "
            "variants. "
            + ("gets() has no safe use at all. "
               if "gets" in dyn.unsafe_imports else "")
            + "Plenty of careful code still imports these; "
            "anything parsing untrusted input in C/C++ "
            "shouldn't.",
            f"{name} imports {names}",
            "Build with -D_FORTIFY_SOURCE=2 (current NDK "
            "default) and replace unbounded copies with "
            "length-taking ones."))
    # AH184: PT_GNU_PROPERTY present but BTI/PAC (arm64) or
    # IBT/SHSTK (x86_64) feature bits missing. Absent segment
    # is not graded — old toolchains ship none and that alone
    # is not a finding; a property note that promises nothing
    # is a build that opted out. Present-but-unparsed (past
    # the read prefix) is not claimed either.
    if elf.gnu_property_present and elf.gnu_property_parsed \
            and elf.machine in (EM_AARCH64, EM_X86_64):
        features = elf.gnu_features or 0
        names = ("BTI", "PAC") if elf.machine == EM_AARCH64 \
            else ("IBT", "SHSTK")
        missing = [name for bit, name in enumerate(names)
                   if not features & (1 << bit)]
        if missing:
            tags.append("no_branch_protection")
            findings.append(Finding(
                "AH184", "low",
                f"Native library without branch protection: "
                f"{base}",
                f"{name} carries a PT_GNU_PROPERTY note but "
                f"its feature bits ({features:#x}) don't "
                f"promise {'/'.join(missing)}. Without "
                + ("BTI/PAC, indirect branches and return "
                   "addresses get no hardware check on "
                   "arm64 devices that enforce them"
                   if elf.machine == EM_AARCH64 else
                   "IBT/SHSTK, indirect branches and return "
                   "addresses get no CET check")
                + ". Usually -mbranch-protection / "
                "-fcf-protection was turned off or an SDK "
                "built the .so without it.",
                f"{name} GNU_PROPERTY features={features:#x} "
                f"missing {'/'.join(missing)}",
                "Rebuild with branch protection "
                "(-mbranch-protection=standard on arm64, "
                "-fcf-protection on x86_64) or update the "
                "SDK shipping this .so."))
    # AH185: relocation targets in an executable PT_LOAD.
    if dyn.parsed and dyn.text_relocations:
        tags.append("text_relocations")
        shown = ", ".join(f"{off:#x}"
                          for off in dyn.text_relocations[:6])
        findings.append(Finding(
            "AH185", "medium",
            f"Native library relocations patch executable "
            f"pages: {base}",
            f"{name}: {len(dyn.text_relocations)}+ "
            f"relocation(s) target the executable PT_LOAD "
            f"({shown}). The loader has to map code/rodata "
            "pages writable to apply them, so they don't "
            "stay read-only — DT_TEXTREL's quieter cousin, "
            "and a write primitive there rewrites code. "
            "Normal relocations patch .data.rel.ro/.got in "
            "the writable load.",
            f"{name} reloc targets in exec load: {shown}",
            "Rebuild all objects with -fPIC and link "
            "-Wl,-z,text so this fails at build time."))
    # AH186: BIND_NOW claims full RELRO, but DT_PLTGOT sits
    # outside PT_GNU_RELRO — the GOT stays writable anyway.
    # (No RELRO is AH117, no BIND_NOW is AH136; this is the
    # geometry lying about which one you got.)
    if dyn.parsed and dyn.bind_now and elf.has_relro \
            and dyn.pltgot is not None:
        relro_ranges = [
            (s.vaddr, s.vaddr + max(s.memsz, s.filesz))
            for s in elf.segments if s.type == PT_GNU_RELRO]
        if not any(lo <= dyn.pltgot < hi
                   for lo, hi in relro_ranges):
            tags.append("got_outside_relro")
            ranges = ", ".join(f"{lo:#x}-{hi:#x}"
                               for lo, hi in relro_ranges)
            findings.append(Finding(
                "AH186", "medium",
                f"Native library GOT outside RELRO despite "
                f"BIND_NOW: {base}",
                f"{name} has DT_BIND_NOW and PT_GNU_RELRO "
                f"({ranges}), which reads as full RELRO — "
                f"but DT_PLTGOT ({dyn.pltgot:#x}) sits "
                "outside the RELRO segment, so the GOT "
                "stays writable after relocation and a "
                "write primitive can still hijack a PLT "
                "entry. Custom linker script geometry, "
                "usually.",
                f"{name} DT_PLTGOT={dyn.pltgot:#x} "
                f"RELRO={ranges}",
                "Fix the linker script so .got falls inside "
                "the RELRO segment, or rebuild with a "
                "current NDK's default script."))
    # AH187: PT_LOAD geometry that can't be what it claims.
    geometry: list[str] = []
    for seg in elf.segments:
        if seg.type != PT_LOAD:
            continue
        if seg.filesz > seg.memsz:
            geometry.append(
                f"PT_LOAD filesz {seg.filesz} > memsz "
                f"{seg.memsz}")
        if elf.file_size and seg.filesz \
                and seg.offset + seg.filesz > elf.file_size:
            geometry.append(
                f"PT_LOAD offset+filesz "
                f"{seg.offset + seg.filesz} past EOF "
                f"{elf.file_size}")
        if seg.vaddr + seg.memsz >= (1 << elf.bits) \
                and seg.memsz:
            geometry.append(
                f"PT_LOAD vaddr+memsz wraps "
                f"({seg.vaddr:#x}+{seg.memsz:#x})")
        if seg.align > 1 and not seg.align & (seg.align - 1) \
                and (seg.vaddr - seg.offset) % seg.align:
            geometry.append(
                f"PT_LOAD vaddr/offset not congruent mod "
                f"p_align {seg.align}")
    if geometry:
        tags.append("bad_load_geometry")
        shown = "; ".join(sorted(set(geometry))[:4])
        findings.append(Finding(
            "AH187", "medium",
            f"Native library load segment geometry is "
            f"broken: {base}",
            f"{name}: {shown}. A linker doesn't emit load "
            "segments like that; the loader either refuses "
            "the library or maps something other than what "
            "the headers describe. Hand-edited phdrs or a "
            "protector/packer rewriting them.",
            f"{name} {shown}",
            "Rebuild the .so with a real linker; treat "
            "hand-edited program headers as tampered."))
    if dyn.parsed and dyn.canary is False:
        tags.append("no_canary")
        findings.append(Finding(
            "AH137", "low",
            f"Native library without stack canary: {base}",
            f"{name} .dynsym was fully read and "
            "__stack_chk_fail isn't imported, so no stack "
            "canary protects its functions. Small libs with no "
            "stack arrays legitimately look like this; anything "
            "parsing untrusted input in C/C++ shouldn't.",
            f"{name} __stack_chk_fail not in .dynsym",
            "Build with -fstack-protector-strong (current NDK "
            "default) or update the SDK shipping this .so."))
    return findings, tags


def _native_findings(path: Path, archive: zipfile.ZipFile,
                     infos: list[zipfile.ZipInfo],
                     manifest) -> tuple[list[Finding], dict, dict]:
    findings: list[Finding] = []
    hardening: dict[str, list[str]] = {
        "exec_stack_or_wx": [], "no_relro": [], "not_dyn": [],
        "textrel": [], "partial_relro": [], "no_canary": [],
        "rpath": [], "unsafe_imports": [],
        "no_branch_protection": [], "text_relocations": [],
        "got_outside_relro": [], "bad_load_geometry": []}
    hardening_checked = 0
    checked = skipped_32 = unreadable = stored_checked = 0
    stored_skipped_extract = 0
    bad = unknown = False
    # Play's requirement bites at targetSdk 35; below that it's
    # still a device-compat problem, just not a store rejection.
    severity = "high" if (manifest.target_sdk or 0) >= 35 else "medium"
    # extractNativeLibs=true: libs are extracted at install and
    # mmap'd from disk, so the zip offset doesn't matter. (AH007
    # already notes the flag itself.)
    extract = as_bool(manifest.application.get("extractNativeLibs")) is True

    libs = [i for i in infos
            if not i.is_dir() and i.filename.lower().endswith(".so")]
    if len(libs) > _MAX_NATIVE_LIBS:
        unknown = True
        findings.append(Finding(
            "AH080", "medium",
            "Scan incomplete: too many native libraries",
            f"APK has {len(libs)} .so entries; only the first "
            f"{_MAX_NATIVE_LIBS} were alignment-checked.",
            f"{len(libs)} .so entries",
            "Inspect the remaining libraries separately."))
        libs = libs[:_MAX_NATIVE_LIBS]

    raw = None
    try:
        for info in libs:
            name = _safe_name(info.filename)
            base = name.rsplit("/", 1)[-1]
            try:
                elf = _entry_elf(archive, info)
            except ElfError as exc:
                unreadable += 1
                unknown = True
                findings.append(Finding(
                    "AH115", "info",
                    f"Native library not checked for 16 KB alignment: {base}",
                    f"{name} could not be header-checked ({exc}), "
                    "so AH113-AH118/AH135-AH137 say nothing about "
                    "it. Not checked is not the same as ready.",
                    name,
                    "Make sure it's a real ELF shared library, then rescan."))
                continue
            except _ZIP_ERRORS:
                unreadable += 1
                unknown = True
                findings.append(Finding(
                    "AH115", "info",
                    f"Native library not checked for 16 KB alignment: {base}",
                    f"{name} could not be read from the zip, so its "
                    "16 KB alignment and hardening went unchecked.",
                    name,
                    "Rebuild the APK and rescan."))
                continue
            # Hardening first: it applies at any bitness, unlike
            # the 16 KB rule below.
            hardening_checked += 1
            hard_findings, tags = _hardening_findings(elf, name, base)
            findings.extend(hard_findings)
            for tag in tags:
                if len(hardening[tag]) < 50:
                    hardening[tag].append(name)
            if elf.bits == 32:
                # 16 KB page devices are 64-bit only; the
                # requirement simply doesn't apply to 32-bit libs.
                skipped_32 += 1
                continue
            if not elf.loads:
                unreadable += 1
                unknown = True
                findings.append(Finding(
                    "AH115", "info",
                    f"Native library not checked for 16 KB alignment: {base}",
                    f"{name} is a 64-bit ELF with no PT_LOAD segments, "
                    "so there is nothing to alignment-check. A real "
                    "shared library has loadable segments; a relocatable "
                    "object or a stub looks like this.",
                    name,
                    "Make sure it's a real ELF shared library, then rescan."))
                continue
            checked += 1
            bad_loads = [s for s in elf.loads if not s.page_16k_ok]
            if bad_loads:
                bad = True
                worst = min(s.align for s in bad_loads)
                shown = "; ".join(
                    f"PT_LOAD p_align={s.align} p_offset={s.offset} "
                    f"p_vaddr={s.vaddr:#x}" for s in bad_loads[:3])
                if worst < PAGE_16K:
                    detail = (
                        f"{name} is a 64-bit library with PT_LOAD "
                        f"alignment {worst}, not {PAGE_16K}. On 16 KB "
                        "page-size devices (Android 15+) the loader "
                        "can't mmap it in place; some devices fall back "
                        "to a slower compat path, and Play requires "
                        "16 KB alignment for apps targeting API 35+.")
                else:
                    detail = (
                        f"{name} has PT_LOAD p_align >= {PAGE_16K} on "
                        "paper, but a segment's offset/vaddr are not "
                        "16 KB congruent (or the alignment is not a "
                        "power of two), so the loader still can't mmap "
                        "it in place on 16 KB page-size devices.")
                findings.append(Finding(
                    "AH113", severity,
                    f"Native library not 16 KB page-size aligned: {base}",
                    detail,
                    f"{name} {shown}"
                    + (f" (+{len(bad_loads) - 3} more)"
                       if len(bad_loads) > 3 else ""),
                    "Rebuild with a recent NDK (or link with "
                    "-Wl,-z,max-page-size=16384) and update any SDK "
                    "that ships this .so."))
            if info.compress_type == zipfile.ZIP_STORED:
                if extract:
                    stored_skipped_extract += 1
                    continue
                stored_checked += 1
                if raw is None:
                    raw = open(path, "rb")
                offset = _zip_data_offset(raw, info)
                if offset is None:
                    unknown = True
                    findings.append(Finding(
                        "AH115", "info",
                        "Native library not checked for 16 KB alignment: "
                        f"{base}",
                        f"{name} is stored uncompressed but its local "
                        "zip header could not be read, so its data "
                        "offset alignment went unchecked.",
                        f"{name} (local zip header unreadable)",
                        "Rebuild the APK and rescan."))
                elif offset % PAGE_16K:
                    bad = True
                    findings.append(Finding(
                        "AH114", severity,
                        "Stored native library not 16 KB aligned in "
                        f"the APK: {base}",
                        f"{name} is stored uncompressed and loaded "
                        "straight out of the APK (extractNativeLibs "
                        f"off), but its data starts at zip offset "
                        f"{offset}, not a multiple of {PAGE_16K}. On "
                        "16 KB page-size devices that mmap can't land "
                        "on a page boundary.",
                        f"{name} zip data offset={offset} "
                        f"(offset % {PAGE_16K} = {offset % PAGE_16K})",
                        "Rebuild with a recent AGP or run "
                        "zipalign -P 16. Compressing the library also "
                        "sidesteps it."))
    finally:
        if raw is not None:
            raw.close()

    meta = {
        "checked_64bit": checked,
        "skipped_32bit": skipped_32,
        "unreadable": unreadable,
        "stored_offset_checked": stored_checked,
        "stored_skipped_extract_native_libs": stored_skipped_extract,
        # True only when every 64-bit lib was actually checked and
        # passed. None = nothing to check (no 64-bit libs) or some
        # lib couldn't be read, so readiness is unknown, not yes.
        "ready": False if bad else (None if unknown or checked == 0
                                     else True),
    }
    hardening_meta = {"checked": hardening_checked, **hardening}
    return _dedupe_findings(findings), meta, hardening_meta


# ---- IPA (iOS) ------------------------------------------------------
# Rule block AH100-AH112. Same deal as the Android side: a first pass
# over what the bundle declares — Info.plist (ATS, URL schemes, file
# sharing, privacy keys), the provisioning profile and the
# entitlements inside it, Mach-O header flags — plus the shared
# secret/endpoint pass over every bundle file. No disassembly, and
# code-signature presence is checked, never verified (that's
# `codesign --verify`, same as apksigner on the Android side).

_APP_PLIST_RE = re.compile(r"^Payload/([^/]+\.app)/Info\.plist$")
_MAX_PROFILE_BYTES = 4 * 1024 * 1024
_MAX_MACHO_HEAD = 16 * 1024 * 1024  # headers + load commands live up front
_MAX_ATS_DOMAINS = 128


def _looks_like_ipa(path: Path) -> bool:
    try:
        with zipfile.ZipFile(path) as archive:
            return any(_APP_PLIST_RE.match(name)
                       for name in archive.namelist()[:_MAX_ENTRIES])
    except _ZIP_ERRORS:
        return False


def _plist_dict(blob: bytes, what: str) -> dict:
    """Parse an XML or binary plist that must be a dict at the top.
    plistlib is stdlib, so binary plists cost no dependency — that
    is most of why IPA support fits in this tool at all."""
    try:
        value = plistlib.loads(blob)
    except Exception as exc:  # malformed binary plists raise widely
        raise ValueError(f"cannot parse {what}: {exc}") from exc
    if not isinstance(value, dict):
        raise ValueError(f"{what} is not a plist dictionary")
    return value


def _ats_findings(plist: dict, where: str) -> list[Finding]:
    findings: list[Finding] = []
    ats = plist.get("NSAppTransportSecurity")
    if not isinstance(ats, dict):
        return findings
    if as_bool(ats.get("NSAllowsArbitraryLoads")):
        findings.append(Finding(
            "AH100", "high", "ATS disabled (arbitrary loads allowed)",
            "NSAllowsArbitraryLoads=true turns App Transport Security "
            "off for the whole app: plain http and weak TLS everywhere, "
            "no per-domain justification.",
            f"{where} NSAppTransportSecurity/NSAllowsArbitraryLoads=true",
            "Remove it and add narrow NSExceptionDomains entries for "
            "the hosts that truly need them."))
        # With ATS fully off, per-domain exceptions are moot noise.
        return findings
    for key, label in (
            ("NSAllowsArbitraryLoadsInWebContent", "web content"),
            ("NSAllowsArbitraryLoadsForMedia", "media loads")):
        if as_bool(ats.get(key)):
            findings.append(Finding(
                "AH102", "medium", f"ATS arbitrary loads for {label}",
                f"{key}=true lets {label} load over plain http / weak "
                "TLS even though the rest of the app is ATS-bound.",
                f"{where} NSAppTransportSecurity/{key}=true",
                "Scope it down or drop it; load that content over "
                "https like everything else."))
    if as_bool(ats.get("NSAllowsLocalNetworking")):
        findings.append(Finding(
            "AH102", "low", "ATS allows local networking loads",
            "NSAllowsLocalNetworking=true permits insecure loads to "
            "local-network hosts. Sometimes needed (IoT setup), "
            "always worth a second look.",
            f"{where} NSAppTransportSecurity/NSAllowsLocalNetworking=true",
            "Keep only if the app really talks to LAN devices."))
    domains = ats.get("NSExceptionDomains")
    if isinstance(domains, dict):
        names = sorted(str(d) for d in domains)
        if len(names) > _MAX_ATS_DOMAINS:
            findings.append(Finding(
                "AH080", "medium",
                "Scan incomplete: too many ATS exception domains",
                f"{len(names)} NSExceptionDomains entries; only the "
                f"first {_MAX_ATS_DOMAINS} were checked.",
                where,
                "Trim the exception list; that many exceptions is "
                "ATS-off with extra steps."))
            names = names[:_MAX_ATS_DOMAINS]
        for domain in names:
            spec = domains.get(domain)
            if not isinstance(spec, dict):
                continue
            insecure = (as_bool(spec.get(
                            "NSExceptionAllowsInsecureHTTPLoads"))
                        or as_bool(spec.get(
                            "NSTemporaryExceptionAllowsInsecureHTTPLoads")))
            if insecure:
                sub = " (including subdomains)" if as_bool(
                    spec.get("NSIncludesSubdomains")) else ""
                findings.append(Finding(
                    "AH101", "medium",
                    f"ATS exception allows http: {domain}",
                    f"NSExceptionDomains lets {_safe_name(domain)}{sub} "
                    "load over plain http. Anyone on the network path "
                    "can read and rewrite that traffic.",
                    f"{where} NSExceptionDomains/{_safe_name(domain)}",
                    "Move the host to https and delete the exception."))
            tls = spec.get("NSExceptionMinimumTLSVersion") or spec.get(
                "NSTemporaryExceptionMinimumTLSVersion")
            weak_tls = isinstance(tls, str) and tls.strip() in (
                "TLSv1.0", "TLSv1.1")
            no_fs = spec.get("NSExceptionRequiresForwardSecrecy") is False
            if weak_tls or no_fs:
                bits = []
                if weak_tls:
                    bits.append(f"minimum TLS {tls.strip()}")
                if no_fs:
                    bits.append("forward secrecy not required")
                findings.append(Finding(
                    "AH101", "low",
                    f"ATS exception weakens TLS: {domain}",
                    f"NSExceptionDomains entry for {_safe_name(domain)}: "
                    + ", ".join(bits) + ".",
                    f"{where} NSExceptionDomains/{_safe_name(domain)}",
                    "Raise the floor to TLS 1.2+ with forward secrecy, "
                    "or drop the exception."))
    return findings


def _url_schemes(plist: dict) -> list[str]:
    schemes: list[str] = []
    types = plist.get("CFBundleURLTypes")
    if isinstance(types, list):
        for entry in types:
            if not isinstance(entry, dict):
                continue
            raw = entry.get("CFBundleURLSchemes")
            if isinstance(raw, list):
                for scheme in raw:
                    if isinstance(scheme, str) and scheme.strip() \
                            and scheme.strip() not in schemes:
                        schemes.append(scheme.strip())
    return schemes


def _privacy_keys(plist: dict) -> list[str]:
    return sorted(k for k in plist
                  if isinstance(k, str) and k.endswith("UsageDescription"))


def _plist_findings(plist: dict, where: str) -> list[Finding]:
    findings = _ats_findings(plist, where)
    if as_bool(plist.get("UIFileSharingEnabled")):
        findings.append(Finding(
            "AH105", "medium", "File sharing enabled (Documents exposed)",
            "UIFileSharingEnabled=true exposes the app Documents "
            "folder over USB/Finder file sharing. Anything the app "
            "drops there is one cable away from anyone holding the "
            "unlocked phone.",
            f"{where} UIFileSharingEnabled=true",
            "Turn it off unless users really need file access; keep "
            "sensitive data out of Documents either way."))
    if as_bool(plist.get("LSSupportsOpeningDocumentsInPlace")):
        findings.append(Finding(
            "AH105", "low", "Opens documents in place",
            "LSSupportsOpeningDocumentsInPlace=true lets other apps "
            "open this app's documents in place instead of copies.",
            f"{where} LSSupportsOpeningDocumentsInPlace=true",
            "Keep only if the app is a document editor that needs it."))
    schemes = _url_schemes(plist)
    if schemes:
        shown = ", ".join(f"{_safe_name(s)}://" for s in schemes[:10])
        findings.append(Finding(
            "AH106", "low",
            f"Custom URL scheme(s) claimed: {shown}",
            "Any installed app can claim the same scheme and "
            "intercept these links (iOS picks a winner, not "
            "necessarily you). Tokens or auth callbacks riding a "
            "custom scheme can land in the wrong app.",
            f"{where} CFBundleURLTypes: {shown}",
            "Prefer universal links (associated domains) for "
            "anything sensitive; treat scheme input as untrusted."))
    privacy = _privacy_keys(plist)
    if privacy:
        findings.append(Finding(
            "AH107", "info",
            f"{len(privacy)} privacy permission(s) declared",
            "Usage-description keys in Info.plist: "
            + ", ".join(privacy[:20])
            + (f" (+{len(privacy) - 20} more)" if len(privacy) > 20 else "")
            + ". Inventory only — the question is whether the app "
            "needs each one.",
            f"{where} " + ", ".join(privacy[:5]),
            "Drop keys for permissions the app no longer uses."))
    # AH151: a usage-description key with an empty (or non-string)
    # value is not a description. iOS shows that string in the
    # permission prompt; empty means a blank prompt, an App
    # Store rejection, and in some flows a crash when the
    # permission is first requested. AH107 lists the key either
    # way — this is the "declared but useless" half.
    empty_usage = [k for k in privacy
                   if not isinstance(plist.get(k), str)
                   or not plist[k].strip()]
    if empty_usage:
        findings.append(Finding(
            "AH151", "low",
            "Empty privacy usage description(s): "
            + ", ".join(empty_usage[:5]),
            "These *UsageDescription keys are present but empty: "
            + ", ".join(empty_usage)
            + ". The permission prompt would show a blank "
            "reason, which App Review rejects and users "
            "rightly distrust.",
            f"{where} " + ", ".join(
                f"{k}=(empty)" for k in empty_usage[:5]),
            "Write the actual reason, or drop the key and the "
            "permission request behind it."))
    # AH138 background modes. location/audio keep the app
    # running (and sensing) with the screen off — the two modes
    # spyware and over-eager analytics both want. voip/bluetooth/
    # processing are persistence with narrower excuses. fetch and
    # remote-notification are ordinary and stay quiet.
    modes = plist.get("UIBackgroundModes")
    if isinstance(modes, list):
        _BG = {"location": "medium", "audio": "medium",
               "voip": "low", "bluetooth-central": "low",
               "bluetooth-peripheral": "low",
               "external-accessory": "low", "processing": "low"}
        hits = [str(m) for m in modes
                if isinstance(m, str) and m in _BG]
        if hits:
            severity = "medium" if any(
                _BG[h] == "medium" for h in hits) else "low"
            findings.append(Finding(
                "AH138", severity,
                f"Sensitive background mode(s): {', '.join(hits)}",
                "UIBackgroundModes declares "
                + ", ".join(hits)
                + ": this app keeps running in the background "
                + ("with location/microphone access. "
                   if severity == "medium" else
                   "beyond the usual fetch/push wakeups. ")
                + "Navigation, calls and music have a reason; "
                "an app that also tracks in the background "
                "should be able to explain itself in the "
                "privacy label.",
                f"{where} UIBackgroundModes={hits}",
                "Drop modes the feature doesn't need; location/"
                "audio in the background deserve a user-facing "
                "switch and an honest privacy label."))
    # AH173: always-on location declaration. AH107 inventories
    # usage keys and AH138 grades the background mode; the
    # Always keys are the ask itself — location even when the
    # app isn't in use. WhenInUse-only is the normal shape and
    # stays quiet (it's in the AH107 inventory already).
    always_loc = [k for k in (
        "NSLocationAlwaysUsageDescription",
        "NSLocationAlwaysAndWhenInUseUsageDescription")
        if k in plist]
    if always_loc:
        findings.append(Finding(
            "AH173", "medium",
            "Always-on location declared: "
            + ", ".join(always_loc),
            "Info.plist declares "
            + ", ".join(always_loc)
            + ": this app asks for location even when it isn't "
            "in use. Navigation/geofencing have a reason; "
            "anything else is background tracking with a "
            "permission prompt. (WhenInUse-only doesn't fire "
            "this.)",
            f"{where} " + ", ".join(always_loc),
            "Ask WhenInUse first and upgrade to Always only "
            "for a feature the user turned on."))
    # AH174: broad document-type claim. CFBundleDocumentTypes
    # with public.data / public.item / public.content means
    # "open any file with me" — every document type the system
    # offers lands in this app's handler list, including ones
    # it never tested. Specific UTIs (com.adobe.pdf) are the
    # normal editor shape and stay quiet.
    doc_types = plist.get("CFBundleDocumentTypes")
    if isinstance(doc_types, list):
        broad = []
        for entry in doc_types:
            if not isinstance(entry, dict):
                continue
            utis = entry.get("LSItemContentTypes")
            if isinstance(utis, list):
                broad.extend(
                    str(u) for u in utis
                    if str(u).strip().lower() in (
                        "public.data", "public.item",
                        "public.content"))
        if broad:
            shown = ", ".join(sorted(set(broad))[:4])
            findings.append(Finding(
                "AH174", "low",
                f"Claims to open any file type ({shown})",
                "CFBundleDocumentTypes claims " + shown
                + ": this app offers itself as a handler for "
                "essentially every file. Untrusted documents "
                "of types it never tested get routed into its "
                "parsers, and users see it in every Open-In "
                "sheet.",
                f"{where} CFBundleDocumentTypes "
                f"LSItemContentTypes={shown}",
                "Claim the specific UTIs the app really opens."))
    # AH175: LSApplicationQueriesSchemes probing. Querying a
    # scheme tells the app whether another app is installed —
    # a couple of partner schemes is integration, a list
    # probing jailbreak stores / social / payment apps (or a
    # long list of anything) is installed-app fingerprinting.
    queries = plist.get("LSApplicationQueriesSchemes")
    if isinstance(queries, list):
        schemes = [str(q).strip().lower() for q in queries
                   if isinstance(q, str) and q.strip()]
        _PROBE = {"cydia", "sileo", "zebra", "filza",
                  "whatsapp", "tg", "telegram", "weixin",
                  "wechat", "alipay", "fb", "instagram",
                  "twitter", "snapchat", "line"}
        probed = sorted(set(schemes) & _PROBE)
        if probed or len(schemes) >= 10:
            shown = ", ".join(
                _safe_name(x) for x in (probed or schemes[:10]))
            findings.append(Finding(
                "AH175", "low",
                "Probes installed apps via URL schemes: "
                + shown,
                f"LSApplicationQueriesSchemes lists "
                f"{len(schemes)} scheme(s)"
                + (f", including {shown} — asking iOS whether "
                   "those apps are installed"
                   if probed else
                   " — a long probe list")
                + ". A partner-app check or two is integration; "
                "probing jailbreak/social/payment apps is "
                "installed-app fingerprinting that belongs in "
                "the privacy label.",
                f"{where} LSApplicationQueriesSchemes="
                f"{shown} ({len(schemes)} total)",
                "Query only schemes of apps you actually "
                "integrate with."))

    # AH196: claiming a system URL scheme. AH106 grades custom
    # schemes low (anyone can claim them); claiming http/https/
    # tel/sms/mailto & friends is the inverse -- this app wants
    # to intercept links the system apps own. iOS mostly won't
    # hand those over, but the declaration is intent, and on
    # jailbroken/sideloaded setups it can win.
    _SYSTEM_SCHEMES = {"http", "https", "tel", "telprompt",
                       "sms", "mailto", "facetime",
                       "facetime-audio", "maps", "itms-apps",
                       "app-settings"}
    claimed = sorted({x.lower() for x in schemes}
                     & _SYSTEM_SCHEMES)
    if claimed:
        shown = ", ".join(f"{c}://" for c in claimed[:6])
        findings.append(Finding(
            "AH196", "medium",
            f"Claims system URL scheme(s): {shown}",
            "CFBundleURLTypes claims " + shown + ": scheme(s) "
            "the system apps own. A custom scheme (AH106) is "
            "yours to lose; claiming tel/https/mailto is "
            "asking to intercept other apps' links and calls.",
            f"{where} CFBundleURLTypes: {shown}",
            "Drop system schemes; claim only your own custom "
            "scheme, or use universal links."))
    # AH197: Bonjour LAN discovery breadth. Declaring your own
    # service type is the normal iOS 14 shape and stays quiet.
    # Browsing generic infrastructure types (http/ssh/smb/
    # airplay/printer...) or a long list is local-network
    # enumeration: mapping what's on the user's Wi-Fi.
    bonjour = plist.get("NSBonjourServices")
    if isinstance(bonjour, list):
        services = [str(x).strip().lower() for x in bonjour
                    if isinstance(x, str) and x.strip()]
        _INFRA = {"_http._tcp", "_https._tcp", "_ssh._tcp",
                  "_smb._tcp", "_afpovertcp._tcp",
                  "_airplay._tcp", "_raop._tcp",
                  "_printer._tcp", "_ipp._tcp",
                  "_ftp._tcp", "_telnet._tcp",
                  "_workstation._tcp", "_device-info._tcp"}
        infra = sorted(set(services) & _INFRA)
        if infra or len(services) >= 8:
            shown = ", ".join(
                _safe_name(x) for x in (infra or services[:8]))
            findings.append(Finding(
                "AH197", "low",
                "Broad Bonjour local-network discovery: "
                + shown,
                f"NSBonjourServices declares {len(services)} "
                "service type(s)"
                + (f", including generic infrastructure "
                   f"types ({shown})" if infra else "")
                + ". Browsing those enumerates devices and "
                "services on the user's local network. Your "
                "own service type is integration; mapping the "
                "LAN belongs in the privacy label.",
                f"{where} NSBonjourServices={shown} "
                f"({len(services)} total)",
                "Declare only the service types of devices "
                "you actually integrate with."))
    # AH198: simulator build metadata in the bundle. AH181
    # grades the Mach-O platform; DTPlatformName/DTSDKName/
    # CFBundleSupportedPlatforms are the plist half of the
    # same story -- a simulator build that escaped into an
    # .ipa. iphoneos/macosx (Catalyst) stay quiet.
    sim_bits = []
    for key in ("DTPlatformName", "DTSDKName"):
        value = plist.get(key)
        if isinstance(value, str) and \
                "iphonesimulator" in value.strip().lower():
            sim_bits.append(f"{key}={_safe_name(value.strip())}")
    supported = plist.get("CFBundleSupportedPlatforms")
    if isinstance(supported, list) and any(
            isinstance(x, str)
            and x.strip().lower() == "iphonesimulator"
            for x in supported):
        sim_bits.append(
            "CFBundleSupportedPlatforms contains "
            "iPhoneSimulator")
    if sim_bits:
        findings.append(Finding(
            "AH198", "medium",
            "Simulator build metadata in bundle",
            "Info.plist says this was built for the simulator ("
            + "; ".join(sim_bits)
            + "). Simulator slices don't run on devices and "
            "usually mean a dev build escaped; whatever else "
            "is in this bundle wasn't built for distribution.",
            f"{where} " + "; ".join(sim_bits),
            "Ship a device (iphoneos) build; keep simulator "
            "products out of release bundles."))
    # AH199: network-extension provider declared in the
    # extension plist. AH162/AH183 grade the entitlement when
    # a profile/embedded copy is readable; the extension
    # point identifier is in every build, App Store included.
    # packet-tunnel/app-proxy/dns-proxy/filter see or reroute
    # traffic. Share/widget/today points stay quiet.
    extension = plist.get("NSExtension")
    if isinstance(extension, dict):
        point = extension.get("NSExtensionPointIdentifier")
        _NET_POINTS = {
            "com.apple.networkextension.packet-tunnel":
                "packet tunnel (VPN: all IP traffic)",
            "com.apple.networkextension.app-proxy":
                "app proxy (TCP/UDP flows)",
            "com.apple.networkextension.dns-proxy":
                "DNS proxy (every lookup)",
            "com.apple.networkextension.filter-data":
                "content filter (allow/deny other apps' "
                "connections)",
            "com.apple.networkextension.filter-control":
                "content filter control",
        }
        if isinstance(point, str) and point.strip() in _NET_POINTS:
            label = _NET_POINTS[point.strip()]
            findings.append(Finding(
                "AH199", "medium",
                f"Network extension provider: {label}",
                f"NSExtensionPointIdentifier={point.strip()} "
                f"is a {label} provider. That is traffic-"
                "interception capability shipping in the "
                "bundle, entitlement or no entitlement "
                "visible. VPN/filter apps do this on purpose; "
                "anything else needs a story.",
                f"{where} NSExtensionPointIdentifier="
                f"{point.strip()}",
                "Keep network extensions only for a VPN/"
                "filter feature the user turned on, and say "
                "where traffic goes."))

    minimum = plist.get("MinimumOSVersion")
    if isinstance(minimum, str):
        match = re.match(r"(\d+)", minimum.strip())
        if match and int(match.group(1)) <= 13:
            findings.append(Finding(
                "AH111", "low",
                f"Very old minimum iOS version ({minimum.strip()})",
                "MinimumOSVersion this old keeps the app installable "
                "on iOS releases that no longer get security fixes, "
                "and usually means old SDK defaults ride along.",
                f"{where} MinimumOSVersion={_safe_name(minimum.strip())}",
                "Raise the deployment target to a supported iOS."))
    return findings



def _powerful_entitlements(entitlements: dict) -> list:
    """[(severity, label)] for the entitlements that need Apple
    approval for a reason (AH162 profile / AH183 embedded).
    Normal keychain groups (TEAM.bundle) and ordinary
    capabilities stay quiet; wildcard keychain access is the
    risky shape."""
    powerful: list[tuple[str, str]] = []  # (severity, label)
    if as_bool(entitlements.get(
            "com.apple.developer.usernotifications"
            ".critical-alerts")):
        powerful.append((
            "medium",
            "critical-alerts (bypasses silent mode / "
            "Do Not Disturb)"))
    if as_bool(entitlements.get(
            "com.apple.developer.family-controls")):
        powerful.append((
            "medium",
            "family-controls (Screen Time control over "
            "other apps)"))
    vpn_api = entitlements.get(
        "com.apple.developer.networking.vpn.api")
    if isinstance(vpn_api, list) and vpn_api:
        powerful.append((
            "medium",
            "networking.vpn.api (can configure a VPN)"))
    net_ext = entitlements.get(
        "com.apple.developer.networking.networkextension")
    if isinstance(net_ext, list) and net_ext:
        kinds = [str(k) for k in net_ext]
        tunnel = any("packet-tunnel" in k
                     or "app-proxy" in k for k in kinds)
        powerful.append((
            "medium" if tunnel else "low",
            "networkextension (" + ", ".join(
                _safe_name(k) for k in kinds[:4]) + ")"))
    keychain = entitlements.get("keychain-access-groups")
    if isinstance(keychain, list):
        wild = [str(g) for g in keychain
                if str(g).strip() == "*"
                or str(g).strip().endswith(".*")]
        if wild:
            powerful.append((
                "medium",
                "keychain-access-groups wildcard ("
                + ", ".join(_safe_name(g) for g in wild[:3])
                + ")"))
    return powerful


def _profile_findings(blob: bytes, where: str,
                      bundle_id: str = "") -> tuple[list[Finding], dict]:
    """embedded.mobileprovision is a CMS-signed plist; the plist is
    plain XML inside the DER wrapper, so slice it out and parse.
    Presence alone is a finding: App Store IPAs don't carry one,
    dev/ad-hoc builds do — with device UDIDs and certs inside."""
    info: dict = {"path": _safe_name(where)}
    findings: list[Finding] = []
    start = blob.find(b"<?xml")
    end = blob.rfind(b"</plist>")
    profile: dict = {}
    if start >= 0 and end > start:
        try:
            profile = _plist_dict(blob[start:end + len(b"</plist>")], where)
        except ValueError:
            profile = {}
    name = profile.get("Name")
    devices = profile.get("ProvisionedDevices")
    device_count = len(devices) if isinstance(devices, list) else 0
    expiry = profile.get("ExpirationDate")
    expired = isinstance(expiry, datetime) and expiry < datetime.now(
        timezone.utc).replace(tzinfo=None)
    if isinstance(name, str):
        info["name"] = _safe_name(name)
    info["provisioned_devices"] = device_count
    if isinstance(expiry, datetime):
        info["expires"] = expiry.date().isoformat()
    info["expired"] = bool(expired)
    detail = ("A provisioning profile is embedded in the bundle. "
              "App Store builds don't ship one; dev/ad-hoc builds do, "
              "and it carries signing certs"
              + (f" and {device_count} device UDID(s)" if device_count
                 else "")
              + (f". Profile '{_safe_name(name)}'" if isinstance(name, str)
                 else "")
              + (f" expired {expiry.date().isoformat()}." if expired
                 else (f" expires {expiry.date().isoformat()}."
                       if isinstance(expiry, datetime) else ".")))
    findings.append(Finding(
        "AH108", "medium", "Provisioning profile embedded in IPA",
        detail, _safe_name(where),
        "Ship an App Store / TestFlight build for distribution; "
        "don't pass dev-signed IPAs around."))
    entitlements = profile.get("Entitlements")
    if isinstance(entitlements, dict):
        if as_bool(entitlements.get("get-task-allow")):
            info["get_task_allow"] = True
            findings.append(Finding(
                "AH103", "high", "App is debuggable (get-task-allow)",
                "The provisioning profile's entitlements set "
                "get-task-allow=true: anyone with the device can "
                "attach a debugger and read process memory. This is "
                "a development build.",
                f"{_safe_name(where)} Entitlements/get-task-allow=true",
                "Distribute a release build signed without "
                "get-task-allow."))
        aps = entitlements.get("aps-environment")
        if isinstance(aps, str):
            info["aps_environment"] = _safe_name(aps)
            if aps.strip() == "development":
                findings.append(Finding(
                    "AH104", "medium",
                    "Push entitlement is development (aps-environment)",
                    "aps-environment=development means this build "
                    "talks to the APNs sandbox; production pushes "
                    "won't reach it. Usually a dev build that escaped.",
                    f"{_safe_name(where)} Entitlements/"
                    "aps-environment=development",
                    "Sign the distribution build with the production "
                    "aps-environment."))
        # AH150: the profile was issued for a different app.
        # application-identifier is TEAMID.bundle-id (or a
        # wildcard TEAMID.com.example.* / TEAMID.*). Only graded
        # when the caller knows this profile belongs to the main
        # app — an extension's profile legitimately names the
        # extension's bundle id, so those pass bundle_id="".
        app_id = entitlements.get("application-identifier")
        if bundle_id and isinstance(app_id, str) \
                and "." in app_id:
            info["application_identifier"] = _safe_name(app_id)
            _team, _dot, profile_bundle = app_id.partition(".")
            wildcard = profile_bundle == "*" or (
                profile_bundle.endswith(".*")
                and bundle_id.startswith(profile_bundle[:-1]))
            if profile_bundle and not wildcard \
                    and profile_bundle != bundle_id:
                findings.append(Finding(
                    "AH150", "medium",
                    "Provisioning profile is for a different app",
                    f"The embedded profile's application-"
                    f"identifier is {_safe_name(app_id)}, but "
                    f"this bundle is {_safe_name(bundle_id)}. "
                    "That profile doesn't authorize this app — "
                    "wrong profile in the build, or a bundle id "
                    "that changed after signing.",
                    f"{_safe_name(where)} Entitlements/"
                    f"application-identifier="
                    f"{_safe_name(app_id)} bundle="
                    f"{_safe_name(bundle_id)}",
                    "Re-sign with the profile issued for this "
                    "bundle id."))
        powerful = _powerful_entitlements(entitlements)
        if powerful:
            info["powerful_entitlements"] = [
                label for _sev, label in powerful]
            findings.append(Finding(
                "AH162",
                "medium" if any(sev == "medium"
                                for sev, _l in powerful)
                else "low",
                "Powerful entitlements in provisioning profile",
                "The profile grants: "
                + "; ".join(label for _sev, label in powerful)
                + ". These need Apple approval for a reason — "
                "critical alerts, VPN/packet-tunnel, Screen "
                "Time control and wildcard keychain access are "
                "exactly what a repackaged build would want. "
                "Only profile-carrying builds show this; an "
                "App Store IPA has no profile, so no finding "
                "there proves nothing either way.",
                f"{_safe_name(where)} Entitlements: "
                + "; ".join(label for _sev, label in powerful),
                "Confirm each entitlement matches a shipped "
                "feature and the App Store approval for it."))
    return findings, info


_MACHO_ARCH = {7: "i386", 0x01000007: "x86_64", 12: "arm",
               0x0100000C: "arm64", 0x0200000C: "arm64_32"}


def _macho_path_risk(path: str) -> str | None:
    """Severity for an LC_RPATH / dylib load path, or None.

    @rpath/... and @executable_path/Frameworks are the normal
    shapes and stay quiet — the rpath entries themselves are
    what's graded. An extension reaching
    @executable_path/../../Frameworks is also normal (it lives
    in PlugIns/, the frameworks don't), so that exact climb
    into Frameworks is quiet; climbing further, or climbing
    somewhere else, is not. Relative paths and shared/tmp
    locations are the dylib-hijack shape (AH161), same idea as
    ELF AH148. Absolute paths outside the system dirs are low:
    they mostly don't exist on a stock device."""
    if not path:
        return "medium"  # empty search path entry
    if path.startswith(("/tmp/", "/var/tmp/", "/private/tmp/",
                        "/var/mobile/Media", "/private/var/mobile")):
        return "medium"
    if path.startswith("/"):
        if path.startswith(("/usr/lib/", "/System/",
                            "/Library/Frameworks/")):
            return None
        return "low"
    for prefix in ("@executable_path/", "@loader_path/"):
        if path.startswith(prefix):
            rest = path[len(prefix):]
            ups = 0
            while rest.startswith("../"):
                ups += 1
                rest = rest[3:]
            if ups == 0:
                return None
            if rest.startswith("Frameworks") and ups <= 2:
                return None
            return "medium" if ups >= 3 else "low"
    if path.startswith("@rpath/"):
        return None
    return "medium"  # relative: resolved against cwd/search


_MACHO_PLATFORMS = {
    1: "macos", 2: "ios", 3: "tvos", 4: "watchos",
    5: "bridgeos", 6: "mac-catalyst", 7: "ios-simulator",
    8: "tvos-simulator", 9: "watchos-simulator",
    10: "driverkit", 11: "visionos", 12: "visionos-simulator"}
# LC_VERSION_MIN_* command -> platform id, for slices built
# before LC_BUILD_VERSION existed.
_VERSION_MIN_PLATFORMS = {0x24: 1, 0x25: 2, 0x2F: 3, 0x30: 4}
_MAX_CODESIG_BYTES = 8 * 1024 * 1024


def _macho_slice(head: bytes, offset: int) -> dict | None:
    """One thin Mach-O header at `offset`: arch, PIE/stack-exec
    flags, cryptid, LC_RPATH + dylib load paths (AH160/AH161),
    segments + sections, build-version platform (AH180/AH181)
    and the LC_CODE_SIGNATURE location (AH182/AH183; the blob
    itself is read by _macho_findings, it lives at EOF).
    None if the bytes there aren't a Mach-O header we can read."""
    if offset < 0 or offset + 28 > len(head):
        return None
    magic = head[offset:offset + 4]
    # magic as stored: FE ED FA CF = 64-bit BE, CF FA ED FE = 64 LE...
    layouts = {b"\xfe\xed\xfa\xcf": (">", True), b"\xcf\xfa\xed\xfe": ("<", True),
               b"\xfe\xed\xfa\xce": (">", False), b"\xce\xfa\xed\xfe": ("<", False)}
    if magic not in layouts:
        return None
    endian, is64 = layouts[magic]
    cputype, _sub, _ftype, ncmds, sizeofcmds, flags = struct.unpack_from(
        endian + "IIIIII", head, offset + 4)
    cryptid = None
    rpaths: list[str] = []
    dylib_paths: list[str] = []
    segments: list[dict] = []
    platform = None
    min_os = ""
    code_signature = None
    pos = offset + (32 if is64 else 28)
    end = min(len(head), pos + sizeofcmds)
    for _ in range(min(ncmds, 4096)):
        if pos + 8 > end:
            break
        cmd, cmdsize = struct.unpack_from(endian + "II", head, pos)
        if cmdsize < 8 or pos + cmdsize > offset + (32 if is64 else 28) \
                + sizeofcmds + 8:
            break
        if cmd in (0x21, 0x2C) and pos + 20 <= len(head):  # LC_ENCRYPTION_INFO(_64)
            cryptid = struct.unpack_from(endian + "I", head, pos + 16)[0]
        # LC_SEGMENT_64 / LC_SEGMENT: name, protections, section
        # names. initprot is what the segment maps as; maxprot
        # alone would false-positive on JIT-shaped segments.
        if cmd in (0x19, 0x01) and pos + cmdsize <= end:
            seg64 = cmd == 0x19
            fixed = 72 if seg64 else 56
            if cmdsize >= fixed:
                segname = head[pos + 8:pos + 24].split(
                    b"\x00", 1)[0].decode("utf-8", "replace")
                if seg64:
                    maxprot, initprot = struct.unpack_from(
                        endian + "ii", head, pos + 56)
                    nsects = struct.unpack_from(
                        endian + "I", head, pos + 64)[0]
                else:
                    maxprot, initprot = struct.unpack_from(
                        endian + "ii", head, pos + 40)
                    nsects = struct.unpack_from(
                        endian + "I", head, pos + 48)[0]
                sect_size = 80 if seg64 else 68
                sections = []
                for s in range(min(nsects, 256)):
                    at = pos + fixed + s * sect_size
                    if at + 16 > pos + cmdsize:
                        break
                    sections.append(head[at:at + 16].split(
                        b"\x00", 1)[0].decode("utf-8", "replace"))
                segments.append({
                    "name": segname, "initprot": initprot,
                    "maxprot": maxprot,
                    "sections": sections[:64]})
        # LC_BUILD_VERSION: platform is the truth about what
        # this slice was built for — a simulator slice in an
        # .ipa is a dev build that escaped (AH181).
        if cmd == 0x32 and pos + 24 <= end:
            plat, minos = struct.unpack_from(
                endian + "II", head, pos + 8)
            platform = plat
            min_os = (f"{minos >> 16}."
                      f"{(minos >> 8) & 0xFF}.{minos & 0xFF}")
        elif cmd in _VERSION_MIN_PLATFORMS \
                and platform is None and pos + 16 <= end:
            platform = _VERSION_MIN_PLATFORMS[cmd]
            minos = struct.unpack_from(
                endian + "I", head, pos + 8)[0]
            min_os = (f"{minos >> 16}."
                      f"{(minos >> 8) & 0xFF}.{minos & 0xFF}")
        # LC_CODE_SIGNATURE: linkedit_data (dataoff, datasize),
        # offset relative to this slice in a fat binary.
        if cmd == 0x1D and pos + 16 <= end:
            dataoff, datasize = struct.unpack_from(
                endian + "II", head, pos + 8)
            code_signature = {"dataoff": dataoff,
                              "datasize": datasize}
        # LC_RPATH / dylib commands carry a string offset at +8;
        # the string must sit inside this command, not wander
        # into whatever follows it.
        if cmd in (0x8000001C, 0x0C, 0x80000018, 0x1F,
                   0x80000023, 0x20) and pos + 12 <= end:
            str_off = struct.unpack_from(
                endian + "I", head, pos + 8)[0]
            if 12 <= str_off < cmdsize:
                raw = head[pos + str_off:pos + cmdsize]
                text = raw.split(b"\x00", 1)[0][:512].decode(
                    "utf-8", "replace")
                if cmd == 0x8000001C:
                    rpaths.append(text)
                else:
                    dylib_paths.append(text)
        pos += cmdsize
    return {"arch": _MACHO_ARCH.get(cputype, f"cpu{cputype:#x}"),
            "pie": bool(flags & 0x200000),  # MH_PIE
            # MH_ALLOW_STACK_EXECUTION: stack pages executable.
            "stack_exec": bool(flags & 0x20000),
            "cryptid": cryptid,
            "segments": segments[:32],
            "platform": _MACHO_PLATFORMS.get(platform)
            if platform is not None else None,
            "platform_id": platform,
            "min_os": min_os,
            "code_signature": code_signature,
            "slice_offset": offset,
            "rpaths": rpaths[:32],
            "dylib_paths": dylib_paths[:64]}



def _code_signature_info(blob: bytes) -> dict:
    """Parse an LC_CODE_SIGNATURE superblob (all big-endian).

    Returns CodeDirectory flags/ident and the embedded
    entitlements dict when the XML slot is present. This is
    the signature the kernel actually enforces — unlike the
    provisioning profile, an App Store IPA still carries it,
    so get-task-allow / powerful entitlements stop being
    invisible on store builds (AH182/AH183). Presence/shape
    only, same as everywhere: no hash verification."""
    info: dict = {"parsed": False}
    if len(blob) < 12:
        info["error"] = "superblob too small"
        return info
    magic, length, count = struct.unpack_from(">III", blob, 0)
    if magic != 0xFADE0CC0:
        info["error"] = f"bad superblob magic {magic:#x}"
        return info
    if length > len(blob) or count > 64 \
            or 12 + count * 8 > len(blob):
        info["error"] = "superblob index past blob"
        return info
    slots: dict[int, tuple[int, int]] = {}
    for i in range(count):
        slot_type, slot_off = struct.unpack_from(
            ">II", blob, 12 + i * 8)
        if slot_off + 8 > length:
            info["error"] = "superblob slot past blob"
            return info
        _magic, slot_len = struct.unpack_from(
            ">II", blob, slot_off)
        if slot_len < 8 or slot_off + slot_len > length:
            info["error"] = "superblob slot size past blob"
            return info
        slots.setdefault(slot_type, (slot_off, slot_len))
    info["parsed"] = True
    info["slots"] = sorted(slots)
    # Primary CodeDirectory (slot 0): flags at +12, ident
    # offset at +20. Alternate CDs (0x1000+) say the same.
    if 0 in slots:
        off, slot_len = slots[0]
        cd_magic = struct.unpack_from(">I", blob, off)[0]
        if cd_magic == 0xFADE0C02 and slot_len >= 44:
            flags = struct.unpack_from(">I", blob, off + 12)[0]
            ident_off = struct.unpack_from(
                ">I", blob, off + 20)[0]
            info["flags"] = flags
            info["adhoc"] = bool(flags & 0x0002)        # CS_ADHOC
            info["linker_signed"] = bool(
                flags & 0x20000)                        # CS_LINKER_SIGNED
            info["get_task_allow_flag"] = bool(
                flags & 0x0004)                         # CS_GET_TASK_ALLOW
            info["hardened_runtime"] = bool(
                flags & 0x10000)                        # CS_RUNTIME
            if 0 < ident_off < slot_len:
                raw = blob[off + ident_off:off + slot_len]
                info["ident"] = _safe_name(raw.split(
                    b"\x00", 1)[0][:256].decode(
                        "utf-8", "replace"))
    # Embedded entitlements: slot 5 is an XML plist behind an
    # 8-byte blob header; slot 7 is the DER form (recorded,
    # not parsed — no DER entitlement reader here).
    if 7 in slots:
        info["entitlements_der_present"] = True
    if 5 in slots:
        off, slot_len = slots[5]
        ent_magic = struct.unpack_from(">I", blob, off)[0]
        if ent_magic == 0xFADE7171 and slot_len > 8:
            try:
                entitlements = plistlib.loads(
                    blob[off + 8:off + slot_len])
            except Exception:
                entitlements = None
            if isinstance(entitlements, dict):
                info["entitlements"] = entitlements
                info["entitlement_keys"] = sorted(
                    _safe_name(str(k))
                    for k in entitlements)[:64]
    return info


def _entry_reader(archive, info):
    """Bounded random read of one zip entry, for the code
    signature blob at EOF that the header window never sees.
    Seeking inside a deflated entry decompresses everything
    before the offset, so the offset is capped too -- a header
    claiming its signature at 2 GiB in a zeros entry otherwise
    costs 2 GiB of decompression for an 8 MiB blob. Past the cap
    the caller reports the signature unread (AH080)."""
    def read_at(offset: int, size: int) -> bytes:
        if offset < 0 or offset > 256 * 1024 * 1024:
            return b""
        try:
            with archive.open(info) as fh:
                fh.seek(offset)
                return fh.read(min(size, _MAX_CODESIG_BYTES))
        except (*_ZIP_ERRORS, OSError, ValueError):
            return b""
    return read_at


def _macho_findings(head: bytes, where: str, read_at=None,
                    file_size: int | None = None) -> tuple[list[Finding], dict]:
    findings: list[Finding] = []
    slices: list[dict] = []
    unchecked = 0
    if head[:4] in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):
        is64 = head[:4] == b"\xca\xfe\xba\xbf"
        if len(head) >= 8:
            count = struct.unpack_from(">I", head, 4)[0]
            step = 32 if is64 else 20
            for i in range(min(count, 32)):
                entry = 8 + i * step
                if entry + step > len(head):
                    unchecked += 1
                    continue
                offset = struct.unpack_from(
                    ">Q" if is64 else ">I", head,
                    entry + 8)[0]
                parsed = _macho_slice(head, offset)
                if parsed is None:
                    unchecked += 1
                else:
                    slices.append(parsed)
    else:
        parsed = _macho_slice(head, 0)
        if parsed is not None:
            slices.append(parsed)
    info: dict = {"slices": slices}
    if not slices:
        findings.append(Finding(
            "AH080", "info", "Executable is not a readable Mach-O",
            "The bundle executable's header didn't parse as Mach-O "
            "(or its slices sit past the read window), so header "
            "checks like PIE didn't run.",
            _safe_name(where),
            "Check the executable separately (file / otool -hv)."))
        return findings, info
    no_pie = [s["arch"] for s in slices if not s["pie"]]
    if no_pie:
        findings.append(Finding(
            "AH110", "medium", "Executable not built as PIE (no ASLR)",
            "MH_PIE is missing for slice(s): " + ", ".join(no_pie)
            + ". Without position-independent code the executable "
            "loads at a fixed address, which makes memory-corruption "
            "exploits much easier to aim.",
            f"{_safe_name(where)} MH_PIE missing ({', '.join(no_pie)})",
            "Build with Xcode's default PIE setting (don't pass "
            "-no_pie)."))
    # AH160: MH_ALLOW_STACK_EXECUTION. Xcode doesn't set this
    # for ordinary apps; an executable stack turns a memory
    # bug into shellcode on the stack. Per-slice, like PIE.
    stack_exec = [s["arch"] for s in slices if s.get("stack_exec")]
    if stack_exec:
        findings.append(Finding(
            "AH160", "medium",
            "Executable allows stack execution",
            "MH_ALLOW_STACK_EXECUTION is set for slice(s): "
            + ", ".join(stack_exec)
            + ". Stack pages are executable, so injected "
            "shellcode doesn't need a separate mapping. "
            "Normal Xcode builds don't set this.",
            f"{_safe_name(where)} MH_ALLOW_STACK_EXECUTION "
            f"({', '.join(stack_exec)})",
            "Drop -Wl,-allow_stack_execute / the linker flag "
            "that set it."))
    # AH161: LC_RPATH / dylib load paths that point somewhere
    # another app (or a dropped file) can plant a library.
    # Normal @rpath + Frameworks shapes are quiet (see
    # _macho_path_risk); load commands past the read window
    # simply aren't in the lists, so no negative claim.
    risky: list[tuple[str, str]] = []  # (severity, evidence)
    for s in slices:
        for kind, paths in (("LC_RPATH", s.get("rpaths") or []),
                            ("dylib", s.get("dylib_paths") or [])):
            for path in paths:
                severity = _macho_path_risk(path)
                if severity:
                    risky.append((severity,
                                  f"{kind} {path or '(empty)'} "
                                  f"[{s['arch']}]"))
    if risky:
        severity = "medium" if any(
            sev == "medium" for sev, _e in risky) else "low"
        shown = "; ".join(_safe_name(e) for _sev, e in risky[:6])
        findings.append(Finding(
            "AH161", severity,
            "Dylib search/load path points outside the bundle",
            "Load commands name library paths that resolve "
            "outside the app bundle / system dirs: " + shown
            + ". A relative, tmp/shared-storage or "
            "bundle-escaping search path is where a planted "
            "dylib gets loaded instead of the real one "
            "(same shape as ELF AH148). @rpath and "
            "@executable_path/Frameworks are the normal "
            "shapes and aren't listed.",
            f"{_safe_name(where)} {shown}",
            "Keep LC_RPATH at @executable_path/Frameworks "
            "(extensions: ../../Frameworks) and load system "
            "dylibs by their /usr/lib or /System paths."))
    # AH172: LC_ENCRYPTION_INFO present but cryptid=0. App
    # Store binaries ship FairPlay-encrypted (cryptid=1); an
    # explicit 0 means a dev/ad-hoc build or a decrypted
    # (repackaged) binary. No encryption command at all is
    # not graded — can't tell, don't pretend. Low: provenance
    # signal, not a vulnerability.
    unencrypted = [s["arch"] for s in slices
                   if s.get("cryptid") == 0]
    if unencrypted:
        findings.append(Finding(
            "AH172", "low",
            "Executable is not FairPlay-encrypted (cryptid=0)",
            "LC_ENCRYPTION_INFO says cryptid=0 for slice(s): "
            + ", ".join(unencrypted)
            + ". App Store builds are encrypted (cryptid=1); "
            "this is a development/ad-hoc build or a decrypted "
            "repackage. Strings and code are fully readable, "
            "which is also why the secret grep sees more here "
            "than it would on the store build.",
            f"{_safe_name(where)} cryptid=0 "
            f"({', '.join(unencrypted)})",
            "Distribute the App Store / TestFlight build; "
            "treat decrypted IPAs from elsewhere as "
            "repackaged until proven otherwise."))
    # AH180: writable+executable segment / writable __TEXT.
    # Segment initprot is what dyld maps; a W+X segment is
    # shellcode housing, writable __TEXT means code pages can
    # be patched in place. Normal shapes (__TEXT r-x, __DATA
    # rw-) stay quiet; maxprot is not graded.
    wx_segments: list[str] = []
    for s in slices:
        for seg in s.get("segments") or []:
            prot = seg["initprot"]
            if prot & 0x2 and prot & 0x4:      # VM_PROT_WRITE|EXECUTE
                wx_segments.append(
                    f"{seg['name']} initprot={prot} [{s['arch']}]")
            elif seg["name"] == "__TEXT" and prot & 0x2:
                wx_segments.append(
                    f"__TEXT writable initprot={prot} "
                    f"[{s['arch']}]")
    if wx_segments:
        shown = "; ".join(_safe_name(x)
                          for x in wx_segments[:6])
        findings.append(Finding(
            "AH180", "medium",
            "Mach-O segment is writable and executable",
            f"{_safe_name(where)}: {shown}. Writable memory "
            "that also executes (or a writable __TEXT) is "
            "where injected code lives; a normal Xcode link "
            "maps __TEXT r-x and __DATA rw-, never both. "
            "Usually a hand-rolled linker flag or a "
            "protector/packer segment.",
            f"{_safe_name(where)} {shown}",
            "Drop the segment protection override; let "
            "__TEXT stay r-x and data stay non-executable."))
    # AH181: simulator / non-iOS platform slice. The bundle
    # claims to be an iOS app; LC_BUILD_VERSION says the
    # slice was built for the simulator (or macOS/driverkit),
    # which won't run on a device — dev build provenance.
    wrong_platform = [
        f"{s['platform']} [{s['arch']}]" for s in slices
        if s.get("platform_id") in (1, 7, 8, 9, 10, 12)]
    if wrong_platform:
        shown = ", ".join(wrong_platform)
        findings.append(Finding(
            "AH181", "medium",
            "Executable slice built for simulator / wrong "
            "platform",
            f"{_safe_name(where)} LC_BUILD_VERSION platform "
            f"is {shown}, inside an iOS app bundle. A "
            "simulator slice doesn't run on a device and a "
            "macOS/driverkit slice isn't an iOS binary at "
            "all — this is a development build or a "
            "repackage with the wrong binary inside.",
            f"{_safe_name(where)} platform={shown}",
            "Ship the device (ios) slice from an archive "
            "build; check what produced this IPA."))
    # AH182/AH183: code signature superblob. Read each
    # slice's blob (at EOF, past the header window — read_at
    # seeks there) and parse CodeDirectory flags + embedded
    # entitlements.
    embedded_checked = False
    for s in slices:
        sig = s.get("code_signature")
        if not sig or not sig.get("datasize"):
            continue
        absolute = s.get("slice_offset", 0) + sig["dataoff"]
        size = min(sig["datasize"], _MAX_CODESIG_BYTES)
        if file_size is not None \
                and absolute + sig["datasize"] > file_size:
            blob = b""
        elif absolute + size <= len(head):
            blob = head[absolute:absolute + size]
        elif read_at is not None:
            blob = read_at(absolute, size)
        else:
            blob = b""
        if len(blob) < min(size, 12):
            findings.append(Finding(
                "AH080", "info",
                "Scan incomplete: code signature not read",
                f"{_safe_name(where)} [{s['arch']}] declares "
                f"LC_CODE_SIGNATURE at {absolute} "
                f"({sig['datasize']} bytes) but it could not "
                "be read, so embedded entitlements and "
                "ad-hoc signing went unchecked.",
                f"{_safe_name(where)} LC_CODE_SIGNATURE "
                f"off={absolute} size={sig['datasize']}",
                "Check with codesign -dvvv --entitlements - "
                "separately."))
            continue
        sig_info = _code_signature_info(blob)
        # entitlements dict itself stays out of metadata
        # (values can be group ids); keys + flags are enough
        entitlements = sig_info.pop("entitlements", None)
        s["code_signature_info"] = sig_info
        if not sig_info.get("parsed"):
            findings.append(Finding(
                "AH080", "info",
                "Scan incomplete: code signature unreadable",
                f"{_safe_name(where)} [{s['arch']}] code "
                f"signature superblob did not parse "
                f"({sig_info.get('error', 'malformed')}), so "
                "embedded entitlements went unchecked.",
                f"{_safe_name(where)} superblob "
                f"{sig_info.get('error', 'malformed')}",
                "Check with codesign -dvvv separately; a "
                "malformed superblob is tamper-shaped."))
            continue
        if sig_info.get("adhoc") or sig_info.get(
                "linker_signed"):
            findings.append(Finding(
                "AH182",
                "medium" if sig_info.get("adhoc") else "low",
                "Code signature is ad-hoc / linker-signed",
                f"{_safe_name(where)} [{s['arch']}] "
                "CodeDirectory flags "
                f"{sig_info.get('flags', 0):#x} set "
                + ("CS_ADHOC" if sig_info.get("adhoc")
                   else "CS_LINKER_SIGNED")
                + ". Ad-hoc signing is what a local dev "
                "build gets; it vouches for nothing about "
                "who built this, and App Store/TestFlight "
                "builds are never ad-hoc. Repackaged IPAs "
                "look exactly like this.",
                f"{_safe_name(where)} CS flags="
                f"{sig_info.get('flags', 0):#x} [{s['arch']}]",
                "Distribute a properly signed build; treat "
                "ad-hoc IPAs from elsewhere as repackaged."))
        # AH183: embedded entitlements, the enforced grant.
        grants: list[tuple[str, str]] = []
        if isinstance(entitlements, dict):
            embedded_checked = True
            if as_bool(entitlements.get("get-task-allow")):
                grants.append((
                    "high",
                    "get-task-allow=true (debugger attach)"))
            aps = entitlements.get("aps-environment")
            if isinstance(aps, str) \
                    and aps.strip() == "development":
                grants.append((
                    "medium",
                    "aps-environment=development"))
            grants.extend(_powerful_entitlements(entitlements))
        elif sig_info.get("get_task_allow_flag"):
            grants.append((
                "high",
                "CS_GET_TASK_ALLOW flag (debugger attach)"))
        if grants:
            severity = ("high" if any(g[0] == "high"
                                      for g in grants)
                        else "medium" if any(
                            g[0] == "medium" for g in grants)
                        else "low")
            shown = "; ".join(label for _sev, label in grants)
            findings.append(Finding(
                "AH183", severity,
                "Embedded entitlements grant powerful access"
                if severity != "high" else
                "App is debuggable (embedded get-task-allow)",
                f"{_safe_name(where)} [{s['arch']}] embedded "
                f"entitlements (LC_CODE_SIGNATURE, the grant "
                f"the kernel enforces) include: {shown}. "
                "Unlike the provisioning profile this is "
                "present on App Store builds too, so there "
                "is no 'profile not shipped' blind spot.",
                f"{_safe_name(where)} embedded entitlements: "
                f"{shown} [{s['arch']}]",
                "Remove the entitlement or confirm the "
                "shipped feature + Apple approval behind it; "
                "get-task-allow never belongs in a "
                "distributed build."))
    info["embedded_entitlements_checked"] = embedded_checked
    if unchecked:
        findings.append(Finding(
            "AH080", "info",
            "Scan incomplete: some Mach-O slices not checked",
            f"{unchecked} fat-binary slice(s) sit past the "
            f"{_MAX_MACHO_HEAD // (1024 * 1024)} MiB header read "
            "window, so their PIE flag went unchecked.",
            _safe_name(where),
            "Check the remaining slices with otool -hv."))
    info["encrypted"] = any(s["cryptid"] for s in slices)
    return findings, info


def _key_file_findings(names: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    for name in names:
        lower = name.lower()
        if lower.endswith((".p12", ".pfx")):
            severity, what = "high", "PKCS#12 bundle (private key + cert)"
        elif lower.endswith(".key"):
            severity, what = "medium", "key file"
        elif lower.endswith(".pem"):
            severity, what = "low", "PEM file (cert or key)"
        else:
            continue
        findings.append(Finding(
            "AH112", severity, f"Key material in bundle: {name.rsplit('/', 1)[-1]}",
            f"A {what} ships inside the app bundle. Anyone can unzip "
            "the IPA and take it; if it's a private key, it is not "
            "private anymore.",
            _safe_name(name),
            "Remove it from the bundle and rotate whatever it "
            "protected. Public certs for pinning are the one "
            "legit case — confirm that's what this is."))
        if len(findings) >= 20:
            break
    return findings


_APPEX_PLIST_RE = re.compile(
    r"^Payload/[^/]+\.app/PlugIns/([^/]+\.appex)/Info\.plist$")
_WATCH_PLIST_RE = re.compile(
    r"^Payload/[^/]+\.app/Watch/([^/]+\.app)/Info\.plist$")
_MAX_EXTENSIONS = 32


def _extension_findings(archive: zipfile.ZipFile,
                        infos: list[zipfile.ZipInfo],
                        names: list[str]) -> tuple[list[Finding], list[dict]]:
    """App extensions (.appex) and the Watch companion app.

    These are separate processes with their own Info.plist, code
    signature and executable — an ATS-off share extension is just
    as exposed as an ATS-off main app, and it used to sail through
    because only Payload/*.app/Info.plist was read. Same plist
    rules as the main app; titles get the bundle name appended so
    a finding list with two "ATS disabled" rows says which is
    which. A broken extension plist is AH080, not a dead scan:
    the main app still deserves its report.
    """
    bundles: dict[str, str] = {}   # dir -> display name
    for name in names:
        match = _APPEX_PLIST_RE.match(name) or _WATCH_PLIST_RE.match(name)
        if match:
            bundles[name.rsplit("/", 1)[0]] = match.group(1)
    findings: list[Finding] = []
    detail: list[dict] = []
    ordered = sorted(bundles)
    if len(ordered) > _MAX_EXTENSIONS:
        findings.append(Finding(
            "AH080", "medium",
            "Scan incomplete: extra app extensions not checked",
            f"{len(ordered)} app extensions / Watch apps in the "
            f"bundle; only the first {_MAX_EXTENSIONS} had their "
            "Info.plist checked.",
            "Payload/",
            "Inspect the extra extensions separately."))
        ordered = ordered[:_MAX_EXTENSIONS]
    present = {i.filename for i in infos}
    # Duplicate Info.plist copies are scanned (hiding place), but
    # the copy count itself was uncapped: 10k copies x 16 MiB read
    # cap is a decompression bomb with an AH080-shaped hat. One
    # actual-bytes budget across all extension plists.
    plist_spent = 0
    plist_budget_hit = False
    for bundle_dir in ordered:
        label = _safe_name(bundles[bundle_dir])
        plist_name = f"{bundle_dir}/Info.plist"
        entry: dict = {"name": label, "path": _safe_name(bundle_dir)}
        detail.append(entry)
        plist: dict = {}
        for info in [i for i in infos if i.filename == plist_name]:
            if plist_spent >= 32 * 1024 * 1024:
                if not plist_budget_hit:
                    plist_budget_hit = True
                    findings.append(Finding(
                        "AH080", "medium",
                        "Scan incomplete: extension Info.plist "
                        "copies not checked",
                        "Duplicate extension Info.plist copies "
                        "exceeded the read budget; not all copies "
                        "were checked.",
                        _safe_name(plist_name),
                        "Rebuild the IPA without duplicate entries "
                        "and rescan."))
                entry["unreadable"] = True
                break
            try:
                blob = _read_bounded(
                    archive, info,
                    min(_MAX_MANIFEST_BYTES,
                        32 * 1024 * 1024 - plist_spent))
                plist_spent += len(blob)
                plist = _plist_dict(blob, plist_name)
            except (ValueError, *_ZIP_ERRORS) as exc:
                plist_spent += getattr(exc, "bytes_read", 0)
                findings.append(Finding(
                    "AH080", "medium",
                    f"Scan incomplete: extension Info.plist "
                    f"unreadable ({label})",
                    f"{_safe_name(plist_name)} could not be read/"
                    "parsed, so whatever it declares (ATS, URL "
                    "schemes, privacy keys) went unchecked.",
                    _safe_name(plist_name),
                    "Rebuild the IPA and rescan."))
                entry["unreadable"] = True
                continue
            for finding in _plist_findings(plist, plist_name):
                finding.title += f" ({label})"
                findings.append(finding)
        bundle_id = plist.get("CFBundleIdentifier")
        if isinstance(bundle_id, str) and bundle_id:
            entry["bundle_id"] = _safe_name(bundle_id)
        entry["code_signature_present"] = (
            f"{bundle_dir}/_CodeSignature/CodeResources" in present)
        if not entry["code_signature_present"]:
            findings.append(Finding(
                "AH109", "medium",
                f"No code signature in extension ({label})",
                f"{_safe_name(bundle_dir)} has no "
                "_CodeSignature/CodeResources. Extensions are "
                "signed separately from the main app; an unsigned "
                "one won't load on a stock device and nothing "
                "vouches for its contents. (Presence check only.)",
                f"{_safe_name(bundle_dir)}/_CodeSignature/",
                "Sign the extension properly; treat unsigned "
                "bundles from the internet as hostile."))
        exe_name = plist.get("CFBundleExecutable")
        if isinstance(exe_name, str) and exe_name \
                and "/" not in exe_name:
            exe_path = f"{bundle_dir}/{exe_name}"
            if exe_path in present:
                info = next(i for i in infos
                            if i.filename == exe_path)
                head = bytearray()
                try:
                    with archive.open(info) as fh:
                        while len(head) < _MAX_MACHO_HEAD:
                            # declared+1 cap: see _read_bounded
                            want = min(
                                _CHUNK, _MAX_MACHO_HEAD - len(head),
                                info.file_size + 1 - len(head))
                            if want <= 0:
                                break
                            chunk = fh.read(want)
                            if not chunk:
                                break
                            head += chunk
                except _ZIP_ERRORS:
                    head = bytearray()
                macho_findings, macho_info = _macho_findings(
                    bytes(head), exe_path,
                    read_at=_entry_reader(archive, info),
                    file_size=info.file_size)
                for finding in macho_findings:
                    finding.title += f" ({label})"
                    findings.append(finding)
                entry["macho"] = macho_info
            else:
                findings.append(Finding(
                    "AH080", "medium",
                    f"Scan incomplete: extension executable not "
                    f"found ({label})",
                    f"Info.plist names CFBundleExecutable="
                    f"{_safe_name(exe_name)} but "
                    f"{_safe_name(exe_path)} isn't in the IPA, so "
                    "Mach-O header checks didn't run for it.",
                    _safe_name(plist_name),
                    "Rebuild the IPA; an extension without its "
                    "executable is broken or tampered with."))
    return findings, detail


# ---- privacy manifest (AH126) ---------------------------------------------
# PrivacyInfo.xcprivacy is the app's own declaration of tracking
# and collected data. Nobody read it: an app could declare
# NSPrivacyTracking=true (and list the tracking domains) while
# the Info.plist had no NSUserTrackingUsageDescription for the
# ATT prompt, and the scan said nothing. Missing manifest is NOT
# flagged — only certain SDKs/apps are required to ship one, and
# offline we can't know if this one is.

_PRIVACY_SENSITIVE_SUFFIXES = (
    "PreciseLocation", "Health", "PaymentInfo", "CreditInfo",
    "OtherFinancialInfo", "SensitiveInfo", "BrowsingHistory")
_MAX_PRIVACY_MANIFESTS = 32


def _privacy_manifest_findings(archive, infos, primary_plist):
    """AH126 over every PrivacyInfo.xcprivacy in the bundle
    (main app, frameworks, extensions — SDK manifests count)."""
    entries = [i for i in infos
               if i.filename.startswith("Payload/")
               and i.filename.rsplit("/", 1)[-1]
               == "PrivacyInfo.xcprivacy"]
    findings: list[Finding] = []
    meta: list[dict] = []
    if len(entries) > _MAX_PRIVACY_MANIFESTS:
        findings.append(Finding(
            "AH080", "medium",
            "Scan incomplete: extra privacy manifests not checked",
            f"{len(entries)} PrivacyInfo.xcprivacy files; only "
            f"the first {_MAX_PRIVACY_MANIFESTS} were checked.",
            "Payload/",
            "Inspect the extra privacy manifests separately."))
        entries = entries[:_MAX_PRIVACY_MANIFESTS]
    has_att_string = bool(
        primary_plist.get("NSUserTrackingUsageDescription"))
    seen_paths: set[str] = set()
    spent = 0
    for info in entries:
        shown = _safe_name(info.filename)
        try:
            blob = _read_bounded(
                archive, info,
                min(_MAX_MANIFEST_BYTES, 32 * 1024 * 1024 - spent))
            spent += len(blob)
            doc = _plist_dict(blob, info.filename)
        except (ValueError, *_ZIP_ERRORS) as exc:
            spent += getattr(exc, "bytes_read", 0)
            findings.append(Finding(
                "AH080", "medium",
                "Scan incomplete: privacy manifest unreadable",
                f"{shown} could not be read/parsed, so its "
                "tracking/data declarations went unchecked.",
                shown, "Rebuild the IPA and rescan."))
            continue
        tracking = as_bool(doc.get("NSPrivacyTracking")) is True
        domains = [d for d in doc.get("NSPrivacyTrackingDomains")
                   or [] if isinstance(d, str)]
        collected = []
        sensitive_linked = []
        for item in doc.get("NSPrivacyCollectedDataTypes") or []:
            if not isinstance(item, dict):
                continue
            dtype = str(item.get("NSPrivacyCollectedDataType")
                        or "")
            short = dtype.rsplit("NSPrivacyCollectedDataType", 1)[-1] \
                or dtype
            if short:
                collected.append(short)
            if short.endswith(_PRIVACY_SENSITIVE_SUFFIXES) and (
                    as_bool(item.get(
                        "NSPrivacyCollectedDataTypeLinked"))
                    or as_bool(item.get(
                        "NSPrivacyCollectedDataTypeTracking"))):
                sensitive_linked.append(short)
        accessed = doc.get("NSPrivacyAccessedAPITypes")
        if shown not in seen_paths:
            seen_paths.add(shown)
            meta.append({
                "path": shown, "tracking": tracking,
                "tracking_domains": [_safe_name(d)
                                     for d in domains[:20]],
                "collected_data_types": sorted(set(collected))[:30],
                "accessed_api_categories":
                    len(accessed) if isinstance(accessed, list)
                    else 0,
            })
        if tracking:
            findings.append(Finding(
                "AH126", "low" if has_att_string else "medium",
                "Privacy manifest declares tracking",
                f"{shown} sets NSPrivacyTracking=true"
                + (f" with {len(domains)} tracking domain(s): "
                   + ", ".join(_safe_name(d) for d in domains[:5])
                   if domains else "")
                + (". NSUserTrackingUsageDescription is present, "
                   "so the ATT prompt has its string; the question "
                   "is whether tracking is really needed."
                   if has_att_string else
                   ", but Info.plist has no "
                   "NSUserTrackingUsageDescription — the ATT "
                   "prompt has no explanation string, which is "
                   "both a review rejection shape and a sign the "
                   "tracking declaration and the app disagree."),
                shown,
                "Drop tracking (and the domains) or declare it "
                "properly with an ATT usage string."))
        elif sensitive_linked:
            findings.append(Finding(
                "AH126", "low",
                "Privacy manifest: sensitive data collected, "
                "linked/tracked",
                f"{shown} declares collecting "
                + ", ".join(sorted(set(sensitive_linked)))
                + " linked to the user or used for tracking. "
                "That's the app's own declaration, not a guess — "
                "make sure the privacy label and the actual "
                "network traffic agree with it.",
                shown,
                "Collect less, unlink it, or make sure consent "
                "and the privacy label cover it."))
    return findings, meta


def _scan_ipa(path: Path, *, scan_secrets: bool,
              include_sdks: bool = False,
              include_endpoints: bool = False) -> ScanResult:
    try:
        archive = zipfile.ZipFile(path)
    except _ZIP_ERRORS as exc:
        raise ValueError(f"{path} is not a zip/IPA: {exc}") from exc

    with archive:
        infos = archive.infolist()
        if len(infos) > _MAX_ENTRIES:
            raise ValueError(f"IPA has {len(infos)} entries "
                             f"(limit {_MAX_ENTRIES}); refusing to scan")
        counts: dict[str, int] = {}
        for info in infos:
            counts[info.filename] = counts.get(info.filename, 0) + 1
        names = list(counts)
        dup_names = sorted(n for n, c in counts.items() if c > 1)
        apps = sorted({m.group(1) for n in names
                       if (m := _APP_PLIST_RE.match(n))})
        if not apps:
            raise ValueError(
                "IPA has no Payload/*.app/Info.plist — not an iOS "
                "app bundle (or a very creative one)")

        findings: list[Finding] = []
        if dup_names:
            sample = ", ".join(_safe_name(n) for n in dup_names[:5])
            findings.append(Finding(
                "AH080", "info", "Duplicate zip entries",
                f"{len(dup_names)} entr{'y has' if len(dup_names) == 1 else 'ies have'} "
                f"more than one copy in the IPA ({sample}). Readers "
                "disagree on which copy wins, so all Info.plist "
                "copies were scanned and the worst result kept.",
                sample,
                "Rebuild the IPA without duplicate entries."))

        findings.extend(_traversal_findings(names))
        primary_plist: dict = {}
        primary_app = apps[0]
        for app in apps[:8]:
            plist_name = f"Payload/{app}/Info.plist"
            copies = [i for i in infos if i.filename == plist_name]
            if len(copies) > 32:
                # Every copy gets checked, but the copy count was
                # uncapped (16 MiB read cap each). Keep the first
                # copies plus the last -- the last is the primary
                # readers resolve to -- and say the middle went
                # unchecked.
                findings.append(Finding(
                    "AH080", "medium",
                    "Scan incomplete: extra Info.plist copies "
                    "not checked",
                    f"{plist_name} has {len(copies)} copies; "
                    "only the first 31 and the last were checked.",
                    _safe_name(plist_name),
                    "Rebuild the IPA without duplicate entries "
                    "and rescan."))
                copies = copies[:31] + copies[-1:]
            for n, info in enumerate(copies):
                try:
                    blob = _read_bounded(archive, info,
                                         _MAX_MANIFEST_BYTES)
                except _ZIP_ERRORS as exc:
                    raise ValueError(
                        f"cannot read {plist_name}: {exc}") from exc
                plist = _plist_dict(blob, plist_name)
                # last copy is the one zip readers resolve to;
                # earlier copies still get checked (hiding place)
                if app == primary_app and n == len(copies) - 1:
                    primary_plist = plist
                findings.extend(_plist_findings(plist, plist_name))
            if f"Payload/{app}/_CodeSignature/CodeResources" not in counts:
                findings.append(Finding(
                    "AH109", "high", "No code signature in bundle",
                    f"Payload/{_safe_name(app)} has no "
                    "_CodeSignature/CodeResources. Unsigned or "
                    "signature-stripped build — it won't install on a "
                    "stock device, and nothing vouches for its "
                    "contents. (Presence check only; apkhawk doesn't "
                    "verify signatures.)",
                    f"Payload/{_safe_name(app)}/_CodeSignature/",
                    "Sign the build properly; treat unsigned IPAs "
                    "from the internet as hostile."))
        if len(apps) > 8:
            findings.append(Finding(
                "AH080", "medium",
                "Scan incomplete: extra .app bundles not checked",
                f"{len(apps)} .app bundles under Payload/; only the "
                "first 8 had their Info.plist checked.",
                "Payload/",
                "Inspect the extra bundles separately."))

        extension_findings, extension_detail = _extension_findings(
            archive, infos, names)
        findings.extend(extension_findings)
        privacy_findings, privacy_meta = \
            _privacy_manifest_findings(archive, infos, primary_plist)
        findings.extend(privacy_findings)

        manifest = Manifest(
            package=str(primary_plist.get("CFBundleIdentifier") or ""),
            version_name=str(
                primary_plist.get("CFBundleShortVersionString") or ""),
            version_code=str(primary_plist.get("CFBundleVersion") or ""),
            application={
                "label": str(primary_plist.get("CFBundleDisplayName")
                             or primary_plist.get("CFBundleName") or ""),
                "executable": str(
                    primary_plist.get("CFBundleExecutable") or ""),
                "minimum_os_version": str(
                    primary_plist.get("MinimumOSVersion") or ""),
                "platform": str(primary_plist.get("DTPlatformName") or ""),
            },
            permissions=_privacy_keys(primary_plist),
            components=[Component(kind="url-scheme", name=f"{s}://")
                        for s in _url_schemes(primary_plist)],
        )
        _scrub_labels(manifest)
        result = ScanResult(target=str(path), manifest=manifest)
        result.findings = findings

        profiles = []
        profile_names = [n for n in names
                         if n.lower().endswith(".mobileprovision")]
        for name in profile_names[:16]:
            info = next(i for i in infos if i.filename == name)
            try:
                blob = _read_bounded(archive, info, _MAX_PROFILE_BYTES)
            except (ValueError, *_ZIP_ERRORS):
                result.findings.append(Finding(
                    "AH108", "medium", "Provisioning profile embedded in IPA",
                    "A provisioning profile is embedded but too large "
                    "or unreadable to parse, so its entitlements "
                    "(get-task-allow!) went unchecked.",
                    _safe_name(name),
                    "Inspect the profile separately; ship an App "
                    "Store build for distribution."))
                profiles.append({"path": _safe_name(name),
                                 "unreadable": True})
                continue
            # AH150 compares the main app's own profile against
            # its bundle id; a profile elsewhere (extension,
            # Watch) names a different bundle on purpose.
            expected_bundle = str(
                primary_plist.get("CFBundleIdentifier") or "") \
                if name == (f"Payload/{primary_app}/"
                            "embedded.mobileprovision") else ""
            profile_findings, profile_info = _profile_findings(
                blob, name, bundle_id=expected_bundle)
            result.findings.extend(profile_findings)
            profiles.append(profile_info)

        macho_info: dict = {}
        exe_name = manifest.application["executable"]
        exe_path = f"Payload/{primary_app}/{exe_name}"
        if exe_name and "/" not in exe_name and exe_path in counts:
            info = next(i for i in infos if i.filename == exe_path)
            head = bytearray()
            try:
                with archive.open(info) as fh:
                    while len(head) < _MAX_MACHO_HEAD:
                        want = min(_CHUNK,
                                   _MAX_MACHO_HEAD - len(head),
                                   info.file_size + 1 - len(head))
                        if want <= 0:
                            break
                        chunk = fh.read(want)
                        if not chunk:
                            break
                        head += chunk
            except _ZIP_ERRORS:
                head = bytearray()
            macho_findings, macho_info = _macho_findings(
                bytes(head), exe_path,
                read_at=_entry_reader(archive, info),
                file_size=info.file_size)
            if macho_info.get("embedded_entitlements_checked"):
                # Embedded entitlements are the enforced grant
                # for the main app; the profile copies of
                # AH103/AH104/AH162 would double-count (or
                # contradict) it. AH183 carries the verdict.
                main_profile = (f"Payload/{primary_app}/"
                                "embedded.mobileprovision")
                result.findings = [
                    f for f in result.findings
                    if not (f.rule_id in ("AH103", "AH104",
                                          "AH162")
                            and f.evidence.startswith(
                                main_profile))]
            result.findings.extend(macho_findings)
        elif exe_name:
            result.findings.append(Finding(
                "AH080", "medium",
                "Scan incomplete: bundle executable not found",
                f"Info.plist names CFBundleExecutable="
                f"{_safe_name(exe_name)} but Payload/"
                f"{_safe_name(primary_app)}/{_safe_name(exe_name)} "
                "isn't in the IPA, so Mach-O header checks didn't run.",
                f"Payload/{_safe_name(primary_app)}/Info.plist",
                "Rebuild the IPA; a bundle without its executable "
                "is broken or tampered with."))

        result.findings.extend(_key_file_findings(names))

        sha = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(_CHUNK), b""):
                sha.update(chunk)
        frameworks = sorted({
            m.group(1) for n in names
            if (m := re.match(
                r"Payload/[^/]+\.app/Frameworks/([^/]+\.framework)/", n))})
        extensions = sorted({
            m.group(1) for n in names
            if (m := re.match(r"Payload/[^/]+\.app/PlugIns/([^/]+\.appex)/",
                              n))})
        result.metadata = {
            "kind": "ipa",
            "size_bytes": path.stat().st_size,
            "sha256": sha.hexdigest(),
            "entries": len(infos),
            "duplicate_entries": [_safe_name(n) for n in dup_names[:20]],
            "apps": [_safe_name(a) for a in apps],
            "minimum_os_version": manifest.application[
                "minimum_os_version"],
            "frameworks": [_safe_name(f) for f in frameworks[:50]],
            "app_extensions": [_safe_name(e) for e in extensions[:50]],
            "app_extension_checks": extension_detail,
            "privacy_manifests": privacy_meta,
            "provisioning_profiles": profiles,
            "code_signature_present": (
                f"Payload/{primary_app}/_CodeSignature/CodeResources"
                in counts),
            "macho": macho_info,
        }

        collector = _EndpointCollector() if include_endpoints else None
        secret_findings, budget_note = _secret_findings(
            archive, infos, scan_secrets=scan_secrets,
            endpoints=collector, http_all=True,
            http_where="the app bundle")
        result.findings.extend(secret_findings)
        if budget_note:
            result.metadata["scan_budget"] = budget_note
        if collector is not None:
            result.endpoints = collector.finalize()
            result.endpoints_truncated = collector.truncated
            result.endpoints_requested = True
            if collector.truncated:
                result.metadata["endpoints_truncated"] = (
                    f"endpoint inventory capped at {_MAX_ENDPOINTS}; "
                    "later endpoints were not listed")
        if include_sdks:
            # cn-sdk-atlas fingerprints are Android package names;
            # pretending they apply to an IPA would be fake coverage.
            result.sdk_source = ("cn-sdk-atlas fingerprints are "
                                 "Android-only; skipped for .ipa")
    result.findings = _dedupe_findings(result.findings)
    _sort(result)
    return result


def _dex_api_findings(archive: zipfile.ZipFile,
                      infos: list[zipfile.ZipInfo]
                      ) -> tuple[list[Finding], dict]:
    """AH090-AH096: parse every *.dex entry's id tables (all copies,
    assets payloads included — a dropped dex in assets/ is exactly
    the kind of thing worth seeing) and match API references.

    A dex that claims to be one but doesn't parse, or that blows the
    size budget, is an AH080, not silence. A *.dex entry that isn't
    a dex at all (packed/encrypted payload, or a placeholder) is
    AH080 info: the code checks simply didn't cover it. Zip-level
    read errors are left to the secrets pass, which reports them as
    unreadable entries — reporting them twice helps nobody."""
    per_file: dict[str, object] = {}
    findings: list[Finding] = []
    parsed, skipped = [], []
    spent = 0
    for info in infos:
        name = info.filename
        if info.is_dir() or not name.lower().endswith(".dex"):
            continue
        if spent + info.file_size > _MAX_DEX_TOTAL \
                or info.file_size > _MAX_ENTRY_SCAN:
            skipped.append(_safe_name(name))
            continue
        try:
            blob = _read_bounded(
                archive, info,
                min(_MAX_ENTRY_SCAN, _MAX_DEX_TOTAL - spent))
            spent += len(blob)
        except ValueError as exc:
            spent += getattr(exc, "bytes_read", 0)
            skipped.append(_safe_name(name))  # header lied about size
            continue
        except _ZIP_ERRORS as exc:
            spent += getattr(exc, "bytes_read", 0)
            skipped.append(_safe_name(name))
            continue
        try:
            refs = parse_dex(blob)
        except DexError as exc:
            skipped.append(_safe_name(name))
            if blob[:4] in (b"dex\n", b"cdex"):
                findings.append(Finding(
                    "AH080", "medium",
                    "Scan incomplete: dex file could not be parsed",
                    f"{_safe_name(name)} looks like a dex file but its "
                    f"id tables don't parse ({exc}), so the dex API "
                    "checks (AH090-AH096) didn't cover it. Packed or "
                    "crafted dex is a common reason.",
                    _safe_name(name),
                    "Inspect this dex with jadx/dexdump separately."))
            else:
                findings.append(Finding(
                    "AH080", "info",
                    "Dex entry is not a dex file",
                    f"{_safe_name(name)} doesn't start with dex magic, "
                    "so the dex API checks (AH090-AH096) skipped it. "
                    "Packed/encrypted payloads look like this; so do "
                    "placeholder files in test builds.",
                    _safe_name(name),
                    "If this is a real payload, unpack and scan it "
                    "separately."))
            continue
        if not refs.checksum_ok:
            findings.append(Finding(
                "AH080", "info",
                "Dex checksum does not match its contents",
                f"{_safe_name(name)} parses, but its Adler-32 checksum "
                "doesn't match the dex contents. ART rejects such a "
                "dex; packed, patched or hand-built dex looks like "
                "this, so treat the API findings as leads.",
                _safe_name(name),
                "Inspect this dex with jadx/dexdump separately."))
        # Duplicate names: keep both copies' refs, keyed apart, so a
        # clean second copy can't hide a dirty first one.
        key = name
        n = 2
        while key in per_file:
            key = f"{name} (copy {n})"
            n += 1
        per_file[key] = refs
        parsed.append(_safe_name(name))
    oversized = [n for n in skipped
                 if not any(f.evidence == n for f in findings)]
    if oversized:
        findings.append(Finding(
            "AH080", "medium",
            "Scan incomplete: dex API scan budget exhausted",
            "Some dex entries exceeded the dex API scan budget "
            f"({_MAX_DEX_TOTAL // (1024 * 1024)} MiB total, "
            f"{_MAX_ENTRY_SCAN // (1024 * 1024)} MiB per entry) or "
            "could not be read, so AH090-AH096 didn't cover them: "
            + ", ".join(oversized[:5]) + ".",
            ", ".join(oversized[:5]),
            "Inspect those dex files separately (jadx/dexdump)."))
    findings.extend(dex_findings(per_file))
    meta = {
        "parsed": parsed[:20],
        "skipped": skipped[:20],
        "method_refs": sum(r.method_count for r in per_file.values()),
        "type_refs": sum(r.type_count for r in per_file.values()),
    }
    return findings, meta


# ---- signing -------------------------------------------------------------
# Parse the real APK Signing Block instead of searching the whole file
# for its magic string: "APK Sig Block 42" inside an asset used to
# count as v2 signing. Layout: [pairs][size u64][magic 16B] sitting
# immediately before the zip central directory, whose offset comes
# from the End Of Central Directory record.

_SIG_MAGIC = b"APK Sig Block 42"
_SIG_SCHEMES = {
    0x7109871A: "v2",
    0xF05368C0: "v3",
    0x1B93AD61: "v3.1",
    0x42726577: "v4",
}


def _central_directory_offset(fh, file_size: int) -> int | None:
    tail_len = min(file_size, 22 + 65536)
    fh.seek(file_size - tail_len)
    tail = fh.read(tail_len)
    # EOCD is the last record; scan backwards for its signature and
    # validate the comment length so a signature inside a comment or
    # file data doesn't win.
    for i in range(len(tail) - 22, -1, -1):
        if tail[i:i + 4] != b"PK\x05\x06":
            continue
        comment_len = struct.unpack_from("<H", tail, i + 20)[0]
        if i + 22 + comment_len != len(tail):
            continue
        cd_size, cd_offset = struct.unpack_from("<II", tail, i + 12)
        if cd_offset != 0xFFFFFFFF and cd_size != 0xFFFFFFFF:
            return cd_offset
        # Zip64: locator sits right before the EOCD.
        loc = i - 20
        if loc < 0 or tail[loc:loc + 4] != b"PK\x06\x07":
            return None
        zip64_off = struct.unpack_from("<Q", tail, loc + 8)[0]
        fh.seek(zip64_off)
        record = fh.read(56)
        if len(record) < 56 or record[:4] != b"PK\x06\x06":
            return None
        return struct.unpack_from("<Q", record, 40)[0]
    return None


def _der_sequence_total(blob: bytes, off: int = 0) -> int | None:
    """Total length of the DER SEQUENCE at `off`, or None. Just
    enough ASN.1 to tell a certificate/PKCS#7 blob from arbitrary
    bytes wearing the right filename."""
    if off + 2 > len(blob) or blob[off] != 0x30:
        return None
    first = blob[off + 1]
    if first < 0x80:
        header, length = 2, first
    elif first == 0x80 or first > 0x84:
        return None   # indefinite / absurd length-of-length
    else:
        n = first & 0x7F
        if off + 2 + n > len(blob):
            return None
        header = 2 + n
        length = int.from_bytes(blob[off + 2:off + 2 + n], "big")
    total = header + length
    return total if off + total <= len(blob) else None


def _looks_like_x509(cert: bytes) -> bool:
    """Certificate ::= SEQUENCE { tbsCertificate SEQUENCE, ... }
    filling the whole blob. A 1-byte or 'AAAA...' "cert" in a
    v2 signer used to count as signed."""
    total = _der_sequence_total(cert)
    if total is None or total != len(cert):
        return False
    # first inner element (tbsCertificate) is itself a SEQUENCE
    return _der_sequence_total(cert, _der_header_len(cert)) is not None


def _der_header_len(blob: bytes) -> int:
    first = blob[1] if len(blob) > 1 else 0
    return 2 if first < 0x80 else 2 + (first & 0x7F)


def _looks_like_pkcs7(blob: bytes) -> bool:
    """v1 .RSA/.DSA/.EC files are PKCS#7 SignedData: a DER
    SEQUENCE whose first element is the signedData OID
    (1.2.840.113549.1.7.2). Plain text in CERT.RSA used to
    count as v1 signing."""
    blob = blob.rstrip(b"\r\n")
    total = _der_sequence_total(blob)
    if total is None or total != len(blob):
        return False
    oid = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02"
    return blob[_der_header_len(blob):_der_header_len(blob) + len(oid)] == oid


def _signing_block_pairs(path: Path) -> tuple[dict[int, bytes], set[int]]:
    """(id -> value, duplicate ids) for a structurally valid
    signing block, ({}, set()) if there isn't one. Never raises
    on malformed input. Duplicate scheme ids are reported
    separately: first-copy-wins let a valid v2 pair in front of
    a junk one (or the reverse) count as signed, while Android
    rejects a block with duplicate entries."""
    try:
        file_size = path.stat().st_size
        with open(path, "rb") as fh:
            cd_offset = _central_directory_offset(fh, file_size)
            if cd_offset is None or cd_offset < 32 or cd_offset > file_size:
                return {}, set()
            fh.seek(cd_offset - 24)
            footer = fh.read(24)
            if len(footer) < 24 or footer[8:] != _SIG_MAGIC:
                return {}, set()
            block_size = struct.unpack_from("<Q", footer, 0)[0]
            # block_size counts everything after the leading size field.
            block_start = cd_offset - (block_size + 8)
            if block_size < 24 or block_start < 0:
                return {}, set()
            fh.seek(block_start)
            header = fh.read(8)
            if len(header) < 8 or struct.unpack("<Q", header)[0] != block_size:
                return {}, set()
            pairs_end = cd_offset - 24
            pairs: dict[int, bytes] = {}
            duplicates: set[int] = set()
            pos = block_start + 8
            while pos + 12 <= pairs_end:
                fh.seek(pos)
                head = fh.read(12)
                if len(head) < 12:
                    return {}, set()
                pair_len = struct.unpack_from("<Q", head, 0)[0]
                pair_id = struct.unpack_from("<I", head, 8)[0]
                if pair_len < 4 or pos + 8 + pair_len > pairs_end:
                    return {}, set()
                # Cap what we pull into memory; scheme values we parse
                # (certificates) are far below this.
                value = fh.read(min(pair_len - 4, 16 * 1024 * 1024))
                if pair_id in pairs:
                    duplicates.add(pair_id)
                else:
                    pairs[pair_id] = value
                pos += 8 + pair_len
            return (pairs, duplicates) if pos == pairs_end else ({}, set())
    except (OSError, struct.error):
        return {}, set()


# v3 key-rotation lineage attribute id in signed-data attributes.
_LINEAGE_ATTR_ID = 0x3BA06F8C


def _signer_certs(value: bytes) -> dict:
    """Walk v2/v3 signer structure to the X.509 certificates.

    Returns {valid, certs, primaries, lineage}: every DER-shaped
    cert found, the first cert of each signer (that signer's own
    cert; later ones are chain), and whether a rotation-lineage
    attribute is present. The validity half matters: a signing-block
    pair with the v2 id and an empty/garbage value used to count as
    "v2 signed", silencing AH061/AH062 on a completely unsigned APK.
    signer: len-prefixed sequence of signers; each signer starts
    with len-prefixed signed data; signed data = digests,
    certificates, attributes (each len-prefixed). Best effort,
    fully bounds-checked."""
    def u32(buf: bytes, off: int) -> int:
        return struct.unpack_from("<I", buf, off)[0] if off + 4 <= len(buf) else -1

    def section(buf: bytes, off: int) -> tuple[bytes, int] | None:
        n = u32(buf, off)
        if n < 0 or off + 4 + n > len(buf):
            return None
        return buf[off + 4:off + 4 + n], off + 4 + n

    certs: list[bytes] = []
    primaries: list[bytes] = []
    lineage = False
    pos = 0
    while pos < len(value):
        signer = section(value, pos)
        if signer is None:
            break
        signer_bytes, pos = signer
        signed = section(signer_bytes, 0)
        if signed is None:
            continue
        signed_data, _ = signed
        digests = section(signed_data, 0)
        if digests is None:
            continue
        cert_section = section(signed_data, digests[1])
        if cert_section is None:
            continue
        cert_blob, cpos = cert_section[0], 0
        first = True
        while cpos < len(cert_blob):
            cert = section(cert_blob, cpos)
            if cert is None or not cert[0]:
                break
            # The cert has to at least be DER-shaped X.509; any
            # non-empty blob used to count, so a signer wrapping
            # b"X" silenced AH061/AH062 on an unsigned APK.
            if _looks_like_x509(cert[0]):
                certs.append(cert[0])
                if first:
                    primaries.append(cert[0])
                    first = False
            cpos = cert[1]
        attrs = section(signed_data, cert_section[1])
        if attrs is not None:
            blob, apos = attrs[0], 0
            while apos < len(blob):
                attr = section(blob, apos)
                if attr is None or len(attr[0]) < 4:
                    break
                if struct.unpack_from("<I", attr[0], 0)[0] \
                        == _LINEAGE_ATTR_ID:
                    lineage = True
                apos = attr[1]
    return {"valid": bool(certs), "certs": certs,
            "primaries": primaries, "lineage": lineage}


def _signing_info(path: Path, infos: list[zipfile.ZipInfo],
                  archive: zipfile.ZipFile) -> dict:
    v1_infos = [i for i in infos if re.fullmatch(
        r"META-INF/[^/]+\.(RSA|DSA|EC)", i.filename, re.IGNORECASE)]
    # v1 signing is a set: MANIFEST.MF + <name>.SF + <name>.RSA
    # (PKCS#7). An empty .RSA is not a signature (counting it
    # silenced AH062), and neither is a text file with the right
    # name, or an .RSA whose .SF/MANIFEST.MF are missing — Android
    # can't verify any of those as v1.
    entry_names = {i.filename.upper() for i in infos}
    has_manifest_mf = "META-INF/MANIFEST.MF" in entry_names
    empty_v1 = sorted({_safe_name(i.filename) for i in v1_infos
                       if i.file_size == 0})
    debug = False
    oversized, unreadable, malformed_v1, spent = [], [], [], 0
    v1: set[str] = set()
    # Deep cert read (AH063-AH066): parsed certificates deduped by
    # fingerprint across schemes, signer cert fingerprint per scheme,
    # and a count of cert-shaped blobs that would not parse deep.
    # The last one matters — "not checked" must not look like "fine".
    certificates: dict[str, dict] = {}
    signers: dict[str, set[str]] = {}
    unparsed_certs = 0
    seen_unparsed: set[str] = set()

    def note_cert(blob: bytes, source: str, primary: bool) -> str:
        nonlocal debug, unparsed_certs
        fingerprint = hashlib.sha256(blob).hexdigest()
        if primary:
            signers.setdefault(source, set()).add(fingerprint)
        if fingerprint in certificates:
            sources = certificates[fingerprint]["sources"]
            if source not in sources:
                sources.append(source)
            return fingerprint
        parsed = parse_certificate(blob)
        if parsed is None:
            if fingerprint not in seen_unparsed:
                seen_unparsed.add(fingerprint)
                unparsed_certs += 1
            # Shallow fallback only: a cert we can't parse that
            # still carries the debug name in plain bytes is the
            # old AH060 signal. Parsed certs are judged on their
            # subject CN, so "Android Debug" in some extension of
            # a real release cert doesn't trip it.
            if b"Android Debug" in blob:
                debug = True
            return fingerprint
        parsed.pop("_issuer_raw", None)
        parsed.pop("_serial_int", None)
        parsed["sources"] = [source]
        certificates[fingerprint] = parsed
        if parsed["debug"]:
            debug = True
        return fingerprint

    for info in v1_infos:   # every copy, dupes included
        name = _safe_name(info.filename)
        if spent + info.file_size > 16 * 1024 * 1024:
            unreadable.append(name)
            continue
        try:
            blob = _read_bounded(
                archive, info,
                min(_MAX_SIGNING_FILE_BYTES,
                    16 * 1024 * 1024 - spent))
            spent += len(blob)
        except ValueError as exc:
            spent += getattr(exc, "bytes_read", 0)
            oversized.append(name)  # over the read cap: not checked
            continue
        except _ZIP_ERRORS as exc:
            spent += getattr(exc, "bytes_read", 0)
            unreadable.append(name)  # corrupt != clean, say so
            continue
        if not blob:
            continue   # empty: reported via empty_v1
        stem = info.filename.rsplit(".", 1)[0].upper()
        if not (_looks_like_pkcs7(blob) and has_manifest_mf
                and f"{stem}.SF" in entry_names):
            malformed_v1.append(name)
            continue
        deep = parse_pkcs7(blob)
        if deep is not None and not deep[0]:
            # Structurally real PKCS#7, zero certificates in it:
            # that signs nothing, whatever the filename says.
            malformed_v1.append(name)
            continue
        v1.add(name)
        if deep is None:
            # PKCS#7-shaped but not readable deep (truncated, or a
            # fixture). Counts as v1 like before, but the cert
            # inside was not checked and AH080 says so.
            unparsed_certs += 1
            if b"Android Debug" in blob:
                debug = True
            continue
        cert_blobs, signer_ids = deep
        parsed_by_id = {}
        for cert_blob in cert_blobs:
            parsed = parse_certificate(cert_blob)
            if parsed is not None:
                parsed_by_id[(parsed["_issuer_raw"],
                              parsed["_serial_int"])] = cert_blob
        primary_blobs = {parsed_by_id[sid] for sid in signer_ids
                         if sid in parsed_by_id}
        if not primary_blobs and len(cert_blobs) == 1:
            primary_blobs = {cert_blobs[0]}
        for cert_blob in cert_blobs:
            note_cert(cert_blob, "v1", cert_blob in primary_blobs)
    pairs, duplicate_ids = _signing_block_pairs(path)
    schemes, malformed = set(), set()
    lineage = False
    for pair_id, value in pairs.items():
        scheme = _SIG_SCHEMES.get(pair_id)
        if scheme is None:
            continue
        if pair_id in duplicate_ids:
            malformed.add(scheme)
            continue
        if scheme == "v4":
            # v4 is a detached .idsig scheme; a v4 pair alone in
            # the block does not sign the APK (it needs v2/v3 in
            # the APK itself). Counting it silenced AH061/AH062
            # on an unsigned APK with a junk v4 pair. List it,
            # but it doesn't make v2_or_newer_block true.
            schemes.add(scheme)
            continue
        found = _signer_certs(value)
        if found["valid"]:
            schemes.add(scheme)
            lineage = lineage or found["lineage"]
            primaries = set(found["primaries"])
            for cert_blob in found["certs"]:
                note_cert(cert_blob, scheme, cert_blob in primaries)
        else:
            malformed.add(scheme)
    cert_list = sorted(certificates.values(),
                       key=lambda c: (c["subject"], c["sha256"]))
    for cert in cert_list:
        cert["sources"].sort()
    # v1 and v2 must be the same signer(s) — apksigner signs both
    # with one key. Different signer certs across the two means
    # somebody spliced blocks together. v3 is exempt: key rotation
    # legitimately puts a new key in v3 (lineage proves it), and
    # the lineage check covers v1+v2+v3 rotation packages too.
    signer_mismatch = bool(
        signers.get("v1") and signers.get("v2")
        and signers["v1"] != signers["v2"] and not lineage)
    return {
        "v2_or_newer_block": bool(schemes - {"v4"}),
        "schemes": sorted(schemes),
        "malformed_schemes": sorted(malformed),
        "v1_signature_files": sorted(v1),
        "empty_signature_files": empty_v1,
        "malformed_signature_files": sorted(set(malformed_v1)),
        "debug_certificate": debug,
        "oversized_signature_files": sorted(set(oversized)),
        "unreadable_signature_files": sorted(set(unreadable)),
        "certificates": cert_list,
        "signers": {scheme: sorted(fps)
                    for scheme, fps in sorted(signers.items())},
        "signer_mismatch": signer_mismatch,
        "rotation_lineage": lineage,
        "unparsed_certificates": unparsed_certs,
    }


def _signing_findings(signing: dict) -> list[Finding]:
    findings = []
    if signing["debug_certificate"]:
        findings.append(Finding(
            "AH060", "high", "Signed with a debug certificate",
            "The signing certificate says 'Android Debug'. Anyone can "
            "produce updates signed with the same well-known debug key.",
            ", ".join(signing["v1_signature_files"])
            or "APK signing block certificate",
            "Sign release builds with your own keystore.",
        ))
    if not signing["v2_or_newer_block"] and signing["v1_signature_files"]:
        findings.append(Finding(
            "AH061", "medium", "Only v1 (JAR) signing present",
            "No APK Signature Scheme v2+ block found. v1-only signing "
            "doesn't protect the whole file and is open to Janus-style "
            "tampering on old Android versions.",
            ", ".join(signing["v1_signature_files"]),
            "Enable v2/v3 signing in your build.",
        ))
    if signing.get("oversized_signature_files"):
        findings.append(Finding(
            "AH080", "info",
            "Scan incomplete: oversized signature file not checked",
            "A v1 signature file exceeded the read cap, so the "
            "debug-certificate check did not cover it: "
            + ", ".join(signing["oversized_signature_files"]) + ".",
            ", ".join(signing["oversized_signature_files"]),
            "Verify the signing certificate with apksigner.",
        ))
    if signing.get("unreadable_signature_files"):
        findings.append(Finding(
            "AH080", "info",
            "Scan incomplete: signature file unreadable",
            "A v1 signature file could not be read (corrupt entry?), "
            "so the debug-certificate check did not cover it: "
            + ", ".join(signing["unreadable_signature_files"]) + ".",
            ", ".join(signing["unreadable_signature_files"]),
            "Verify the signing certificate with apksigner."))
    if signing.get("malformed_schemes"):
        findings.append(Finding(
            "AH080", "info",
            "Scan incomplete: malformed signing block",
            "The APK signing block carries "
            + "/".join(signing["malformed_schemes"])
            + " pair(s) whose signer structure doesn't parse to a "
            "certificate, so they don't count as signing. Android "
            "would reject this as unsigned/invalid.",
            "APK signing block",
            "Verify signing with apksigner; rebuild and re-sign."))
    if signing.get("malformed_signature_files"):
        findings.append(Finding(
            "AH080", "info",
            "Scan incomplete: malformed v1 signature file",
            "A v1 signature file is not a PKCS#7 blob, carries no "
            "certificate, or its .SF / MANIFEST.MF companions are "
            "missing, so it "
            "doesn't count as v1 signing: "
            + ", ".join(signing["malformed_signature_files"]) + ".",
            ", ".join(signing["malformed_signature_files"]),
            "Verify signing with apksigner; rebuild and re-sign."))
    if signing.get("empty_signature_files"):
        findings.append(Finding(
            "AH080", "info",
            "Scan incomplete: empty signature file",
            "A v1 signature file is empty, so it signs nothing: "
            + ", ".join(signing["empty_signature_files"]) + ".",
            ", ".join(signing["empty_signature_files"]),
            "Verify signing with apksigner; rebuild and re-sign."))
    # ---- certificate deep read (AH063-AH066) --------------------------
    # The cert itself, not just its presence. Android is lax about
    # some of this at install time, which is exactly how an expired
    # SHA-1 1024-bit key from 2013 keeps shipping unnoticed.
    now = datetime.now(timezone.utc)
    for cert in signing.get("certificates", []):
        who = cert["subject"] or "(no subject)"
        evidence = (f"{who} sha256:{cert['sha256'][:16]}... "
                    f"via {'+'.join(cert['sources'])}")
        not_before = datetime.strptime(
            cert["not_before"], "%Y-%m-%dT%H:%M:%SZ").replace(
                tzinfo=timezone.utc)
        not_after = datetime.strptime(
            cert["not_after"], "%Y-%m-%dT%H:%M:%SZ").replace(
                tzinfo=timezone.utc)
        if not_after < now:
            findings.append(Finding(
                "AH063", "medium", "Signing certificate expired",
                f"The signing certificate ({who}) expired "
                f"{cert['not_after'][:10]}. Install may still accept "
                "it — Android is lax here — but stores can reject "
                "it (Play wants validity well into the future) and "
                "an expired identity fails any serious audit. "
                "Re-signing with a fresh key breaks update identity, "
                "so this needs a rotation plan, not a quick rebuild.",
                evidence,
                "Plan key rotation (v3 lineage / Play app signing); "
                "don't just generate a new keystore."))
        elif not_before > now:
            findings.append(Finding(
                "AH063", "medium",
                "Signing certificate not yet valid",
                f"The signing certificate ({who}) only becomes valid "
                f"{cert['not_before'][:10]}. Verifiers that check "
                "validity will reject it until then; usually a "
                "keystore generated with a wrong clock or start date.",
                evidence,
                "Re-issue the certificate with a sane start date, "
                "or check the signing machine's clock."))
        elif (not_after - now).total_seconds() <= 90 * 86400:
            findings.append(Finding(
                "AH063", "low", "Signing certificate expires soon",
                f"The signing certificate ({who}) expires "
                f"{cert['not_after'][:10]}, inside 90 days. After "
                "that it's AH063-medium territory and rotation gets "
                "rushed instead of planned.",
                evidence,
                "Start the key-rotation plan now, while the old "
                "key is still valid."))
        digest = cert.get("signature_digest")
        if digest in ("md2", "md4", "md5", "sha1"):
            findings.append(Finding(
                "AH064", "medium" if digest == "sha1" else "high",
                f"Weak certificate signature digest: {digest.upper()}",
                f"The certificate ({who}) is signed with "
                f"{cert['signature_algorithm']}. {digest.upper()} "
                "collision resistance is gone, and verifiers/store "
                "tooling increasingly reject SHA-1-era signatures "
                "outright. Modern keytool/apksigner defaults are "
                "SHA-256+, so this keystore is old.",
                evidence,
                "Rotate to a SHA-256+ certificate (v3 lineage / "
                "Play app signing)."))
        key = cert.get("public_key") or {}
        bits = key.get("bits")
        if bits and ((key.get("algorithm") in ("RSA", "DSA")
                      and bits < 2048)
                     or (key.get("algorithm") == "EC" and bits < 224)):
            findings.append(Finding(
                "AH065", "high" if key.get("algorithm") in ("RSA", "DSA")
                and bits <= 1024 else "medium",
                f"Small signing key: {key['algorithm']} {bits}-bit",
                f"The signing key ({who}) is {bits}-bit "
                f"{key['algorithm']}"
                + (f" ({key['curve']})" if key.get("curve") else "")
                + ". Whoever factors it can sign updates as you; "
                "1024-bit RSA is within reach of a motivated "
                "attacker and 2048 is the floor everywhere else.",
                evidence,
                "Rotate to RSA 2048+ or EC P-256+ (v3 lineage / "
                "Play app signing)."))
    if signing.get("signer_mismatch"):
        signers = signing.get("signers", {})
        findings.append(Finding(
            "AH066", "high",
            "v1 and v2 signer certificates differ",
            "The v1 (JAR) signer certificate is not the v2 signer "
            "certificate. apksigner signs both schemes with the same "
            "key, so different signers mean blocks from different "
            "builds were spliced together, or the APK was re-signed "
            "by someone else partway. Android rejects this "
            "combination on install.",
            "v1 sha256:" + ",".join(f[:16] for f in signers.get("v1", []))
            + " v2 sha256:" + ",".join(f[:16]
                                       for f in signers.get("v2", [])),
            "Rebuild and sign once with apksigner; investigate "
            "where the spliced block came from."))
    if signing.get("unparsed_certificates"):
        findings.append(Finding(
            "AH080", "info",
            "Scan incomplete: signing certificate not parsed",
            f"{signing['unparsed_certificates']} certificate-shaped "
            "blob(s) in the signing material would not parse as "
            "X.509, so expiry/digest/key checks (AH063-AH065) did "
            "not cover them. Not-checked is not the same as fine.",
            "signing certificate",
            "Verify the signing certificate with apksigner."))
    if not signing["v1_signature_files"] and not signing["v2_or_newer_block"]:
        findings.append(Finding(
            "AH062", "info", "No signing material found",
            "Neither v1 signature files nor a v2+ signing block were "
            "found. Unsigned APKs won't install as-is.",
        ))
    return findings


# ---- referenced res/xml configs: NSC (AH070-AH075) + backup (AH076-AH079)

# ---- resources.arsc (AH176-AH179) -----------------------------------
# The table is what turns "@7f0d0001" into res/xml/nsc.xml (per
# config!). With it, referenced-config scans open exactly the
# file(s) Android would open; without it they fall back to the
# candidate sweep. The rules grade the table shapes that hide a
# config: per-config divergence, dangling ids, file paths that
# escape res/, and package-id shadowing.
_MAX_ARSC_BYTES = 64 * 1024 * 1024
_FILE_RESOURCE_TYPES = {
    "xml", "layout", "menu", "raw", "drawable", "mipmap",
    "anim", "animator", "transition", "font", "navigation",
    "interpolator"}


def _resource_table(archive, infos):
    """(table|None, findings, meta). No arsc is normal for a
    hand-built APK (fallback sweep); an unreadable one is AH080,
    because references then went unresolved."""
    copies = [i for i in infos if i.filename == "resources.arsc"]
    meta = {"present": bool(copies), "parsed": False,
            "packages": [], "entries": 0, "resolved": {}}
    if not copies:
        return None, [], meta
    # zip readers resolve a duplicated name to the last copy
    info = copies[-1]
    try:
        blob = _read_bounded(archive, info, _MAX_ARSC_BYTES)
        table = parse_resources(blob)
    except (ValueError, ArscError, *_ZIP_ERRORS) as exc:
        return None, [Finding(
            "AH080", "info",
            "Scan incomplete: resources.arsc unreadable",
            f"resources.arsc could not be parsed ({exc}), so "
            "@7f.. config references could not be resolved to "
            "exact files and the candidate sweep was used "
            "instead. A config hiding behind a resource id "
            "may have been missed.",
            "resources.arsc",
            "Rebuild the APK and rescan; check the resource "
            "table with aapt2 dump resources.")], meta
    meta["parsed"] = True
    meta["packages"] = [{"id": pid, "name": _safe_name(name)}
                        for pid, name in table.packages[:16]]
    meta["entries"] = table.entry_count
    return table, [], meta


def _resolved_paths(table, ref):
    """([(path, config)], dangling) for one manifest reference.

    Numeric @7f.. ids resolve through the table (following
    reference chains); @xml/name resolves by type+key, which is
    how per-config variants of a named config show up. dangling
    is only claimed for numeric app-package ids with no entry
    (or an entry resolving to no file) — a textual name missing
    from the table falls back to filename matching instead,
    hand-built APKs do that legitimately."""
    text = str(ref).strip()
    if text.startswith("@android:"):
        return [], False
    match = re.fullmatch(r"@([0-9a-fA-F]{8})", text)
    if match:
        res_id = int(match.group(1), 16)
        if res_id >> 24 == 0x01:
            return [], False   # android.R.*, platform resource
        values = table.resolve(res_id)
        if not values:
            return [], True
        paths = _value_paths(table, values, depth=0)
        return paths, not paths
    match = re.fullmatch(r"@([A-Za-z0-9_]+)/([A-Za-z0-9_.-]+)",
                         text)
    if match:
        values = table.find_by_name(match.group(1),
                                    match.group(2))
        return _value_paths(table, values, depth=0), False
    return [], False


def _value_paths(table, values, depth):
    paths = []
    for value in values:
        if isinstance(value.value, str) and value.value:
            paths.append((value.value, value.config))
        elif isinstance(value.value, int) and depth < 4 \
                and value.data_type in (0x01, 0x07):
            # @xml/a aliasing @xml/b: follow, keep the outer
            # config label — that is the config Android picks
            # the alias under.
            for path, _cfg in _value_paths(
                    table, table.resolve(value.value),
                    depth + 1):
                paths.append((path, value.config))
    return paths


def _resource_findings(table, manifest, config_refs):
    findings = []
    # AH176: one referenced config, different files per config.
    # The default can be clean while v24/fr/... points at a
    # cleartext config; every variant gets scanned either way,
    # this says the divergence itself is the smell.
    for ref in dict.fromkeys(str(r) for r in config_refs if r):
        paths, dangling = _resolved_paths(table, ref)
        distinct = sorted({path for path, _cfg in paths})
        if len(distinct) > 1:
            shown = "; ".join(
                f"{_safe_name(path)} [{config}]"
                for path, config in sorted(set(paths))[:6])
            findings.append(Finding(
                "AH176", "medium",
                "Referenced config resolves to different files "
                "per config",
                f"{_safe_name(ref)} resolves through "
                f"resources.arsc to {len(distinct)} different "
                f"files depending on device config: {shown}. "
                "Reviewing the default config says nothing "
                "about the variant a given device actually "
                "loads — that is where a cleartext/backup "
                "config hides. All variants were scanned.",
                f"{_safe_name(ref)} -> {shown}",
                "Ship one config for every config, or audit "
                "each variant like the default."))
        # AH177: numeric reference into nowhere.
        if dangling:
            findings.append(Finding(
                "AH177", "medium",
                "Referenced resource id resolves to nothing",
                f"{_safe_name(ref)} is referenced from the "
                "manifest but resources.arsc has no entry "
                "resolving it to a file. Android gets no "
                "config from that reference — the network/"
                "backup/file-provider rules the author "
                "thought they shipped silently don't apply, "
                "or the table was tampered with after build.",
                f"{_safe_name(ref)} not in resources.arsc",
                "Rebuild so the reference and the resource "
                "table agree; verify with aapt2 dump "
                "resources."))
    # AH178: file-resource paths escaping res/.
    escaping = []
    for values in table.entries.values():
        for value in values:
            if value.type_name not in _FILE_RESOURCE_TYPES \
                    or not isinstance(value.value, str):
                continue
            path = value.value
            segments = path.replace("\\", "/").split("/")
            if ".." in segments or path.startswith("/") \
                    or "\\" in path or not path.startswith("res/"):
                escaping.append(
                    f"@{value.type_name}/{value.key_name} -> "
                    f"{path}")
    if escaping:
        shown = "; ".join(_safe_name(e)
                          for e in sorted(set(escaping))[:6])
        findings.append(Finding(
            "AH178", "medium",
            "Resource file path escapes res/",
            f"resources.arsc entries point outside res/: "
            f"{shown}. aapt only ever writes res/... paths; "
            "a ../, absolute or assets/ path means the table "
            "was hand-edited so a resource loads a file "
            "reviewers don't look at as a resource.",
            shown,
            "Rebuild with aapt2; treat hand-edited resource "
            "tables as tampered until proven otherwise."))
    # AH179: package shadowing / mismatch.
    by_id: dict[int, list[str]] = {}
    for pid, name in table.packages:
        by_id.setdefault(pid, []).append(name)
    dup_ids = {pid: names for pid, names in by_id.items()
               if len(names) > 1}
    app_names = [name for pid, name in table.packages
                 if pid == 0x7F and name]
    mismatch = bool(manifest.package and app_names
                    and manifest.package not in app_names)
    if dup_ids or mismatch:
        bits = []
        if dup_ids:
            bits.append("package id(s) "
                        + ", ".join(f"{pid:#04x} x{len(names)}"
                                    for pid, names
                                    in sorted(dup_ids.items()))
                        + " declared more than once")
        if mismatch:
            bits.append(
                f"app package (0x7f) is named "
                f"{_safe_name(app_names[0])!r} but the "
                f"manifest package is "
                f"{_safe_name(manifest.package)!r}")
        findings.append(Finding(
            "AH179", "medium" if dup_ids else "low",
            "Resource table package mismatch",
            "resources.arsc: " + "; ".join(bits) + ". A "
            "duplicated package id shadows resources "
            "depending on which chunk the loader honours; a "
            "name mismatch is the repackaged/renamed-build "
            "shape. Either way the table and the manifest "
            "disagree about whose resources these are.",
            "; ".join(bits),
            "Rebuild from one package definition; check "
            "provenance if this APK came from elsewhere."))
    return findings


# Both android:networkSecurityConfig and the backup-rule attributes
# point at a res/xml file, and both used to get a shallow read: NSC
# cleartext/user-CA only, backup rules not opened at all (AH003 just
# noted a file was declared). The deep read is below. Only the config
# the manifest actually references counts — an unused sample file in
# res/xml is inactive, flagging it was a high-severity false positive
# before. With resources.arsc parsed (AH176-AH179) a binary id
# (@7f0d0001) and a plain @xml/name both resolve to the exact
# file(s), per config. Without a table, a numeric id falls back to
# scanning every res/xml candidate with the right root element.
# @android:xml/... is a platform config, not a file here.


def _referenced_xml(archive, infos, references, root_names, *,
                    label, likely_words, resources=None):
    """Load referenced res/xml documents. Returns (roots, findings,
    meta) where roots is [(entry_name, ElementNode)] for every copy
    that parses to one of root_names. Missing/unreadable/skipped is
    AH080, never silence: a referenced config nobody checked must
    not look like a safe one."""
    references = [str(r) for r in references if r]
    meta = {"referenced": bool(references), "files": [],
            "checked": False}
    if not references:
        return [], [], meta
    ref_names = set()
    exact_paths: set[str] | None = None
    if resources is not None:
        # Resolve through the table: exact file(s) per config.
        # A textual name the table doesn't know falls back to
        # filename matching; a dangling numeric id resolves to
        # nothing (AH177 grades it) and must not resurrect the
        # candidate sweep, or an unreferenced sample config
        # would be graded as the live one again.
        exact_paths = set()
        saw_reference = False
        for ref in references:
            text = ref.strip()
            if text.startswith("@android:"):
                continue
            saw_reference = True
            paths, _dangling = _resolved_paths(resources, text)
            if paths:
                exact_paths.update(path for path, _cfg in paths)
                continue
            match = re.fullmatch(r"@xml/([A-Za-z0-9_.-]+)", text)
            if match:
                ref_names.add(match.group(1) + ".xml")
        if not saw_reference:
            meta["platform_reference_only"] = True
            return [], [], meta
        meta["resolved_files"] = sorted(
            _safe_name(p) for p in exact_paths)
    else:
        for ref in references:
            text = ref.strip()
            if text.startswith("@android:"):
                continue
            match = re.fullmatch(r"@xml/([A-Za-z0-9_.-]+)", text)
            if not match:
                ref_names = None
                break
            ref_names.add(match.group(1) + ".xml")
        if ref_names is not None and not ref_names:
            meta["platform_reference_only"] = True
            return [], [], meta

    def likely(info) -> bool:
        base = info.filename.rsplit("/", 1)[-1].lower()
        return any(w in base for w in likely_words)

    # res/xml* first, likely names before that, small files early —
    # padding with a pile of dummy xml shouldn't starve the real one
    def wanted(info) -> bool:
        if exact_paths is not None:
            return info.filename in exact_paths or (
                info.filename.startswith("res/")
                and info.filename.endswith(".xml")
                and info.filename.rsplit("/", 1)[-1]
                in ref_names)
        return (info.filename.startswith("res/")
                and info.filename.endswith(".xml")
                and (ref_names is None
                     or info.filename.rsplit("/", 1)[-1]
                     in ref_names))

    ordered = sorted(
        (i for i in infos if wanted(i)),
        key=lambda i: (exact_paths is not None
                       and i.filename not in exact_paths,
                       not re.match(r"res/xml[^/]*/", i.filename),
                       not likely(i), i.file_size, i.filename))
    roots, findings = [], []
    scanned = spent = 0
    skipped_candidate = ""
    unreadable: list[str] = []
    for info in ordered:
        name = info.filename
        shown = _safe_name(name)
        in_xml = bool(re.match(r"res/xml[^/]*/", name)) or (
            exact_paths is not None and name in exact_paths)
        if (scanned >= _MAX_NSC_FILES
                or spent + info.file_size > _MAX_NSC_TOTAL_BYTES
                or info.file_size > _MAX_NSC_BYTES):
            if in_xml and not skipped_candidate:
                skipped_candidate = shown
            continue
        scanned += 1
        try:
            blob = _read_bounded(
                archive, info,
                min(_MAX_NSC_BYTES, _MAX_NSC_TOTAL_BYTES - spent))
            spent += len(blob)
        except (ValueError, *_ZIP_ERRORS) as exc:
            spent += getattr(exc, "bytes_read", 0)
            if in_xml:
                unreadable.append(shown)
            continue
        # cheap prefilter: no root tag string, no parse. (utf16 pools
        # store it with NULs between chars)
        if not any(r.encode() in blob
                   or r.encode("utf-16-le") in blob
                   for r in root_names):
            continue
        try:
            root = parse_xml_bytes(blob)
        except (AxmlError, ValueError, RecursionError):
            if in_xml:
                unreadable.append(shown)
            continue
        if root.name not in root_names:
            continue
        roots.append((name, root))
        if shown not in meta["files"]:
            meta["files"].append(shown)
    meta["checked"] = bool(roots)
    if not roots and not unreadable and not skipped_candidate:
        findings.append(Finding(
            "AH080", "info",
            f"Scan incomplete: referenced {label} not found",
            f"The manifest references a {label}, but no res/xml "
            f"entry in this APK parses as one "
            f"({'/'.join(root_names)}), so it went unchecked.",
            ", ".join(_safe_name(r) for r in references[:3]),
            f"Check the {label} manually; a real build should "
            "ship it under res/xml/."))
    if unreadable:
        names = sorted(set(unreadable))
        findings.append(Finding(
            "AH080", "info",
            f"Scan incomplete: {label} candidate unreadable",
            "Some res/xml entries could not be read/parsed, so a "
            f"{label} hiding in one of them went unchecked: "
            f"{', '.join(names[:5])}.",
            ", ".join(names[:5]),
            f"Check res/xml {label} files manually."))
    if skipped_candidate:
        # medium, not info: an info here meant padding the APK until
        # the cap tripped still passed --fail-on medium cleanly
        findings.append(Finding(
            "AH080", "medium",
            f"Scan incomplete: {label} candidates skipped",
            f"The {label} scan hit its budget "
            f"({_MAX_NSC_TOTAL_BYTES // (1024 * 1024)} MiB total / "
            f"{_MAX_NSC_BYTES // 1024} KiB each) before covering "
            f"every res/xml candidate (first skipped: "
            f"{skipped_candidate}), so a config may have been missed.",
            skipped_candidate,
            f"Check res/xml {label} files manually."))
    return roots, findings, meta


_LOOPBACK_DOMAINS = {"localhost", "127.0.0.1", "::1",
                     "10.0.2.2", "10.0.3.2"}


def _nsc_scope(node) -> tuple[str, list[str]]:
    """(label, domains) for a base/domain-config node. Direct
    <domain> children only — a nested domain-config's domains are
    its own scope, not the parent's."""
    if node.name == "base-config":
        return "base-config (app-wide)", []
    domains = []
    for child in node.children:
        if child.name == "domain" and child.text:
            text = child.text.strip().lower()
            if as_bool(child.attrs.get("includeSubdomains")):
                text += " (+subdomains)"
            domains.append(text)
    label = "domain-config " + (", ".join(domains) if domains
                                else "(no domain)")
    return label, domains


def _pin_set_findings(shown, scope, pin_set, reported, meta, today):
    """AH072/AH073 for one <pin-set>. Expiry is the sneaky one: an
    expired pin-set doesn't break the app, pinning just silently
    stops, so nobody notices the protection left."""
    findings = []
    raw_expiry = pin_set.attrs.get("expiration")
    expiry = None
    if raw_expiry:
        text = str(raw_expiry).strip()
        match = re.match(r"(\d{4})-(\d{2})-(\d{2})", text)
        if match:
            try:
                expiry = datetime(int(match.group(1)),
                                  int(match.group(2)),
                                  int(match.group(3)),
                                  tzinfo=timezone.utc).date()
            except ValueError:
                expiry = None
        if expiry is None:
            key = ("AH072", shown, scope, "unreadable")
            if key not in reported:
                reported.add(key)
                findings.append(Finding(
                    "AH072", "low",
                    "Pin-set expiration is unreadable",
                    f"{shown} ({scope}) has pin-set expiration="
                    f"{_safe_name(text)}, which is not a YYYY-MM-DD "
                    "date. Pin expiry nobody can read is pin expiry "
                    "nobody is tracking.",
                    f"{shown} {scope} expiration={_safe_name(text)}",
                    "Use expiration=\"YYYY-MM-DD\" and put a "
                    "calendar reminder before it."))
    if expiry is not None:
        days = (expiry - today).days
        if days < 0:
            key = ("AH072", shown, scope, "expired")
            if key not in reported:
                reported.add(key)
                findings.append(Finding(
                    "AH072", "medium", "Certificate pin-set expired",
                    f"{shown} ({scope}) pin-set expired {expiry} "
                    f"({-days} days ago). Android ignores an expired "
                    "pin-set, so pinning is off and the app still "
                    "works — the protection left quietly.",
                    f"{shown} {scope} expiration={expiry}",
                    "Ship fresh pins (current + backup) with a new "
                    "expiration, or drop the pin-set on purpose."))
        elif days <= 30:
            key = ("AH072", shown, scope, "expiring")
            if key not in reported:
                reported.add(key)
                findings.append(Finding(
                    "AH072", "low",
                    "Certificate pin-set expires soon",
                    f"{shown} ({scope}) pin-set expires {expiry} "
                    f"({days} days). After that Android ignores it "
                    "and pinning silently stops.",
                    f"{shown} {scope} expiration={expiry}",
                    "Rotate pins now, while the old set still "
                    "verifies the new one."))
    pins, broken = [], []
    for pin in pin_set.children:
        if pin.name != "pin":
            continue
        digest = str(pin.attrs.get("digest") or "").strip()
        text = (pin.text or "").strip()
        if digest.upper() != "SHA-256":
            broken.append(f"digest={digest or '(missing)'}")
            continue
        try:
            decoded = base64.b64decode(
                text + "=" * (-len(text) % 4), validate=True)
        except (binascii.Error, ValueError):
            decoded = b""
        if len(decoded) != 32:
            broken.append("pin is not base64 SHA-256 (32 bytes)")
        elif text not in pins:
            pins.append(text)
    meta["pin_sets"].append({
        "file": shown, "scope": scope,
        "expiration": str(expiry) if expiry else None,
        "pins": len(pins),
        "expired": bool(expiry and expiry < today)})
    if broken or not pins:
        key = ("AH073", shown, scope, "broken")
        if key not in reported:
            reported.add(key)
            why = "; ".join(sorted(set(broken))) or "no <pin> at all"
            findings.append(Finding(
                "AH073", "medium", "Pin-set is broken or empty",
                f"{shown} ({scope}) declares a pin-set that can't "
                f"pin anything: {why}. It reads like pinning in "
                "review and does nothing (or fails closed) at "
                "runtime.",
                f"{shown} {scope} pin-set: {why}",
                "Use <pin digest=\"SHA-256\">base64 SPKI hash</pin> "
                "for the current key and a backup key."))
    elif len(pins) == 1:
        key = ("AH073", shown, scope, "single")
        if key not in reported:
            reported.add(key)
            findings.append(Finding(
                "AH073", "low", "Pin-set has no backup pin",
                f"{shown} ({scope}) pins exactly one key. When "
                "that key rotates or is compromised, every "
                "installed copy is locked out until an update "
                "lands — pinning's classic self-own.",
                f"{shown} {scope} pin-set pins=1",
                "Add a backup pin for a key you control but "
                "don't deploy yet."))
    return findings


def _network_config_findings(archive, infos, endpoints=None,
                             reference=None, today=None,
                             resources=None):
    """AH070-AH075 over the referenced network security config.
    Returns (findings, metadata). Anything under <debug-overrides>
    only applies to debuggable builds, so trusting user CAs there
    is normal dev setup, not a release finding."""
    references = reference if isinstance(reference, list) \
        else [reference]
    roots, findings, meta = _referenced_xml(
        archive, infos, references, ("network-security-config",),
        label="network config",
        likely_words=("network", "security", "nsc"),
        resources=resources)
    meta.update({"cleartext_scopes": [], "user_ca": False,
                 "custom_ca": [], "override_pins": False,
                 "pin_sets": [], "debug_overrides": False})
    if today is None:
        today = datetime.now(timezone.utc).date()
    reported: set[tuple] = set()

    for name, root in roots:
        shown = _safe_name(name)
        # AH070/AH071 aggregate per file (five cleartext domains is
        # one bad config, not five score hits) but list every scope
        cleartext_hits: dict[str, list[str]] = {}
        user_ca_scopes: list[str] = []
        # iterative walk (depth cap is 512): node, in_debug, parent
        stack = [(root, False, "")]
        while stack:
            node, in_debug, parent = stack.pop()
            in_debug = in_debug or node.name == "debug-overrides"
            if node.name == "debug-overrides":
                meta["debug_overrides"] = True
            if endpoints is not None and node.name == "domain" \
                    and node.text:
                endpoints.add(
                    _normalize_bare(node.text.strip(), None, None,
                                    "host"),
                    f"{shown} (network-security-config)")
            if not in_debug and node.name in ("base-config",
                                              "domain-config"):
                scope, domains = _nsc_scope(node)
                plain_domains = [d.split(" ")[0] for d in domains]
                cleartext = as_bool(
                    node.attrs.get("cleartextTrafficPermitted"))
                anchors = [c for c in node.children
                           if c.name == "trust-anchors"]
                certs = [c for a in anchors for c in a.children
                         if c.name == "certificates"]
                relaxes = bool(cleartext) or any(
                    str(c.attrs.get("src") or "") != "system"
                    for c in certs)
                if cleartext:
                    # loopback-only cleartext is dev setup, low.
                    # severity-aware dedupe: a loopback exception
                    # must not mask a real-domain one in same file.
                    loopback_only = (
                        node.name == "domain-config" and plain_domains
                        and all(d in _LOOPBACK_DOMAINS
                                for d in plain_domains))
                    severity = "low" if loopback_only else "high"
                    if scope not in meta["cleartext_scopes"]:
                        meta["cleartext_scopes"].append(scope)
                    hits = cleartext_hits.setdefault(severity, [])
                    if scope not in hits:
                        hits.append(scope)
                for cert in certs:
                    src = str(cert.attrs.get("src") or "").strip()
                    override = as_bool(
                        cert.attrs.get("overridePins")) is True
                    if override:
                        meta["override_pins"] = True
                    if src == "user":
                        meta["user_ca"] = True
                        if scope not in user_ca_scopes:
                            user_ca_scopes.append(scope)
                    if override:
                        key = ("AH074", name, scope, src)
                        if key not in reported:
                            reported.add(key)
                            findings.append(Finding(
                                "AH074",
                                "high" if src == "user"
                                else "medium",
                                "Trust anchor bypasses pinning",
                                f"{shown} ({scope}) sets "
                                f"overridePins=true for src="
                                f"{_safe_name(src) or '(missing)'}: "
                                "certificates chaining to that "
                                "anchor skip the pin-set entirely, "
                                "so the pins next to it are "
                                "decoration for anyone holding "
                                "such a cert.",
                                f"{shown} {scope} certificates "
                                f"src={_safe_name(src)} "
                                "overridePins=true",
                                "Drop overridePins in release "
                                "configs; keep it in "
                                "<debug-overrides> if you need it."))
                    elif src.startswith("@"):
                        # bundled/private CA. sometimes legit
                        # (enterprise), always worth naming: whoever
                        # holds that CA key can MITM this app.
                        if src not in meta["custom_ca"]:
                            meta["custom_ca"].append(_safe_name(src))
                        key = ("AH074", name, scope, src)
                        if key not in reported:
                            reported.add(key)
                            findings.append(Finding(
                                "AH074", "low",
                                "Network config trusts a bundled CA",
                                f"{shown} ({scope}) trusts "
                                f"certificates src={_safe_name(src)} "
                                "on top of (or instead of) the "
                                "system store. Fine for a private "
                                "PKI, but that CA's key is now a "
                                "master key for this app's TLS.",
                                f"{shown} {scope} certificates "
                                f"src={_safe_name(src)}",
                                "Confirm the CA is yours, its key "
                                "is offline/HSM-held, and scope it "
                                "to the domains that need it."))
                    elif src not in ("system", "user"):
                        key = ("AH075", name, scope, src)
                        if key not in reported:
                            reported.add(key)
                            findings.append(Finding(
                                "AH075", "low",
                                "Trust anchor with unknown src",
                                f"{shown} ({scope}) has "
                                f"<certificates src="
                                f"{_safe_name(src) or '(missing)'}>, "
                                "which is not system/user/@raw. "
                                "That anchor trusts nothing the "
                                "author probably meant.",
                                f"{shown} {scope} certificates "
                                f"src={_safe_name(src)}",
                                "Use src=\"system\", or a bundled "
                                "CA under res/raw."))
                # AH075: config that looks scoped but isn't / can't be
                if node.name == "domain-config":
                    subtree_domains = [d for d in node.walk()
                                       if d.name == "domain"
                                       and (d.text or "").strip()]
                    if not subtree_domains:
                        key = ("AH075", name, scope, "no-domain")
                        if key not in reported:
                            reported.add(key)
                            findings.append(Finding(
                                "AH075", "low",
                                "domain-config with no domain",
                                f"{shown} has a <domain-config> "
                                "with no <domain> under it, so its "
                                "cleartext/trust/pin settings apply "
                                "to nothing. Whatever it was meant "
                                "to scope is on base-config rules.",
                                f"{shown} domain-config (no domain)",
                                "Add the <domain> it was for, or "
                                "delete the dead config."))
                    for domain in plain_domains:
                        bad = ("*" in domain or "://" in domain
                               or "/" in domain or ":" in domain)
                        if not bad:
                            continue
                        key = ("AH075", name, domain)
                        if key in reported:
                            continue
                        reported.add(key)
                        findings.append(Finding(
                            "AH075",
                            "medium" if relaxes else "low",
                            "Domain entry that can't match as "
                            "written",
                            f"{shown} lists <domain>"
                            f"{_safe_name(domain)}</domain>. NSC "
                            "domains are bare hostnames — wildcards "
                            "come from includeSubdomains, schemes/"
                            "ports/paths never match — so this "
                            "scope is broader or deader than it "
                            "reads.",
                            f"{shown} domain={_safe_name(domain)}",
                            "Write the bare hostname and use "
                            "includeSubdomains=\"true\" if "
                            "subdomains are meant."))
                for child in node.children:
                    if child.name == "pin-set":
                        if node.name != "domain-config":
                            key = ("AH075", name, scope, "pin-place")
                            if key not in reported:
                                reported.add(key)
                                findings.append(Finding(
                                    "AH075", "medium",
                                    "Pin-set where Android ignores it",
                                    f"{shown} puts <pin-set> in "
                                    f"{scope}. Pin-sets only live "
                                    "in <domain-config>; in "
                                    "base-config the pins are "
                                    "ignored and nothing is pinned, "
                                    "however good it looks in "
                                    "review.",
                                    f"{shown} {scope} pin-set",
                                    "Move the pin-set into a "
                                    "<domain-config> for the "
                                    "pinned host."))
                        findings.extend(_pin_set_findings(
                            shown, scope, child, reported, meta,
                            today))
            elif not in_debug and node.name in ("pin-set",
                                                "trust-anchors") \
                    and parent not in ("base-config",
                                       "domain-config",
                                       "debug-overrides"):
                # stray placement directly under the root etc.
                key = ("AH075", name, node.name, parent)
                if key not in reported:
                    reported.add(key)
                    findings.append(Finding(
                        "AH075", "medium",
                        f"<{node.name}> where Android ignores it",
                        f"{shown} puts <{node.name}> under "
                        f"<{parent or 'network-security-config'}>, "
                        "outside any base/domain-config. It applies "
                        "to nothing.",
                        f"{shown} {parent}/{node.name}",
                        "Move it inside the base-config or "
                        "domain-config it was meant for."))
                if node.name == "pin-set":
                    findings.extend(_pin_set_findings(
                        shown, f"{parent}/pin-set", node, reported,
                        meta, today))
            stack.extend((child, in_debug, node.name)
                         for child in reversed(node.children))
        for severity, scopes in cleartext_hits.items():
            key = ("AH070", name, severity)
            if key in reported:
                continue
            reported.add(key)
            shown_scopes = "; ".join(scopes[:10])
            findings.append(Finding(
                "AH070", severity,
                "Network config permits cleartext"
                + (" to loopback only" if severity == "low"
                   and "high" not in cleartext_hits else ""),
                f"{shown} sets cleartextTrafficPermitted=true "
                f"({shown_scopes}).",
                f"{shown} {shown_scopes}",
                "Remove the cleartext exception or scope it "
                "tightly."))
        if user_ca_scopes and ("AH071", name) not in reported:
            reported.add(("AH071", name))
            shown_scopes = "; ".join(user_ca_scopes[:10])
            findings.append(Finding(
                "AH071", "medium",
                "Network config trusts user CAs",
                f"{shown} trusts user-installed certificates "
                f"outside <debug-overrides> ({shown_scopes}), "
                "which makes TLS interception trivial on a test "
                "device — and possible for malware with CA "
                "install access.",
                f"{shown} {shown_scopes} certificates src=user",
                "Trust system CAs only in release builds; keep "
                "user CAs inside <debug-overrides>."))
    meta["pin_sets"] = meta["pin_sets"][:50]
    meta["cleartext_scopes"] = meta["cleartext_scopes"][:20]
    return findings, meta


# ---- backup / data-extraction rules (AH076-AH079) --------------------
# include/exclude domains Android defines. device_* are the
# device-protected-storage twins that show up in extraction rules.
_BACKUP_DOMAINS = {
    "root", "file", "database", "sharedpref", "external",
    "device_root", "device_file", "device_database",
    "device_sharedpref",
}
_BACKUP_SENSITIVE_WORDS = {
    "token", "auth", "credential", "credentials", "password",
    "passwd", "secret", "secrets", "session", "cookie", "cookies",
    "keystore", "account", "accounts", "wallet", "otp", "login",
    "refresh", "private", "key", "keys",
}


def _backup_include_risk(domain: str, path: str) -> str | None:
    """'sensitive' (named credential-ish thing), 'broad' (whole
    domain), or None. A notes.txt include is the feature working;
    database/. and sharedpref/auth.xml are the finding."""
    norm = path.strip().lower().lstrip("./")
    if domain not in _BACKUP_DOMAINS:
        return None
    if norm in ("", ".", "/"):
        return "broad"
    segments = [s for s in re.split(r"[^a-z0-9]+", norm) if s]
    if (any(s in _BACKUP_SENSITIVE_WORDS for s in segments)
            or "shared_prefs" in norm
            or norm.endswith((".db", ".sqlite", ".sqlite3", ".key",
                              ".p12", ".pfx", ".keystore"))):
        return "sensitive"
    return None


def _backup_rule_findings(archive, infos, manifest,
                          extra_refs=(), extra_active=False,
                          resources=None):
    """AH076/AH078/AH079 over the referenced backup-rule files.
    AH077 (era coverage) and the manifest-attribute half of AH078
    live in checks.py so bare manifests get them too. Returns
    (findings, metadata)."""
    refs = list(manifest.backup_rule_refs)
    for pair in extra_refs:
        if pair not in refs:
            refs.append(pair)
    # allowBackup=false everywhere: rules are inert, don't grade
    # a file that can't run (and don't AH080 a missing one either)
    active = as_bool(manifest.application.get("allowBackup")) \
        is not False or extra_active
    meta = {"referenced": bool(refs), "active": active,
            "files": [], "checked": False, "sections": {},
            "sensitive_includes": []}
    if not refs or not active:
        return [], meta
    roots, findings, load_meta = _referenced_xml(
        archive, infos, [ref for _kind, ref in refs],
        ("full-backup-content", "data-extraction-rules"),
        label="backup rules",
        likely_words=("backup", "extraction", "data"),
        resources=resources)
    meta["files"] = load_meta["files"]
    meta["checked"] = load_meta["checked"]
    reported: set[tuple] = set()
    # cloud leaves the device for Google's servers, device-transfer
    # goes phone-to-phone, legacy is the pre-12 mix of both
    severity = {("cloud-backup", "sensitive"): "high",
                ("cloud-backup", "broad"): "medium",
                ("device-transfer", "sensitive"): "medium",
                ("device-transfer", "broad"): "low",
                ("full-backup-content", "sensitive"): "medium",
                ("full-backup-content", "broad"): "low"}

    for name, root in roots:
        shown = _safe_name(name)
        if root.name == "data-extraction-rules":
            sections = [c for c in root.children
                        if c.name in ("cloud-backup",
                                      "device-transfer",
                                      "full-backup-content")]
            present = {c.name for c in sections}
            missing = [s for s in ("cloud-backup", "device-transfer")
                       if s not in present]
            if missing:
                key = ("AH079", name, tuple(missing))
                if key not in reported:
                    reported.add(key)
                    findings.append(Finding(
                        "AH079", "medium",
                        "Data-extraction rules leave a channel on "
                        "defaults",
                        f"{shown} declares "
                        f"{', '.join(sorted(present)) or 'no sections'}"
                        f" but no <{'>, <'.join(missing)}>. The "
                        "exclusions written for one channel don't "
                        "carry to the other; the missing channel "
                        "follows platform defaults, which back up "
                        "most app data.",
                        f"{shown} missing "
                        + ", ".join(missing),
                        "Write both <cloud-backup> and "
                        "<device-transfer> sections explicitly, "
                        "even if one just excludes everything."))
        else:
            sections = [root]
        for section in sections:
            label = section.name
            includes = [c for c in section.children
                        if c.name == "include"]
            excludes = [c for c in section.children
                        if c.name == "exclude"]
            counts = meta["sections"].setdefault(
                label, {"includes": 0, "excludes": 0})
            counts["includes"] += len(includes)
            counts["excludes"] += len(excludes)
            if label == "cloud-backup" and as_bool(section.attrs.get(
                    "disableIfNoEncryptionCapabilities")) is False:
                key = ("AH078", name, "encryption")
                if key not in reported:
                    reported.add(key)
                    findings.append(Finding(
                        "AH078", "low",
                        "Cloud backup without encryption capability "
                        "check",
                        f"{shown} sets "
                        "disableIfNoEncryptionCapabilities=false on "
                        "<cloud-backup>, so cloud backup proceeds "
                        "even when the device can't do end-to-end "
                        "encrypted backup.",
                        f"{shown} cloud-backup "
                        "disableIfNoEncryptionCapabilities=false",
                        "Set it true if anything sensitive is in "
                        "the backup set."))
            for entry in includes + excludes:
                domain = str(entry.attrs.get("domain") or "").strip()
                if domain and domain not in _BACKUP_DOMAINS:
                    key = ("AH079", name, label, domain)
                    if key not in reported:
                        reported.add(key)
                        findings.append(Finding(
                            "AH079", "low",
                            "Backup rule with unknown domain",
                            f"{shown} ({label}) has "
                            f"<{entry.name} domain="
                            f"{_safe_name(domain)}>, which is not "
                            "a domain Android knows (root/file/"
                            "database/sharedpref/external + "
                            "device_* twins). That line does "
                            "nothing — an exclude written this "
                            "way excludes nothing.",
                            f"{shown} {label} {entry.name} "
                            f"domain={_safe_name(domain)}",
                            "Fix the domain name; check the "
                            "exclude actually covers the data."))
            for entry in includes:
                domain = str(entry.attrs.get("domain") or "").strip()
                path = str(entry.attrs.get("path") or "")
                risk = _backup_include_risk(domain, path)
                if risk is None:
                    continue
                # an exclude that covers this include (same domain,
                # same-or-parent path; root/. covers the lot) means
                # the author already handled it
                norm = path.strip().lower().lstrip("./")
                covered = False
                for exc in excludes:
                    exc_domain = str(
                        exc.attrs.get("domain") or "").strip()
                    exc_path = str(exc.attrs.get("path") or "") \
                        .strip().lower().lstrip("./")
                    if exc_domain == "root" and exc_path in ("", "."):
                        covered = True
                    elif exc_domain == domain and (
                            exc_path in ("", ".")
                            or norm == exc_path
                            or norm.startswith(
                                exc_path.rstrip("/") + "/")):
                        covered = True
                if covered:
                    continue
                entry_label = (f"{label} include domain={domain} "
                               f"path={path or '.'}")
                if entry_label not in meta["sensitive_includes"]:
                    meta["sensitive_includes"].append(
                        _safe_name(entry_label))
                key = ("AH076", name, label, domain, norm)
                if key in reported:
                    continue
                reported.add(key)
                findings.append(Finding(
                    "AH076", severity[(label, risk)],
                    "Backup rules include "
                    + ("sensitive data" if risk == "sensitive"
                       else f"the whole {domain} domain")
                    + f" ({label})",
                    f"{shown} {entry_label}: "
                    + ("that path names credential/session-shaped "
                       "data, and " if risk == "sensitive" else
                       "everything in that domain goes, "
                       "credential stores included, and ")
                    + ("cloud backup copies it off-device."
                       if label == "cloud-backup" else
                       "device transfer copies it to the next "
                       "phone." if label == "device-transfer" else
                       "backup copies it off the app sandbox.")
                    + (f" {len(excludes)} exclude(s) in the "
                       "section don't cover it."
                       if excludes else
                       " The section has no excludes at all."),
                    f"{shown} {entry_label}",
                    "Exclude token/credential stores (or keep "
                    "them in noBackupFilesDir / encrypted "
                    "storage) and re-check both channels."))
    meta["sensitive_includes"] = meta["sensitive_includes"][:20]
    return findings, meta



# ---- FileProvider paths (AH120) -------------------------------------------
# grantUriPermissions on an exported provider is AH031, but the
# normal setup (exported=false + grants) is only as scoped as the
# paths file: <root-path path="."> makes every file on the device
# grantable, <external-path path="."> the whole shared storage,
# and a "../" segment walks out of the base the tag names. The
# referenced file is opened like NSC/backup; an unreferenced
# paths sample in res/xml is inactive and not graded.

_FP_BROAD = {
    # tag -> severity when path is the whole base ("." / "" / "/")
    "root-path": "high",
    "external-path": "medium",
    "external-media-path": "low",
    "external-files-path": "low",
    "external-cache-path": "low",
    "files-path": "low",
    "cache-path": "low",
}
_FP_WHY = {
    "root-path": "the root of the device filesystem",
    "external-path": "the whole shared external storage",
    "external-media-path": "the app's whole media directory",
    "external-files-path": "the app's whole external files dir",
    "external-cache-path": "the app's whole external cache dir",
    "files-path": "the app's whole internal files dir",
    "cache-path": "the app's whole cache dir",
}


def _file_provider_findings(archive, infos, manifest,
                            extra_refs=(), resources=None):
    """AH120 over the referenced FileProvider paths file(s)."""
    refs = list(manifest.file_provider_refs)
    for ref in extra_refs:
        if ref not in refs:
            refs.append(ref)
    meta = {"referenced": bool(refs), "files": [], "checked": False,
            "entries": []}
    if not refs:
        return [], meta
    roots, findings, load_meta = _referenced_xml(
        archive, infos, refs, ("paths",),
        label="FileProvider paths",
        likely_words=("file", "path", "provider"),
        resources=resources)
    meta["files"] = load_meta["files"]
    meta["checked"] = load_meta["checked"]
    reported: set[tuple] = set()
    for name, root in roots:
        shown = _safe_name(name)
        for node in root.children:
            tag = node.name
            if tag not in _FP_BROAD:
                continue
            raw_path = str(node.attrs.get("path") or "")
            path = raw_path.strip().replace("\\", "/")
            if len(meta["entries"]) < 50:
                meta["entries"].append(
                    {"file": shown, "tag": tag,
                     "path": _safe_name(path)})
            broad = path in ("", ".", "./", "/")
            traversal = ".." in path.split("/")
            if tag == "root-path" and not broad and not traversal:
                severity, why = "medium", (
                    "root-path reaches outside the app sandbox "
                    f"({path}); anything under it is grantable")
            elif traversal:
                severity, why = "medium", (
                    f"path {path!r} contains a '..' segment, so "
                    f"the grantable root walks out of the "
                    f"{tag} base it names")
            elif broad:
                severity, why = _FP_BROAD[tag], (
                    f"{tag} with path={raw_path or '(empty)'!r} "
                    f"makes {_FP_WHY[tag]} grantable")
            else:
                continue  # scoped subdir: the recommended shape
            key = (shown, tag, path)
            if key in reported:
                continue
            reported.add(key)
            findings.append(Finding(
                "AH120", severity,
                f"FileProvider path too broad: {tag}",
                f"{shown}: {why}. FileProvider grants are "
                "supposed to hand out one file at a time; a root "
                "this wide means any URI the app can be talked "
                "into granting (intent extras, deep links) can "
                "reach far more than the one file it meant to "
                "share.",
                f"{shown} <{tag} path={raw_path!r}/>",
                "Scope the path to the subdirectory you actually "
                "share (e.g. path=\"shared/\"), and never use "
                "root-path."))
    return findings, meta


# ---- secrets / cleartext hosts -------------------------------------------

def _looks_like_media(name: str, head: bytes) -> bool:
    lower = name.lower()
    for suffixes, magics in _MEDIA_MAGIC:
        if lower.endswith(suffixes):
            if suffixes == (".mp4",):
                return head[4:8] == b"ftyp"
            if suffixes == (".webp",):
                return head[:4] == b"RIFF" and head[8:12] == b"WEBP"
            return any(head.startswith(m) for m in magics)
    return False


_UTF16_MARKERS = ("http", "api", "secret", "token", "password",
                  "passwd", "private", "credential", "auth",
                  "bearer", "sk_", "akia", "ghp_", "aiza",
                  "begin", ".com", ".net", ".org", "www.")


def _utf16_variants(blob: bytes) -> bytes:
    """If the chunk looks UTF-16, return a UTF-8 rendering so the
    same patterns apply; else b''.

    The old test (NULs >= 1/8 of bytes) missed UTF-16 files that
    are mostly CJK text: Chinese characters have no NUL byte in
    either half, so an ASCII secret sitting in a Chinese config
    file never got a UTF-8 rendering. NUL parity (ASCII chars put
    the NUL on one side) is a better first guess, but CJK chars
    like U+4E00 put a NUL on the "wrong" side too, so parity
    alone can pick the wrong endianness. So: parity orders the
    candidates, then a decode only wins if it contains a
    secret/endpoint marker, or (parity-strong only) actually
    looks like ASCII-ish text. Binary dex chunks (NULs on both
    parities, lots of them) skip all of this."""
    if len(blob) < 32:
        return b""
    even_nuls = blob[0::2].count(0)
    odd_nuls = blob[1::2].count(0)
    parity_strong = True
    if odd_nuls > even_nuls * 4 and odd_nuls >= 16:
        order = ("utf-16-le", "utf-16-be")
    elif even_nuls > odd_nuls * 4 and even_nuls >= 16:
        order = ("utf-16-be", "utf-16-le")
    elif 16 <= even_nuls + odd_nuls < len(blob) // 8:
        # Some NULs but no parity winner: could be CJK UTF-16.
        # Marker-gated decode of both, below.
        parity_strong = False
        order = ("utf-16-le", "utf-16-be")
    else:
        return b""
    for index, encoding in enumerate(order):
        try:
            text = blob.decode(encoding)
        except UnicodeDecodeError:
            continue
        lowered = text.lower()
        if any(marker in lowered for marker in _UTF16_MARKERS):
            return text.encode("utf-8", errors="ignore")
        if index == 0 and parity_strong:
            head = text[:4096]
            if head:
                ascii_ratio = sum(ord(ch) < 128 for ch in head) \
                    / len(head)
                printable = sum(
                    ch.isprintable() or ch in "\r\n\t"
                    for ch in head) / len(head)
                if ascii_ratio > 0.5 and printable > 0.85:
                    return text.encode("utf-8", errors="ignore")
            # Parity said one thing, the decode doesn't look like
            # text in that encoding — try the other endianness
            # (marker-gated) before giving up.
    return b""


class _Budget:
    def __init__(self, total: int):
        self.remaining = total
        self.exhausted = False

    def take(self, n: int) -> int:
        allowed = max(0, min(n, self.remaining))
        self.remaining -= allowed
        if allowed < n:
            self.exhausted = True
        return allowed


def _secret_finding(pat: SecretPattern, where: str, secret: bytes,
                    severity: str | None = None,
                    detail: str | None = None) -> Finding:
    severity = severity or pat.severity
    if detail is None:
        if severity == "low":
            detail = ("This key shape is designed to ship in client "
                      "code, so disclosure alone is not the issue — "
                      "an unrestricted key that anyone can lift and "
                      "abuse is. (Evidence is redacted.)")
        elif severity == "medium":
            detail = ("A credential-shaped string is bundled in the "
                      "app. It may be test-mode, short-lived or "
                      "meant to be public — verify before treating "
                      "it as compromised. (Evidence is redacted.)")
        else:
            detail = ("A credential-shaped string is bundled in the "
                      "app. Anything shipped in an app bundle is "
                      "public — "
                      "treat it as compromised. (Evidence is redacted.)")
        if pat.note:
            detail += " " + pat.note
    remediation = ("Apply package/signature restrictions to the key."
                   if severity == "low" else
                   "Rotate the credential and move secrets server-side.")
    where = _safe_name(where)   # filename itself might BE the secret
    return Finding(
        pat.rule_id, severity,
        f"Possible {pat.label.lower()} in {where}",
        detail, f"{where}: {_redact(secret)}", remediation)


def _manifest_secret_findings(manifest) -> list[Finding]:
    """AH050-AH059 over <meta-data> values.

    The manifest is the one place SDK keys are *supposed* to live, so
    severity follows what the name says the value is: a *_SECRET is a
    high, a generic api_key is a medium, and a vendor appkey / maps
    key — an identifier designed to ship — is a low that says
    "restrict it", not "rotate it". Recognisable credential shapes
    (AWS, GitHub, private keys...) are high under any name, except a
    Google API key in a maps/geo slot, which is the designed-to-ship
    case again. Evidence is redacted like every other secret rule.
    """
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for entry in manifest.meta_data_entries:
        name, value = entry["name"], entry["value"].strip()
        if (name, value) in seen or len(value) < 12:
            continue
        seen.add((name, value))
        # Resource refs, manifest placeholders and template values are
        # not credentials sitting in the APK.
        if value.startswith(("@", "?", "${")):
            continue
        shown = _safe_name(name)  # the name itself can be the secret
        evidence = f"meta-data {shown}={_redact(value.encode())}"
        shaped = None
        for pat in _SECRET_PATTERNS:
            if not pat.shaped:
                continue
            for match in pat.pattern.finditer(
                    value.encode("utf-8", errors="ignore")):
                secret = next((g for g in match.groups() if g),
                              match.group(0))
                if _is_dummy(secret, shaped=True):
                    continue
                if pat.validator and not pat.validator(match):
                    continue
                shaped = (pat, secret)
                break
            if shaped:
                break
        if shaped:
            pat, secret = shaped
            if pat.rule_id == "AH051" and _META_MAPS_KEY_NAME.search(name):
                findings.append(Finding(
                    pat.rule_id, "low",
                    f"Maps/Firebase API key in manifest meta-data: {shown}",
                    "A Google/maps/Firebase API key ships in the "
                    "manifest by design, so this is not a leaked "
                    "server secret — but an unrestricted key can be "
                    "lifted and billed to you. Restrict it to this "
                    "package + signing certificate in the vendor "
                    "console.",
                    f"meta-data {shown}={_redact(secret)}",
                    "Apply package/signature restrictions to the key.",
                ))
            else:
                finding = _secret_finding(
                    pat, f"manifest meta-data: {shown}", secret)
                finding.evidence = f"meta-data {shown}={_redact(secret)}"
                findings.append(finding)
            continue
        if _is_dummy(value.encode("utf-8", errors="ignore")):
            continue  # YOUR_SECRET_KEY_HERE and friends
        if not _META_TOKEN_VALUE.match(value):
            continue  # a sentence, URL or channel name, not a key
        if _META_SECRET_NAME.search(name):
            findings.append(Finding(
                "AH055", "high",
                f"Possible hardcoded secret in manifest meta-data: {shown}",
                "A secret-named meta-data value ships inside the APK, "
                "where anyone can extract it. (Evidence is redacted.)",
                evidence,
                "Rotate it and move the secret server-side; SDKs that "
                "demand a client secret need a signing proxy.",
            ))
        elif _META_APPKEY_NAME.search(name) or _META_MAPS_KEY_NAME.search(name):
            findings.append(Finding(
                "AH055", "low",
                f"SDK app key in manifest meta-data: {shown}",
                "Vendor app keys are identifiers designed to ship in "
                "the APK, not server secrets — the risk is abuse of "
                "an unrestricted key, not disclosure. Check the "
                "vendor console restricts it to this package/signing "
                "certificate. (Evidence is redacted.)",
                evidence,
                "Restrict the key to this package + signing certificate.",
            ))
        elif _META_API_KEY_NAME.search(name):
            findings.append(Finding(
                "AH055", "medium",
                f"API key in manifest meta-data: {shown}",
                "An API key ships in the manifest. If it is a public "
                "client identifier with package/signature "
                "restrictions, that's fine; if it unlocks anything "
                "server-side, anyone can extract and use it. "
                "(Evidence is redacted.)",
                evidence,
                "Confirm it is a restricted client key, or move it "
                "server-side and rotate.",
            ))
    return findings


def _scan_stream(stream, name: str, *, scan_secrets: bool,
                 budget: _Budget, findings: list[Finding],
                 http_hosts: set[str], depth: int = 0,
                 endpoints: _EndpointCollector | None = None,
                 unreadable: list[str] | None = None,
                 http_all: bool = False,
                 declared_size: int | None = None) -> None:
    """Stream one entry through the secret/http patterns. Findings are
    deduped per pattern per entry; nested archives recurse a few
    levels (zip-in-zip used to be a silent hiding place: the inner
    archive was scanned as compressed bytes and nothing said so).

    declared_size caps each read request at declared+1 total:
    zipfile truncates to the declared size and CRC-fails, but
    decompresses the full requested chunk first, so a 10-byte
    declaration over 8 MiB of zeros cost 1 MiB a copy, uncharged
    (the exception meant budget.take never ran)."""
    if unreadable is None:
        unreadable = []
    found: set[str] = set()
    tail = b""
    scanned = 0
    first = True
    while True:
        # budget check BEFORE reading, pls. reading a full chunk and
        # trimming it afterwards still decompresses the chunk — with
        # thousands of inner entries that was a free decompression
        # oracle long after the budget was spent.
        if scanned >= _MAX_ENTRY_SCAN or budget.remaining <= 0:
            # only exhausted if there's actually more entry left; an
            # entry ending exactly at the cap was fully scanned
            if stream.read(1):
                budget.exhausted = True
            break
        want = min(_CHUNK, _MAX_ENTRY_SCAN - scanned, budget.remaining)
        if declared_size is not None:
            want = min(want, declared_size + 1 - scanned)
        if want <= 0:
            break
        try:
            chunk = stream.read(want)
        except Exception:
            budget.take(want)  # the chunk decompressed, then failed
            raise
        if not chunk:
            break
        budget.take(len(chunk))
        scanned += len(chunk)
        if first:
            first = False
            if _looks_like_media(name, chunk[:16]):
                return
            # Nested archive: a few levels deep, size-capped, same
            # shared budget at every level, so depth can't turn
            # into a decompression multiplier. Past the depth cap
            # the entry is reported unreadable (AH080) instead of
            # silently scanned as compressed bytes.
            # The extra read is capped by what's LEFT of the budget —
            # it used to grab up to 8 MiB regardless and just note
            # the overdraft afterwards.
            # By magic, not suffix: payload.bin holding a zip is the
            # same hiding place as payload.zip.
            if chunk[:4] == b"PK\x03\x04" and depth >= 3:
                unreadable.append(name)
                return
            if depth < 3 and chunk[:4] == b"PK\x03\x04":
                extra = min(_MAX_NESTED_BYTES - len(chunk),
                            budget.remaining)
                if declared_size is not None:
                    extra = min(extra,
                                declared_size + 1 - len(chunk))
                try:
                    blob = chunk + (stream.read(extra)
                                    if extra > 0 else b"")
                except Exception:
                    budget.take(max(extra, 0))
                    raise
                budget.take(len(blob) - len(chunk))
                truncated = bool(stream.read(1)) \
                    if len(blob) >= _MAX_NESTED_BYTES \
                    or budget.remaining <= 0 else False
                if truncated:
                    budget.exhausted = True
                try:
                    inner = zipfile.ZipFile(io.BytesIO(blob))
                except _ZIP_ERRORS:
                    inner = None
                if inner is None and not truncated:
                    unreadable.append(name)  # looks like a zip, isn't
                if inner is not None:
                    with inner:
                        inner_infos = inner.infolist()
                        if len(inner_infos) > _MAX_ENTRIES:
                            budget.exhausted = True
                        for info in inner_infos[:_MAX_ENTRIES]:
                            if info.is_dir():
                                continue
                            if budget.remaining <= 0:
                                budget.exhausted = True
                                break
                            try:
                                with inner.open(info) as fh:
                                    _scan_stream(
                                        fh, f"{name}!{info.filename}",
                                        scan_secrets=scan_secrets,
                                        budget=budget, findings=findings,
                                        http_hosts=http_hosts,
                                        depth=depth + 1,
                                        endpoints=endpoints,
                                        unreadable=unreadable,
                                        http_all=http_all,
                                        declared_size=info.file_size)
                            except _ZIP_ERRORS:
                                unreadable.append(
                                    f"{name}!{info.filename}")
                    return
        blob = tail + chunk
        tail = blob[-_OVERLAP:]
        variants = [blob]
        utf16 = _utf16_variants(blob)
        if utf16:
            variants.append(utf16)
        if endpoints is not None:
            for variant in variants:
                endpoints.add_text(variant, name)
        if scan_secrets:
            lowered = [v.lower() for v in variants]
            for pat in _SECRET_PATTERNS:
                key = f"{pat.rule_id}:{pat.label}"
                if key in found:
                    continue
                markers = _PATTERN_MARKERS.get(pat.label)
                for variant, variant_lower in zip(variants, lowered):
                    if markers and not any(m in variant_lower
                                           for m in markers):
                        continue
                    # Every match, not just the first: a placeholder
                    # (YOUR_API_KEY, example-...) early in a file used
                    # to mask a real credential later in the same file,
                    # because the first match was checked, dismissed,
                    # and the pattern never looked again.
                    for match in pat.pattern.finditer(variant):
                        secret = next((g for g in match.groups() if g),
                                      match.group(0))
                        if _is_dummy(secret, shaped=pat.shaped):
                            continue
                        if pat.validator and not pat.validator(match):
                            continue
                        found.add(key)
                        severity = pat.severity
                        # The Firebase/Google key inside
                        # google-services.json (or the iOS plist) is
                        # there by design; low + restrict-it, not
                        # "leaked secret". The same shape anywhere
                        # else stays high.
                        if pat.rule_id == "AH051" and name.rsplit(
                                "/", 1)[-1].rsplit("!", 1)[-1] in (
                                "google-services.json",
                                "GoogleService-Info.plist"):
                            severity = "low"
                        findings.append(_secret_finding(
                            pat, name, secret, severity=severity))
                        break
                    if key in found:
                        break
        # AH056: dex only on Android (http strings in resources are
        # mostly namespace URIs and dead text). An IPA has no dex;
        # the executable and plists are where its http strings live,
        # so the IPA pass sets http_all and takes every entry.
        if http_all or name.lower().endswith(".dex"):
            for variant in variants:
                for match in _HTTP_RE.finditer(variant):
                    host = match.group(1).decode("ascii", errors="replace").lower()
                    if host not in _HTTP_IGNORE:
                        http_hosts.add(host)


def _secret_findings(archive: zipfile.ZipFile,
                     infos: list[zipfile.ZipInfo], *,
                     scan_secrets: bool,
                     endpoints: _EndpointCollector | None = None,
                     http_all: bool = False,
                     http_where: str = "dex code"
                     ) -> tuple[list[Finding], str]:
    findings: list[Finding] = []
    http_hosts: set[str] = set()
    unreadable: list[str] = []
    budget = _Budget(_MAX_TOTAL_SCAN)
    for info in infos:   # all copies, not just the last per name
        name = info.filename
        if info.is_dir() or name == "AndroidManifest.xml":
            continue
        if not scan_secrets and endpoints is None and not http_all \
                and not name.lower().endswith(".dex"):
            continue  # AH056 only needs dex (or, http_all, everything)
        if budget.remaining <= 0:
            budget.exhausted = True
            break
        try:
            with archive.open(info) as fh:
                _scan_stream(fh, name, scan_secrets=scan_secrets,
                             budget=budget, findings=findings,
                             http_hosts=http_hosts, endpoints=endpoints,
                             unreadable=unreadable, http_all=http_all,
                             declared_size=info.file_size)
        except _ZIP_ERRORS:
            # corrupt/encrypted/unsupported entry. used to be a bare
            # `continue`, i.e. a perfect hiding spot with a clean
            # report on top. collect and report below.
            unreadable.append(name)
    findings = _dedupe_findings(findings)
    if unreadable:
        names = sorted({_safe_name(n) for n in unreadable})
        findings.append(Finding(
            "AH080", "medium",
            "Scan incomplete: unreadable entries",
            f"{len(unreadable)} entr{'y' if len(unreadable) == 1 else 'ies'} "
            "could not be read (corrupt, encrypted, unsupported "
            "compression, or nested archives past the depth cap), "
            "so their contents went unscanned: "
            + ", ".join(names[:5]) + ".",
            ", ".join(names[:5]),
            "Inspect those entries separately before trusting "
            "this result."))
    if http_hosts:
        sample = ", ".join(_safe_name(h) for h in sorted(http_hosts)[:5])
        findings.append(Finding(
            "AH056", "low", "Hardcoded http:// endpoints in code",
            f"Found {len(http_hosts)} cleartext host(s) referenced in "
            f"{http_where} ({sample}). Some may be dead strings; the "
            "live ones leak traffic.",
            sample,
            "Move endpoints to HTTPS.",
        ))
    note = ""
    if budget.exhausted:
        what = "secrets/http/endpoints" if endpoints is not None \
            else "secrets/http"
        note = (f"{what} scan hit its decompression budget "
                f"({_MAX_TOTAL_SCAN // (1024 * 1024)} MiB total, "
                f"{_MAX_ENTRY_SCAN // (1024 * 1024)} MiB per entry); "
                "later entries were not scanned")
        # A metadata note only shows up in JSON. Every other format
        # (text/markdown/HTML/SARIF) silently presented a partial
        # scan as a complete one, so exhaustion is a finding too —
        # visible everywhere, counted in the score, and impossible
        # to mistake for "clean".
        findings.append(Finding(
            "AH080", "medium",
            "Scan incomplete: decompression budget exhausted",
            f"The bundled-secrets/cleartext scan stopped early: "
            f"{note}. Findings above are a floor, not the whole "
            "picture — a clean-looking result here means 'not fully "
            "scanned', not 'clean'.",
            note,
            "Inspect the unscanned entries separately (split APKs, "
            "nested archives, oversized assets) before trusting "
            "this result.",
        ))
    return findings, note
