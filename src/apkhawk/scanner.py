"""Top-level scanning: open the APK (it's just a zip), parse the manifest,
run the checks, then look at the bits around the manifest — network
security config, signing, bundled secrets.

The APK is untrusted input, so every decompression path here is
budgeted: a 200 KiB zip must not turn into gigabytes of RAM in CI.
"""

from __future__ import annotations

import hashlib
import io
import re
import struct
import zipfile
import zlib
from pathlib import Path

from .axml import AxmlError, parse_xml_bytes
from .checks import run_manifest_checks
from .manifest import manifest_from_tree
from .models import Finding, ScanResult, as_bool

# Decompression budgets. Per-entry caps alone don't stop a zip bomb
# made of many medium entries, so the secrets/NSC scans also share a
# running total and stop (loudly, via metadata) when it's spent.
_MAX_MANIFEST_BYTES = 16 * 1024 * 1024
_MAX_NSC_BYTES = 1024 * 1024
_MAX_NSC_FILES = 64
_MAX_SIGNING_FILE_BYTES = 4 * 1024 * 1024
_MAX_ENTRY_SCAN = 64 * 1024 * 1024       # per entry, streamed
_MAX_TOTAL_SCAN = 256 * 1024 * 1024      # all entries, secrets+http
_MAX_ENTRIES = 100_000
_MAX_NESTED_BYTES = 8 * 1024 * 1024      # nested zip/jar/apk entry
_CHUNK = 1024 * 1024
_OVERLAP = 8192  # regex matches straddling a chunk boundary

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

_SECRET_PATTERNS: list[tuple[str, str, re.Pattern[bytes]]] = [
    ("AH050", "AWS access key id", re.compile(rb"AKIA[0-9A-Z]{16}")),
    ("AH051", "Google API key", re.compile(rb"AIza[0-9A-Za-z_\-]{35}")),
    ("AH052", "Private key block", re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("AH053", "Slack token", re.compile(rb"xox[baprs]-[0-9A-Za-z-]{10,}")),
    ("AH054", "GitHub token", re.compile(rb"gh[pousr]_[0-9A-Za-z]{36,}")),
    (
        "AH055",
        "Hardcoded credential assignment",
        # Covers key="v", "key": "v" (JSON), key=v (properties),
        # key: v (YAML-ish). Value quoted or bare token.
        re.compile(
            rb"(?i)[\"']?(?:api[_-]?key|secret|passwd|password|access[_-]?token)"
            rb"[\"']?\s*[:=]\s*(?:[\"']([A-Za-z0-9_\-/+=]{12,})[\"']"
            rb"|([A-Za-z0-9_\-/+=]{12,}))"
        ),
    ),
    (
        "AH055",
        "Hardcoded credential element",
        # <api_key>value</api_key> / <string name="api_key">value</string>
        re.compile(
            rb"(?i)<[^>]*(?:api[_-]?key|secret|password|passwd)[^>]*>"
            rb"\s*([A-Za-z0-9_\-/+=]{12,})\s*<"
        ),
    ),
]

_PLACEHOLDER = re.compile(
    rb"(?i)^(example|sample|test|demo|changeme|placeholder|your[_-]|"
    rb"xxxx|0000|1234|abcdef|redacted|null|none|true|false|todo)")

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
    r"(?i)(geo|maps?|amap|baidu|google)[^ ]*(api[_-]?key|apikey)|"
    r"(api[_-]?key|apikey)[^ ]*(geo|maps?)")
_META_API_KEY_NAME = re.compile(r"(?i)(api[_-]?key|apikey|access[_-]?key)")
_META_TOKEN_VALUE = re.compile(r"^[A-Za-z0-9_\-/+=.]{12,}$")

# http:// endpoints: hostnames, IPv4, localhost, any case, optional port.
_HTTP_RE = re.compile(
    rb"(?i)http://((?:[A-Za-z0-9\-]+\.)+[A-Za-z]{2,}"
    rb"|(?:\d{1,3}\.){3}\d{1,3}|localhost)(?::\d{1,5})?")
_HTTP_IGNORE = {"schemas.android.com", "www.w3.org", "ns.adobe.com",
                "schemas.microsoft.com", "java.sun.com"}

_ZIP_ERRORS = (zipfile.BadZipFile, RuntimeError, NotImplementedError,
               EOFError, zlib.error, OSError)


def _redact(raw: bytes) -> str:
    text = raw.decode("utf-8", errors="replace")
    return text[:4] + "***" if len(text) > 4 else "***"


def scan_path(path: str | Path, *, scan_secrets: bool = True,
              include_sdks: bool = False) -> ScanResult:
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
    if suffix in (".apk", ".zip"):
        return _scan_apk(path, scan_secrets=scan_secrets,
                         include_sdks=include_sdks)
    # Anything else is treated as a manifest (plain or binary XML),
    # which is handy for apktool output.
    if path.stat().st_size > _MAX_MANIFEST_BYTES:
        raise ValueError(f"{path} is too large to be a manifest "
                         f"(> {_MAX_MANIFEST_BYTES // (1024 * 1024)} MiB)")
    blob = path.read_bytes()
    root = parse_xml_bytes(blob)
    manifest = manifest_from_tree(root)
    result = ScanResult(target=str(path), manifest=manifest)
    result.findings = run_manifest_checks(manifest)
    if scan_secrets:
        result.findings.extend(_manifest_secret_findings(manifest))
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


def _read_bounded(archive: zipfile.ZipFile, info: zipfile.ZipInfo,
                  limit: int) -> bytes:
    """Decompress one entry, refusing anything over `limit` — checked
    against the declared size first and again while streaming, since
    the header can lie."""
    if info.file_size > limit:
        raise ValueError(
            f"entry {info.filename} decompresses to {info.file_size} "
            f"bytes (limit {limit})")
    out = bytearray()
    with archive.open(info) as fh:
        while True:
            chunk = fh.read(min(_CHUNK, limit + 1 - len(out)))
            if not chunk:
                break
            out += chunk
            if len(out) > limit:
                raise ValueError(f"entry {info.filename} exceeds {limit} bytes")
    return bytes(out)


def _scan_apk(path: Path, *, scan_secrets: bool,
              include_sdks: bool = False) -> ScanResult:
    try:
        archive = zipfile.ZipFile(path)
    except _ZIP_ERRORS as exc:
        raise ValueError(f"{path} is not a zip/APK: {exc}") from exc

    with archive:
        infos = archive.infolist()
        if len(infos) > _MAX_ENTRIES:
            raise ValueError(f"APK has {len(infos)} entries "
                             f"(limit {_MAX_ENTRIES}); refusing to scan")
        # Duplicate names: the installer/zip readers disagree on which
        # copy wins, but scanning every copy is a decompression
        # multiplier. Keep the last, like Python's own name lookup.
        by_name: dict[str, zipfile.ZipInfo] = {}
        for info in infos:
            by_name[info.filename] = info
        names = list(by_name)

        manifest_info = by_name.get("AndroidManifest.xml")
        if manifest_info is None:
            raise ValueError("APK has no AndroidManifest.xml at its root")
        try:
            manifest_blob = _read_bounded(archive, manifest_info,
                                          _MAX_MANIFEST_BYTES)
        except _ZIP_ERRORS as exc:
            raise ValueError(f"cannot read AndroidManifest.xml: {exc}") from exc
        manifest = manifest_from_tree(parse_xml_bytes(manifest_blob))
        result = ScanResult(target=str(path), manifest=manifest)
        result.findings = run_manifest_checks(manifest)
        if scan_secrets:
            # The entry scan below skips AndroidManifest.xml (binary
            # AXML string pools would double-report), so meta-data
            # values are checked here, from the parsed manifest.
            result.findings.extend(_manifest_secret_findings(manifest))

        dex = [n for n in names if re.fullmatch(r"classes\d*\.dex", n)]
        native: dict[str, list[str]] = {}
        for name in names:
            match = re.fullmatch(r"lib/([^/]+)/([^/]+\.so)", name)
            if match:
                native.setdefault(match.group(1), []).append(match.group(2))

        sha = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(_CHUNK), b""):
                sha.update(chunk)

        result.metadata = {
            "kind": "apk",
            "size_bytes": path.stat().st_size,
            "sha256": sha.hexdigest(),
            "entries": len(names),
            "dex_files": dex,
            "native_libraries": native,
            "signing": _signing_info(path, by_name, archive),
        }

        result.findings.extend(_network_config_findings(archive, by_name))
        result.findings.extend(_signing_findings(result.metadata["signing"]))
        # AH056 (http endpoints) runs even with --no-secrets; that flag
        # is about credential-shaped strings, not cleartext hosts.
        secret_findings, budget_note = _secret_findings(
            archive, by_name, scan_secrets=scan_secrets)
        result.findings.extend(secret_findings)
        if budget_note:
            result.metadata["scan_budget"] = budget_note
        if include_sdks:
            from .sdks import detect_sdks_in_apk

            matches, source = detect_sdks_in_apk(path)
            result.sdks = [m.to_dict() for m in matches]
            result.sdk_source = source
    _sort(result)
    return result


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


def _signing_block_pairs(path: Path) -> dict[int, bytes]:
    """id -> value for each pair in a structurally valid signing
    block, {} if there isn't one. Never raises on malformed input."""
    try:
        file_size = path.stat().st_size
        with open(path, "rb") as fh:
            cd_offset = _central_directory_offset(fh, file_size)
            if cd_offset is None or cd_offset < 32 or cd_offset > file_size:
                return {}
            fh.seek(cd_offset - 24)
            footer = fh.read(24)
            if len(footer) < 24 or footer[8:] != _SIG_MAGIC:
                return {}
            block_size = struct.unpack_from("<Q", footer, 0)[0]
            # block_size counts everything after the leading size field.
            block_start = cd_offset - (block_size + 8)
            if block_size < 24 or block_start < 0:
                return {}
            fh.seek(block_start)
            header = fh.read(8)
            if len(header) < 8 or struct.unpack("<Q", header)[0] != block_size:
                return {}
            pairs_end = cd_offset - 24
            pairs: dict[int, bytes] = {}
            pos = block_start + 8
            while pos + 12 <= pairs_end:
                fh.seek(pos)
                head = fh.read(12)
                if len(head) < 12:
                    return {}
                pair_len = struct.unpack_from("<Q", head, 0)[0]
                pair_id = struct.unpack_from("<I", head, 8)[0]
                if pair_len < 4 or pos + 8 + pair_len > pairs_end:
                    return {}
                # Cap what we pull into memory; scheme values we parse
                # (certificates) are far below this.
                value = fh.read(min(pair_len - 4, 16 * 1024 * 1024))
                pairs.setdefault(pair_id, value)
                pos += 8 + pair_len
            return pairs if pos == pairs_end else {}
    except (OSError, struct.error):
        return {}


def _certs_contain_debug(value: bytes) -> bool:
    """Walk v2/v3 signer structure to the X.509 certificates and look
    for the debug cert there — not just anywhere in the block.
    signer: len-prefixed sequence of signers; each signer starts with
    len-prefixed signed data; signed data = digests, certificates,
    attributes (each len-prefixed). Best effort, fully bounds-checked."""
    def u32(buf: bytes, off: int) -> int:
        return struct.unpack_from("<I", buf, off)[0] if off + 4 <= len(buf) else -1

    def section(buf: bytes, off: int) -> tuple[bytes, int] | None:
        n = u32(buf, off)
        if n < 0 or off + 4 + n > len(buf):
            return None
        return buf[off + 4:off + 4 + n], off + 4 + n

    pos = 0
    while pos < len(value):
        signer = section(value, pos)
        if signer is None:
            return False
        signer_bytes, pos = signer
        signed = section(signer_bytes, 0)
        if signed is None:
            continue
        signed_data, _ = signed
        digests = section(signed_data, 0)
        if digests is None:
            continue
        certs = section(signed_data, digests[1])
        if certs is None:
            continue
        cert_blob, cpos = certs[0], 0
        while cpos < len(cert_blob):
            cert = section(cert_blob, cpos)
            if cert is None:
                break
            if b"Android Debug" in cert[0]:
                return True
            cpos = cert[1]
    return False


def _signing_info(path: Path, by_name: dict[str, zipfile.ZipInfo],
                  archive: zipfile.ZipFile) -> dict:
    v1 = [n for n in by_name
          if re.fullmatch(r"META-INF/[^/]+\.(RSA|DSA|EC)", n, re.IGNORECASE)]
    debug = False
    oversized = []
    for name in v1:
        try:
            if b"Android Debug" in _read_bounded(
                    archive, by_name[name], _MAX_SIGNING_FILE_BYTES):
                debug = True
        except ValueError:
            oversized.append(name)  # over the read cap: not checked
        except _ZIP_ERRORS:
            pass
    pairs = _signing_block_pairs(path)
    schemes = sorted({_SIG_SCHEMES[i] for i in pairs if i in _SIG_SCHEMES})
    if not debug:
        debug = any(_certs_contain_debug(pairs[i])
                    for i in pairs if i in _SIG_SCHEMES)
    return {
        "v2_or_newer_block": bool(schemes),
        "schemes": schemes,
        "v1_signature_files": v1,
        "debug_certificate": debug,
        "oversized_signature_files": oversized,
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
    if not signing["v1_signature_files"] and not signing["v2_or_newer_block"]:
        findings.append(Finding(
            "AH062", "info", "No signing material found",
            "Neither v1 signature files nor a v2+ signing block were "
            "found. Unsigned APKs won't install as-is.",
        ))
    return findings


def _network_config_findings(archive: zipfile.ZipFile,
                             by_name: dict[str, zipfile.ZipInfo]) -> list[Finding]:
    """The manifest only references the config by resource id, so instead
    of resolving resources.arsc we just scan res/xml/*.xml for a
    <network-security-config> root. Good enough, and honest about it."""
    findings: list[Finding] = []
    scanned = 0
    skipped_candidate = ""
    # res/xml* first: that's where a network security config can
    # actually live, so the file cap should spend itself there before
    # layouts and drawables eat it.
    ordered = sorted(
        by_name.items(),
        key=lambda kv: (not re.match(r"res/xml[^/]*/", kv[0]), kv[0]))
    for name, info in ordered:
        if not (name.startswith("res/") and name.endswith(".xml")):
            continue
        if scanned >= _MAX_NSC_FILES or info.file_size > _MAX_NSC_BYTES:
            if re.match(r"res/xml[^/]*/", name) and not skipped_candidate:
                skipped_candidate = name
            continue
        scanned += 1
        try:
            root = parse_xml_bytes(_read_bounded(archive, info, _MAX_NSC_BYTES))
        except (AxmlError, ValueError, *_ZIP_ERRORS):
            continue
        if root.name != "network-security-config":
            continue
        # Walk with ancestry: anything under <debug-overrides> only
        # applies to debuggable builds, so trusting user CAs there is
        # normal dev setup, not a release finding. Dedupe per rule per
        # file — five domain-configs with cleartext is one finding.
        seen: set[str] = set()

        def visit(node, in_debug: bool) -> None:
            in_debug = in_debug or node.name == "debug-overrides"
            if not in_debug:
                if as_bool(node.attrs.get("cleartextTrafficPermitted")) and "AH070" not in seen:
                    seen.add("AH070")
                    findings.append(Finding(
                        "AH070", "high", "Network config permits cleartext",
                        f"{name} sets cleartextTrafficPermitted=true"
                        + (" for specific domains." if node.name == "domain-config"
                           else " app-wide."),
                        name,
                        "Remove the cleartext exception or scope it tightly.",
                    ))
                if (node.name == "certificates"
                        and str(node.attrs.get("src")) == "user"
                        and "AH071" not in seen):
                    seen.add("AH071")
                    findings.append(Finding(
                        "AH071", "medium", "Network config trusts user CAs",
                        f"{name} trusts user-installed certificates outside "
                        "<debug-overrides>, which makes TLS interception "
                        "trivial on a test device — and possible for "
                        "malware with CA install access.",
                        name,
                        "Trust system CAs only in release builds; keep user "
                        "CAs inside <debug-overrides>.",
                    ))
            for child in node.children:
                visit(child, in_debug)

        visit(root, False)
    if skipped_candidate:
        findings.append(Finding(
            "AH080", "info",
            "Scan incomplete: network config candidates skipped",
            f"The network-security-config scan hit its cap "
            f"({_MAX_NSC_FILES} files / "
            f"{_MAX_NSC_BYTES // 1024} KiB each) before covering "
            f"every res/xml candidate (first skipped: "
            f"{skipped_candidate}), so a config may have been missed.",
            skipped_candidate,
            "Check res/xml network security configs manually.",
        ))
    return findings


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


def _utf16_variants(blob: bytes) -> bytes:
    """If the chunk looks UTF-16 (lots of NULs), return a UTF-8
    rendering so the same patterns apply; else b''."""
    if len(blob) < 32 or blob.count(0) < len(blob) // 8:
        return b""
    for encoding in ("utf-16-le", "utf-16-be"):
        try:
            text = blob.decode(encoding)
        except UnicodeDecodeError:
            continue
        if text.isprintable() or "\n" in text:
            return text.encode("utf-8", errors="ignore")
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


def _manifest_secret_findings(manifest) -> list[Finding]:
    """AH050-AH055 over <meta-data> values.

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
        if _PLACEHOLDER.match(value.encode("utf-8", errors="ignore")):
            continue
        evidence = f"meta-data {name}={_redact(value.encode())}"
        shaped = None
        for rule_id, label, pattern in _SECRET_PATTERNS[:5]:
            match = pattern.search(value.encode("utf-8", errors="ignore"))
            if match:
                shaped = (rule_id, label, match.group(0))
                break
        if shaped:
            rule_id, label, secret = shaped
            if rule_id == "AH051" and _META_MAPS_KEY_NAME.search(name):
                findings.append(Finding(
                    rule_id, "low",
                    f"Maps API key in manifest meta-data: {name}",
                    "A Google/maps API key ships in the manifest by "
                    "design, so this is not a leaked server secret — "
                    "but an unrestricted key can be lifted and billed "
                    "to you. Restrict it to this package + signing "
                    "certificate in the vendor console.",
                    f"meta-data {name}={_redact(secret)}",
                    "Apply package/signature restrictions to the key.",
                ))
            else:
                findings.append(Finding(
                    rule_id, "high",
                    f"Possible {label.lower()} in manifest meta-data: {name}",
                    "A credential-shaped string is bundled in the "
                    "manifest. Anything shipped in an APK is public — "
                    "treat it as compromised. (Evidence is redacted.)",
                    f"meta-data {name}={_redact(secret)}",
                    "Rotate the credential and move secrets server-side.",
                ))
            continue
        if not _META_TOKEN_VALUE.match(value):
            continue  # a sentence, URL or channel name, not a key
        if _META_SECRET_NAME.search(name):
            findings.append(Finding(
                "AH055", "high",
                f"Possible hardcoded secret in manifest meta-data: {name}",
                "A secret-named meta-data value ships inside the APK, "
                "where anyone can extract it. (Evidence is redacted.)",
                evidence,
                "Rotate it and move the secret server-side; SDKs that "
                "demand a client secret need a signing proxy.",
            ))
        elif _META_APPKEY_NAME.search(name) or _META_MAPS_KEY_NAME.search(name):
            findings.append(Finding(
                "AH055", "low",
                f"SDK app key in manifest meta-data: {name}",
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
                f"API key in manifest meta-data: {name}",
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
                 http_hosts: set[str], depth: int = 0) -> None:
    """Stream one entry through the secret/http patterns. Findings are
    deduped per pattern per entry; nested archives recurse one level."""
    found: set[str] = set()
    tail = b""
    scanned = 0
    first = True
    while True:
        want = min(_CHUNK, _MAX_ENTRY_SCAN - scanned)
        if want <= 0:
            # Only exhausted if there is actually more entry left; an
            # entry that ends exactly at the cap was fully scanned.
            if stream.read(1):
                budget.exhausted = True
            break
        chunk = stream.read(want)
        if not chunk:
            break
        allowed = budget.take(len(chunk))
        if allowed < len(chunk):
            chunk = chunk[:allowed]
            if not chunk:
                break
        scanned += len(chunk)
        if first:
            first = False
            if _looks_like_media(name, chunk[:16]):
                return
            # Nested archive: one level, size-capped, same budget.
            if depth == 0 and chunk[:4] == b"PK\x03\x04" and \
                    name.lower().endswith((".zip", ".jar", ".apk")):
                blob = chunk + stream.read(
                    max(0, _MAX_NESTED_BYTES - len(chunk)))
                if len(blob) >= _MAX_NESTED_BYTES and stream.read(1):
                    budget.exhausted = True  # nested archive truncated
                budget.take(max(0, len(blob) - len(chunk)))
                try:
                    inner = zipfile.ZipFile(io.BytesIO(blob[:_MAX_NESTED_BYTES]))
                except _ZIP_ERRORS:
                    inner = None
                if inner is not None:
                    with inner:
                        for info in inner.infolist()[:_MAX_ENTRIES]:
                            if info.is_dir():
                                continue
                            try:
                                with inner.open(info) as fh:
                                    _scan_stream(
                                        fh, f"{name}!{info.filename}",
                                        scan_secrets=scan_secrets,
                                        budget=budget, findings=findings,
                                        http_hosts=http_hosts, depth=1)
                            except _ZIP_ERRORS:
                                continue
                    return
        blob = tail + chunk
        tail = blob[-_OVERLAP:]
        variants = [blob]
        utf16 = _utf16_variants(blob)
        if utf16:
            variants.append(utf16)
        if scan_secrets:
            for rule_id, label, pattern in _SECRET_PATTERNS:
                key = f"{rule_id}:{label}"
                if key in found:
                    continue
                for variant in variants:
                    # Every match, not just the first: a placeholder
                    # (YOUR_API_KEY, example-...) early in a file used
                    # to mask a real credential later in the same file,
                    # because the first match was checked, dismissed,
                    # and the pattern never looked again.
                    for match in pattern.finditer(variant):
                        secret = next((g for g in match.groups() if g),
                                      match.group(0))
                        if _PLACEHOLDER.match(secret):
                            continue
                        found.add(key)
                        findings.append(Finding(
                            rule_id, "high",
                            f"Possible {label.lower()} in {name}",
                            "A credential-shaped string is bundled in the "
                            "APK. Anything shipped in an APK is public — "
                            "treat it as compromised. "
                            "(Evidence is redacted.)",
                            f"{name}: {_redact(secret)}",
                            "Rotate the credential and move secrets "
                            "server-side.",
                        ))
                        break
                    if key in found:
                        break
        if name.endswith(".dex") or "!classes" in name and name.endswith(".dex"):
            for variant in variants:
                for match in _HTTP_RE.finditer(variant):
                    host = match.group(1).decode("ascii", errors="replace").lower()
                    if host not in _HTTP_IGNORE:
                        http_hosts.add(host)


def _secret_findings(archive: zipfile.ZipFile,
                     by_name: dict[str, zipfile.ZipInfo], *,
                     scan_secrets: bool) -> tuple[list[Finding], str]:
    findings: list[Finding] = []
    http_hosts: set[str] = set()
    budget = _Budget(_MAX_TOTAL_SCAN)
    for name, info in by_name.items():
        if info.is_dir() or name == "AndroidManifest.xml":
            continue
        if not scan_secrets and not name.endswith(".dex"):
            continue  # AH056 only needs dex
        if budget.remaining <= 0:
            budget.exhausted = True
            break
        try:
            with archive.open(info) as fh:
                _scan_stream(fh, name, scan_secrets=scan_secrets,
                             budget=budget, findings=findings,
                             http_hosts=http_hosts)
        except _ZIP_ERRORS:
            continue
    if http_hosts:
        sample = ", ".join(sorted(http_hosts)[:5])
        findings.append(Finding(
            "AH056", "low", "Hardcoded http:// endpoints in code",
            f"Found {len(http_hosts)} cleartext host(s) referenced in dex "
            f"code ({sample}). Some may be dead strings; the live ones "
            "leak traffic.",
            sample,
            "Move endpoints to HTTPS.",
        ))
    note = ""
    if budget.exhausted:
        note = (f"secrets/http scan hit its decompression budget "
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
