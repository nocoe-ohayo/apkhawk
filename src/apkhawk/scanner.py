"""Top-level scanning: open the APK (it's just a zip), parse the manifest,
run the checks, then look at the bits around the manifest — network
security config, signing, bundled secrets."""

from __future__ import annotations

import hashlib
import re
import zipfile
from pathlib import Path

from .axml import AxmlError, parse_xml_bytes
from .checks import run_manifest_checks
from .manifest import manifest_from_tree
from .models import Finding, ScanResult, as_bool

_MAX_ENTRY_SCAN = 24 * 1024 * 1024  # don't regex a 200 MB asset, thanks
_SKIP_SUFFIXES = (
    ".png", ".jpg", ".jpeg", ".webp", ".gif", ".mp3", ".mp4", ".ogg",
    ".ttf", ".otf", ".woff", ".woff2", ".so", ".arsc",
)

_SECRET_PATTERNS: list[tuple[str, str, re.Pattern[bytes]]] = [
    ("AH050", "AWS access key id", re.compile(rb"AKIA[0-9A-Z]{16}")),
    ("AH051", "Google API key", re.compile(rb"AIza[0-9A-Za-z_\-]{35}")),
    ("AH052", "Private key block", re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("AH053", "Slack token", re.compile(rb"xox[baprs]-[0-9A-Za-z-]{10,}")),
    ("AH054", "GitHub token", re.compile(rb"gh[pousr]_[0-9A-Za-z]{36,}")),
    (
        "AH055",
        "Hardcoded credential assignment",
        re.compile(
            rb"(?i)(?:api[_-]?key|secret|passwd|password)\s*[:=]\s*[\"']"
            rb"([A-Za-z0-9_\-]{12,})[\"']"
        ),
    ),
]

_HTTP_RE = re.compile(rb"http://([A-Za-z0-9.\-]+\.[A-Za-z]{2,})")
_HTTP_IGNORE = {"schemas.android.com", "www.w3.org", "ns.adobe.com"}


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
    blob = path.read_bytes()
    root = parse_xml_bytes(blob)
    manifest = manifest_from_tree(root)
    result = ScanResult(target=str(path), manifest=manifest)
    result.findings = run_manifest_checks(manifest)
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


def _scan_apk(path: Path, *, scan_secrets: bool,
              include_sdks: bool = False) -> ScanResult:
    data = path.read_bytes()
    try:
        archive = zipfile.ZipFile(path)
    except zipfile.BadZipFile as exc:
        raise ValueError(f"{path} is not a zip/APK: {exc}") from exc

    names = archive.namelist()
    if "AndroidManifest.xml" not in names:
        raise ValueError("APK has no AndroidManifest.xml at its root")

    manifest = manifest_from_tree(parse_xml_bytes(archive.read("AndroidManifest.xml")))
    result = ScanResult(target=str(path), manifest=manifest)
    result.findings = run_manifest_checks(manifest)

    dex = [n for n in names if re.fullmatch(r"classes\d*\.dex", n)]
    native: dict[str, list[str]] = {}
    for name in names:
        match = re.fullmatch(r"lib/([^/]+)/([^/]+\.so)", name)
        if match:
            native.setdefault(match.group(1), []).append(match.group(2))

    result.metadata = {
        "kind": "apk",
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "entries": len(names),
        "dex_files": dex,
        "native_libraries": native,
        "signing": _signing_info(data, names, archive),
    }

    result.findings.extend(_network_config_findings(archive, names))
    result.findings.extend(_signing_findings(result.metadata["signing"]))
    if scan_secrets:
        result.findings.extend(_secret_findings(archive, names))
    if include_sdks:
        from .sdks import detect_sdks_in_apk

        matches, source = detect_sdks_in_apk(path)
        result.sdks = [m.to_dict() for m in matches]
        result.sdk_source = source
    _sort(result)
    return result


def _signing_info(data: bytes, names: list[str], archive: zipfile.ZipFile) -> dict:
    v1 = [n for n in names if re.fullmatch(r"META-INF/[^/]+\.(RSA|DSA|EC)", n)]
    debug = False
    for name in v1:
        try:
            if b"Android Debug" in archive.read(name):
                debug = True
        except (KeyError, zipfile.BadZipFile):
            pass
    return {
        # The v2/v3 signing block sits before the central directory and
        # ends with this magic; presence is all we claim, we don't verify.
        "v2_or_newer_block": b"APK Sig Block 42" in data,
        "v1_signature_files": v1,
        "debug_certificate": debug,
    }


def _signing_findings(signing: dict) -> list[Finding]:
    findings = []
    if signing["debug_certificate"]:
        findings.append(Finding(
            "AH060", "high", "Signed with a debug certificate",
            "The signing certificate says 'Android Debug'. Anyone can "
            "produce updates signed with the same well-known debug key.",
            ", ".join(signing["v1_signature_files"]),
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
    if not signing["v1_signature_files"] and not signing["v2_or_newer_block"]:
        findings.append(Finding(
            "AH062", "info", "No signing material found",
            "Neither v1 signature files nor a v2+ signing block were "
            "found. Unsigned APKs won't install as-is.",
        ))
    return findings


def _network_config_findings(archive: zipfile.ZipFile, names: list[str]) -> list[Finding]:
    """The manifest only references the config by resource id, so instead
    of resolving resources.arsc we just scan res/xml/*.xml for a
    <network-security-config> root. Good enough, and honest about it."""
    findings: list[Finding] = []
    for name in names:
        if not (name.startswith("res/") and name.endswith(".xml")):
            continue
        try:
            root = parse_xml_bytes(archive.read(name))
        except (AxmlError, KeyError, zipfile.BadZipFile):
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
    return findings


def _secret_findings(archive: zipfile.ZipFile, names: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    http_hosts: set[str] = set()
    for name in names:
        if name.lower().endswith(_SKIP_SUFFIXES) or name == "AndroidManifest.xml":
            continue
        info = archive.getinfo(name)
        if info.file_size > _MAX_ENTRY_SCAN:
            continue
        try:
            blob = archive.read(name)
        except (KeyError, zipfile.BadZipFile, RuntimeError):
            continue
        for rule_id, label, pattern in _SECRET_PATTERNS:
            for match in pattern.finditer(blob):
                secret = match.group(1) if match.groups() else match.group(0)
                findings.append(Finding(
                    rule_id, "high", f"Possible {label.lower()} in {name}",
                    "A credential-shaped string is bundled in the APK. "
                    "Anything shipped in an APK is public — treat it as "
                    "compromised. (Evidence is redacted.)",
                    f"{name}: {_redact(secret)}",
                    "Rotate the credential and move secrets server-side.",
                ))
                break  # one finding per pattern per file is plenty
        if name.endswith(".dex"):
            for match in _HTTP_RE.finditer(blob):
                host = match.group(1).decode("ascii", errors="replace")
                if host not in _HTTP_IGNORE:
                    http_hosts.add(host)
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
    return findings
