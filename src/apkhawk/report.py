from __future__ import annotations

import hashlib
import json
from functools import lru_cache
from pathlib import Path
from urllib.parse import quote

from . import __version__
from .models import SEVERITIES, ScanResult
from .scanner import _redact_secret_shapes

_LEVEL = {"critical": "error", "high": "error", "medium": "warning",
          "low": "note", "info": "note"}

import re as _re

_ANSI_RE = _re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b.")
_CONTROL_RE = _re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
# Bidi overrides/isolates and directional marks: a package or
# component name carrying U+202E renders reversed in terminals and
# PR comments (trojan-source style), which is exactly where these
# reports get pasted.
_BIDI_RE = _re.compile(
    "[\u200e\u200f\u202a-\u202e\u2066-\u2069\ufeff]")


@lru_cache(maxsize=8192)
def _clean_cached(text: str) -> str:
    """APK-derived strings are attacker-controlled. Flatten them for
    text/markdown reports: no ANSI escapes, no control chars, no
    embedded newlines that could forge extra report lines or CI
    workflow commands (::error:: etc. only count at line start, and
    a flattened value can no longer start a line). Credential shapes
    get scrubbed too — a secret used as a filename or an app label
    shouldn't ride into the report just because it's "only" a name."""
    out = _ANSI_RE.sub("", _redact_secret_shapes(text))
    out = _BIDI_RE.sub("", out)
    out = _CONTROL_RE.sub(" ", out)
    out = out.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    return _re.sub(r" {2,}", " ", out).strip()


def clean(text) -> str:
    # Cached: a manifest with 20k exported components repeats the
    # same detail/remediation strings 20k times, and redaction is
    # ~30 regexes a pop. That was most of SARIF generation time.
    return _clean_cached(str(text))


def md_cell(text) -> str:
    """clean() + markdown table/inline escaping, so a component named
    `x|![p](https://tracker)` can't split the table or embed a
    tracking pixel in a PR comment."""
    out = clean(text)
    for ch in ("\\", "|", "`", "[", "]", "!", "<", ">"):
        out = out.replace(ch, "\\" + ch)
    return out


def _scrub_text(text: str) -> str:
    out = _ANSI_RE.sub("", _redact_secret_shapes(text))
    out = _BIDI_RE.sub("", out)
    out = _CONTROL_RE.sub(" ", out)
    return out.replace("\r", " ").replace("\n", " ").replace("\t", " ")


def scrub_obj(obj):
    # Belt and braces for the structured formats: scrub every string
    # in the dict, whatever field it ended up in — keys included. A
    # secret used as an attribute *name* used to ride into JSON
    # untouched because only values were scrubbed. Control/bidi
    # flattening too: SARIF rule names and SDK evidence are rendered
    # by GitHub, and a newline + "::error::" in a component name is
    # a forged workflow command waiting for a log paste.
    if isinstance(obj, str):
        return _scrub_text(obj)
    if isinstance(obj, dict):
        return {_scrub_text(str(k)): scrub_obj(v)
                for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [scrub_obj(v) for v in obj]
    return obj


def to_json(result: ScanResult) -> str:
    return json.dumps(scrub_obj(result.to_dict()), indent=2,
                      ensure_ascii=False)


def _sdk_line(result: ScanResult) -> str:
    m = result.manifest
    if result.metadata.get("kind") == "ipa":
        minimum = clean(result.metadata.get("minimum_os_version")) or "?"
        return f"ios min {minimum}"
    return f"min {m.min_sdk} / target {m.target_sdk}"


def to_text(result: ScanResult) -> str:
    m = result.manifest
    counts = result.counts()
    lines = [
        f"APKHawk scan: {clean(result.target)}",
        f"  package : {clean(m.package) or '(unknown)'}"
        f"  version {clean(m.version_name) or '?'} ({clean(m.version_code) or '?'})",
        f"  sdk     : {_sdk_line(result)}",
        f"  score   : {result.score}/100 ({result.grade})   "
        + "  ".join(f"{s}={counts[s]}" for s in reversed(SEVERITIES)),
        "",
    ]
    if not result.visible_findings:
        lines.append("No findings. Either it's clean, or it's very good at hiding.")
    for f in result.visible_findings:
        lines.append(f"[{f.severity.upper():8}] {f.rule_id} {clean(f.title)}")
        lines.append(f"           {clean(f.detail)}")
        if f.evidence:
            lines.append(f"           evidence: {clean(f.evidence)}")
        if f.remediation:
            lines.append(f"           fix: {clean(f.remediation)}")
        lines.append("")
    if result.suppressed:
        lines.append(f"({len(result.suppressed)} finding(s) suppressed by baseline)")
    if result.rule_only or result.rule_exclude:
        lines.append(
            f"({result.rule_filtered_out} finding(s) removed by "
            f"rule filter only={result.rule_only or '-'} "
            f"exclude={result.rule_exclude or '-'}; score/counts/"
            "--fail-on above cover only the kept rules)")
    if result.hidden_count:
        lines.append(f"({result.hidden_count} finding(s) below "
                     f"--min-severity {result.display_floor} hidden; "
                     "score/counts above still include them)")
    lines.extend(_endpoint_lines_text(result))
    lines.extend(_sdk_lines_text(result))
    return "\n".join(lines).rstrip() + "\n"


def to_markdown(result: ScanResult) -> str:
    m = result.manifest
    counts = result.counts()
    lines = [
        f"# APKHawk report — `{clean(m.package or result.target).replace('`', '')}`",
        "",
        f"**Score:** {result.score}/100 ({result.grade}) · "
        + " · ".join(f"{s}: {counts[s]}" for s in reversed(SEVERITIES)),
        "",
        f"- Version: {md_cell(m.version_name) or '?'} ({md_cell(m.version_code) or '?'})",
        f"- SDK: {_sdk_line(result)}",
        f"- Permissions: {len(m.permissions)} · Components: {len(m.components)}",
        "",
        "| Severity | Rule | Finding | Evidence |",
        "|---|---|---|---|",
    ]
    for f in result.visible_findings:
        lines.append(f"| {f.severity} | {f.rule_id} | {md_cell(f.title)} "
                     f"| {md_cell(f.evidence)} |")
    if not result.visible_findings:
        lines.append("| — | — | No findings | — |")
    if result.suppressed:
        lines.append("")
        lines.append(f"_{len(result.suppressed)} finding(s) suppressed by baseline._")
    if result.rule_only or result.rule_exclude:
        lines.append("")
        lines.append(
            f"_{result.rule_filtered_out} finding(s) removed by "
            f"rule filter only={result.rule_only or '-'} "
            f"exclude={result.rule_exclude or '-'}; score/counts "
            "cover only the kept rules._")
    if result.hidden_count:
        lines.append("")
        lines.append(f"_{result.hidden_count} finding(s) below "
                     f"--min-severity {result.display_floor} hidden; "
                     "score/counts above still include them._")
    lines.extend(_endpoint_lines_markdown(result))
    lines.extend(_sdk_lines_markdown(result))
    lines.append("")
    return "\n".join(lines)


def _sarif_uri(target: str) -> str:
    """GitHub code scanning wants a repo-relative URI; an absolute
    runner path (/home/runner/work/...) matches no file in the repo
    and the alert silently goes nowhere. Relativize against the cwd
    when possible, else fall back to the bare filename — never emit
    an absolute path or a leading ../ chain."""
    path = Path(target)
    if path.is_absolute():
        try:
            rel = path.resolve().relative_to(Path.cwd().resolve())
            return quote(rel.as_posix(), safe="/")
        except ValueError:
            return quote(path.name, safe="/")
    # Resolve . and .. lexically anywhere in the path, not just a
    # leading ../ chain: a/../../etc/passwd.apk used to pass through
    # as-is and point the alert outside the repo.
    parts: list[str] = []
    for part in path.parts:
        if part in ("", ".", "/"):
            continue
        if part == "..":
            if parts:
                parts.pop()
            continue
        parts.append(part)
    return quote("/".join(parts) or path.name, safe="/")


def _truncate(text: str, limit: int = 255) -> str:
    # GitHub rejects/truncates rule names past 255 chars, and finding
    # titles embed component names straight from the APK.
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def _platform_tag(result: ScanResult) -> str:
    return "ios" if result.metadata.get("kind") == "ipa" else "android"


def to_sarif(result: ScanResult) -> str:
    uri = _sarif_uri(result.target)
    rules: dict[str, dict] = {}
    results = []

    def location() -> list[dict]:
        # region is required by GitHub's SARIF ingestion; without it
        # results are dropped. The APK is a binary blob, so line 1
        # of the artifact is the honest anchor.
        return [{
            "physicalLocation": {
                "artifactLocation": {"uri": uri},
                "region": {"startLine": 1, "startColumn": 1},
            }
        }]

    for f in result.visible_findings:
        rules.setdefault(f.rule_id, {
            "id": f.rule_id,
            "name": _truncate(clean(f.title)),
            "shortDescription": {"text": _truncate(clean(f.title))},
            "fullDescription": {"text": clean(f.detail)},
            "help": {"text": clean(f.remediation or f.detail)},
            "defaultConfiguration": {"level": _LEVEL[f.severity]},
            "properties": {"severity": f.severity,
                           "tags": ["security", _platform_tag(result)]},
        })
        fingerprint = hashlib.sha256(
            f"{f.rule_id}|{uri}|{f.title}|{f.evidence}".encode()).hexdigest()
        results.append({
            "ruleId": f.rule_id,
            "level": _LEVEL[f.severity],
            "message": {"text": _truncate(f"{clean(f.title)}. {clean(f.detail)}", 1000)},
            "locations": location(),
            "partialFingerprints": {"apkhawk/v1": fingerprint},
            "properties": {"severity": f.severity,
                           "evidence": _truncate(clean(f.evidence), 1000)},
        })
    # --sdks inventory belongs in SARIF too: the Action's default
    # format is sarif, so leaving SDKs out made `sdks: true` a
    # silent no-op in exactly the advertised setup.
    for sdk in result.sdks:
        rule_id = f"SDK-{sdk['id']}"
        name = sdk["name_zh"] or sdk["name_en"]
        rules.setdefault(rule_id, {
            "id": rule_id,
            "name": _truncate(f"Bundled SDK: {name} ({sdk['name_en']})"),
            "shortDescription": {"text": _truncate(
                f"Bundled Chinese SDK: {name} ({sdk['name_en']})")},
            "fullDescription": {"text":
                f"{sdk['vendor']} · {sdk['category']} · confidence "
                f"{sdk['confidence']}. Fingerprint via "
                f"{result.sdk_source or 'cn-sdk-atlas'}; verify before "
                "compliance declarations."},
            "defaultConfiguration": {"level": "note"},
            "properties": {"severity": "info",
                           "tags": ["security", "android", "sdk-inventory"]},
        })
        results.append({
            "ruleId": rule_id,
            "level": "note",
            "message": {"text":
                f"Bundled SDK {name} ({sdk['name_en']}) by {sdk['vendor']}, "
                f"confidence {sdk['confidence']}. "
                f"Evidence: {', '.join(sdk['evidence'])}"
                + (f". Data types: {', '.join(sdk['data_types'])}"
                   if sdk["data_types"] else "")},
            "locations": location(),
            "partialFingerprints": {"apkhawk/v1": hashlib.sha256(
                f"{rule_id}|{uri}".encode()).hexdigest()},
            "properties": {"severity": "info", "sdk": sdk},
        })
    # Endpoints are inventory, not findings: one note-level summary
    # result (with the list in properties) instead of an alert per
    # URL flooding the Security tab.
    if result.endpoints_requested:
        cleartext = sum(1 for e in result.endpoints if e["cleartext"])
        private = sum(1 for e in result.endpoints if e["private"])
        rules.setdefault("ENDPOINTS", {
            "id": "ENDPOINTS",
            "name": "Endpoint inventory",
            "shortDescription": {"text": "Endpoint inventory (--endpoints)"},
            "fullDescription": {"text":
                "URLs, hosts and IPs referenced in dex/assets/config "
                "strings. Inventory only; credential-shaped parts "
                "of URLs are redacted."},
            "defaultConfiguration": {"level": "note"},
            "properties": {"severity": "info",
                           "tags": ["security", "android",
                                    "endpoint-inventory"]},
        })
        results.append({
            "ruleId": "ENDPOINTS",
            "level": "note",
            "message": {"text":
                f"{len(result.endpoints)} endpoint(s) referenced "
                f"({cleartext} cleartext, {private} private/internal)"
                + ("; inventory truncated" if result.endpoints_truncated
                   else "") + "."},
            "locations": location(),
            "partialFingerprints": {"apkhawk/v1": hashlib.sha256(
                f"ENDPOINTS|{uri}".encode()).hexdigest()},
            "properties": {"severity": "info",
                           "endpoints": result.endpoints,
                           "endpoints_truncated":
                               result.endpoints_truncated},
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "APKHawk",
                "version": __version__,
                "semanticVersion": __version__,
                "informationUri": "https://github.com/nocoe-ohayo/apkhawk",
                "rules": list(rules.values()),
            }},
            "results": results,
        }],
    }
    return json.dumps(scrub_obj(sarif), indent=2, ensure_ascii=False)


def _endpoint_flags(endpoint: dict) -> str:
    flags = []
    if endpoint["cleartext"]:
        flags.append("cleartext")
    if endpoint["private"]:
        flags.append("private")
    if endpoint["kind"] != "url":
        flags.append(endpoint["kind"])
    return f" [{', '.join(flags)}]" if flags else ""


def _endpoint_lines_text(result: ScanResult) -> list[str]:
    if not result.endpoints_requested:
        return []
    lines = ["", f"Endpoints ({len(result.endpoints)}):"]
    if not result.endpoints:
        lines.append("  (none found in dex/assets/config strings)")
    for endpoint in result.endpoints:
        lines.append(
            f"  - {clean(endpoint['endpoint'])}{_endpoint_flags(endpoint)}"
            f"  ({clean(', '.join(endpoint['sources']))})")
    if result.endpoints_truncated:
        lines.append("  (inventory capped; later endpoints not listed)")
    return lines


def _endpoint_lines_markdown(result: ScanResult) -> list[str]:
    if not result.endpoints_requested:
        return []
    lines = ["", f"## Endpoints ({len(result.endpoints)})", "",
             "| Endpoint | Host | Flags | Seen in |",
             "|---|---|---|---|"]
    for endpoint in result.endpoints:
        flags = _endpoint_flags(endpoint).strip(" []") or "—"
        lines.append(
            f"| {md_cell(endpoint['endpoint'])} "
            f"| {md_cell(endpoint['host'])} | {md_cell(flags)} "
            f"| {md_cell(', '.join(endpoint['sources']))} |")
    if not result.endpoints:
        lines.append("| — | — | none found | — |")
    if result.endpoints_truncated:
        lines.append("")
        lines.append("_Inventory capped; later endpoints not listed._")
    lines.append("")
    return lines


def _sdk_lines_text(result: ScanResult) -> list[str]:
    if not result.sdks:
        return []
    lines = ["", f"Bundled Chinese SDKs ({len(result.sdks)}, via "
                 f"{result.sdk_source or 'cn-sdk-atlas'}):"]
    for sdk in result.sdks:
        name = sdk["name_zh"] or sdk["name_en"]
        lines.append(
            f"  - {clean(name)} ({clean(sdk['name_en'])}) · {clean(sdk['vendor'])} · "
            f"{clean(sdk['category'])} · confidence {clean(sdk['confidence'])}")
        lines.append(f"      evidence: {clean(', '.join(sdk['evidence']))}")
        if sdk["data_types"]:
            lines.append(f"      data: {clean(', '.join(sdk['data_types']))}")
    lines.append("  Fingerprints: https://github.com/nocoe-ohayo/cn-sdk-atlas"
                 " — verify before compliance declarations.")
    return lines


def _sdk_lines_markdown(result: ScanResult) -> list[str]:
    if not result.sdks:
        return []
    lines = ["", f"## Bundled Chinese SDKs ({len(result.sdks)})", "",
             f"_Fingerprints via {result.sdk_source or 'cn-sdk-atlas'} "
             "([cn-sdk-atlas](https://github.com/nocoe-ohayo/cn-sdk-atlas)); "
             "verify before compliance declarations._", "",
             "| SDK | Vendor | Category | Confidence | Evidence | Data types |",
             "|---|---|---|---|---|---|"]
    for sdk in result.sdks:
        name = md_cell(f"{sdk['name_zh']} ({sdk['name_en']})")
        lines.append(
            f"| {name} | {md_cell(sdk['vendor'])} | {md_cell(sdk['category'])} | "
            f"{md_cell(sdk['confidence'])} | {md_cell(', '.join(sdk['evidence']))} | "
            f"{md_cell(', '.join(sdk['data_types']))} |")
    lines.append("")
    return lines


# Chip backgrounds (white text on top) — all >= 4.5:1 against #fff.
# Severity *text* colors live in the CSS below, split light/dark,
# because one inline color can't pass contrast on both backgrounds.
_SEV_COLOR = {
    "critical": "#991b1b", "high": "#c2410c", "medium": "#b45309",
    "low": "#4d7c0f", "info": "#475569",
}


def to_html(result: ScanResult) -> str:
    """Standalone HTML report: inline CSS, no scripts, no external
    resources — safe to attach to an issue or open from disk. Every
    interpolated value is escaped; findings come from an untrusted APK,
    so package names and evidence are attacker-controlled strings."""
    import html as _html

    # _scrub_text, not just redaction: bidi overrides and control
    # chars in a component name render reversed/invisible in the
    # browser too, same trojan-source trick as in text reports.
    esc = lambda v: _html.escape(  # noqa: E731
        _scrub_text(str(v)), quote=True)
    m = result.manifest
    counts = result.counts()
    title = esc(m.package or result.target)

    chips = "".join(
        f'<span class="chip" style="background:{_SEV_COLOR[s]}">'
        f"{s} {counts[s]}</span>"
        for s in reversed(SEVERITIES))

    if result.visible_findings:
        rows = "".join(
            "<tr>"
            f'<td><span class="sev sev-{esc(f.severity)}">'
            f"{esc(f.severity)}</span></td>"
            f"<td><code>{esc(f.rule_id)}</code></td>"
            f"<td><strong>{esc(f.title)}</strong><br>{esc(f.detail)}"
            + (f'<br><span class="ev">evidence: {esc(f.evidence)}</span>'
               if f.evidence else "")
            + (f'<br><span class="fix">fix: {esc(f.remediation)}</span>'
               if f.remediation else "")
            + "</td></tr>"
            for f in result.visible_findings)
        findings_html = (
            "<table><thead><tr><th>Severity</th><th>Rule</th>"
            f"<th>Finding</th></tr></thead><tbody>{rows}</tbody></table>")
    else:
        findings_html = ("<p>No findings. Either it's clean, or it's "
                         "very good at hiding.</p>")

    hidden_html = ""
    if result.hidden_count:
        hidden_html = (
            f"<p class=\"note\">{result.hidden_count} finding(s) below "
            f"--min-severity {esc(result.display_floor)} hidden; "
            "score/counts above still include them.</p>")

    endpoint_html = ""
    if result.endpoints_requested:
        endpoint_rows = "".join(
            "<tr>"
            f"<td><code>{esc(e['endpoint'])}</code></td>"
            f"<td>{esc(e['host'])}</td>"
            f"<td>{esc(_endpoint_flags(e).strip(' []') or '—')}</td>"
            f"<td>{esc(', '.join(e['sources']))}</td></tr>"
            for e in result.endpoints)
        endpoint_html = (
            f"<h2>Endpoints ({len(result.endpoints)})</h2>"
            "<p class=\"note\">URLs, hosts and IPs referenced in "
            "dex/assets/config strings. Inventory only — it does not "
            "affect the score. Credential-shaped parts of URLs are "
            "redacted.</p>"
            + ("<table><thead><tr><th>Endpoint</th><th>Host</th>"
               "<th>Flags</th><th>Seen in</th></tr></thead>"
               f"<tbody>{endpoint_rows}</tbody></table>"
               if endpoint_rows else
               "<p>No endpoints found in dex/assets/config strings.</p>")
            + ("<p class=\"note\">Inventory capped; later endpoints "
               "not listed.</p>" if result.endpoints_truncated else ""))

    sdk_html = ""
    if result.sdks:
        sdk_rows = "".join(
            "<tr>"
            f"<td>{esc(sdk['name_zh'])} ({esc(sdk['name_en'])})</td>"
            f"<td>{esc(sdk['vendor'])}</td><td>{esc(sdk['category'])}</td>"
            f"<td>{esc(sdk['confidence'])}</td>"
            f"<td>{esc(', '.join(sdk['evidence']))}</td>"
            f"<td>{esc(', '.join(sdk['data_types']))}</td></tr>"
            for sdk in result.sdks)
        sdk_html = (
            f"<h2>Bundled Chinese SDKs ({len(result.sdks)})</h2>"
            f"<p class=\"note\">Fingerprints via "
            f"{esc(result.sdk_source or 'cn-sdk-atlas')} "
            "(<a href=\"https://github.com/nocoe-ohayo/cn-sdk-atlas\">"
            "cn-sdk-atlas</a>); verify before compliance declarations.</p>"
            "<table><thead><tr><th>SDK</th><th>Vendor</th><th>Category</th>"
            "<th>Confidence</th><th>Evidence</th><th>Data types</th></tr>"
            f"</thead><tbody>{sdk_rows}</tbody></table>")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>APKHawk report — {title}</title>
<style>
body{{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;margin:2rem auto;max-width:960px;padding:0 1rem;color:#0f172a;background:#fff}}
h1{{font-size:1.4rem}} h2{{font-size:1.1rem;margin-top:2rem}}
.score{{font-size:2.2rem;font-weight:700}}
.chip{{color:#fff;border-radius:999px;padding:.15rem .6rem;margin-right:.35rem;font-size:.8rem}}
table{{border-collapse:collapse;width:100%;margin-top:1rem}}
th,td{{border:1px solid #e2e8f0;padding:.5rem .6rem;text-align:left;vertical-align:top;font-size:.9rem}}
th{{background:#f8fafc}} .sev{{font-weight:700;text-transform:uppercase}}
.sev-critical{{color:#991b1b}} .sev-high{{color:#c2410c}} .sev-medium{{color:#b45309}}
.sev-low{{color:#4d7c0f}} .sev-info{{color:#475569}}
.ev{{color:#475569}} .fix{{color:#166534}} .note{{color:#64748b;font-size:.85rem}}
a{{color:#1d4ed8}}
code{{background:#f1f5f9;padding:.05rem .3rem;border-radius:.25rem}}
@media (prefers-color-scheme:dark){{body{{background:#0f172a;color:#e2e8f0}}th{{background:#1e293b}}th,td{{border-color:#334155}}code{{background:#1e293b}}.ev{{color:#94a3b8}}.note{{color:#94a3b8}}.fix{{color:#86efac}}a{{color:#93c5fd}}.sev-critical{{color:#fca5a5}}.sev-high{{color:#fdba74}}.sev-medium{{color:#fcd34d}}.sev-low{{color:#bef264}}.sev-info{{color:#cbd5e1}}}}
</style>
</head>
<body>
<h1>APKHawk report — {title}</h1>
<p><span class="score">{result.score}/100</span> ({esc(result.grade)})</p>
<p>{chips}</p>
<ul>
<li>Target: <code>{esc(result.target)}</code></li>
<li>Version: {esc(m.version_name or '?')} ({esc(m.version_code or '?')})</li>
<li>SDK: {esc(_sdk_line(result))}</li>
<li>Permissions: {len(m.permissions)} · Components: {len(m.components)}</li>
</ul>
<h2>Findings</h2>
{findings_html}
{hidden_html}
{endpoint_html}
{sdk_html}
<p class="note">Generated by <a href="https://github.com/nocoe-ohayo/apkhawk">APKHawk</a> — a first pass, not an audit.</p>
</body>
</html>
"""


# ---- GitHub Actions workflow commands -------------------------------
# `::error title=...::message` lines become annotations on the
# run. No file=/line= property: an APK is a binary blob, there is
# no honest source line to point at, and a fake one sends people
# hunting through the wrong file. SARIF is the format for the
# Security tab; this one is for plain CI logs.
_GITHUB_LEVEL = {"critical": "error", "high": "error",
                 "medium": "warning", "low": "notice",
                 "info": "notice"}
_GITHUB_CAP = 50


def _gh_data(text) -> str:
    """Escape a workflow-command message. clean() first (ANSI,
    bidi, secrets, newlines flattened), then % so a finding
    title carrying %0A can't forge a second command line."""
    return clean(text).replace("%", "%25")


def _gh_property(text) -> str:
    """Property values (title=) also escape : and , which are
    the property separators."""
    return (_gh_data(text).replace(":", "%3A")
            .replace(",", "%2C"))


def to_github(result: ScanResult) -> str:
    counts = result.counts()
    summary = (
        f"score {result.score}/100 ({result.grade}) "
        + " ".join(f"{s}={counts[s]}"
                   for s in reversed(SEVERITIES))
        + f" package={result.manifest.package or '(unknown)'}")
    if result.suppressed:
        summary += (f" baseline_suppressed="
                    f"{len(result.suppressed)}")
    if result.rule_only or result.rule_exclude:
        summary += (f" rule_filtered_out="
                    f"{result.rule_filtered_out} "
                    f"only={','.join(result.rule_only) or '-'} "
                    f"exclude={','.join(result.rule_exclude) or '-'}")
    if result.hidden_count:
        summary += (f" hidden_below_{result.display_floor}="
                    f"{result.hidden_count}")
    visible = result.visible_findings
    if len(visible) > _GITHUB_CAP:
        summary += (f" annotations_capped={_GITHUB_CAP}"
                    f"/{len(visible)}")
    lines = [f"::notice title=apkhawk::{_gh_data(summary)}"]
    for f in visible[:_GITHUB_CAP]:
        title = _gh_property(f"{f.rule_id} {f.title}")
        message = _gh_data(
            f"[{f.severity}] {f.detail}"
            + (f" evidence: {f.evidence}" if f.evidence else "")
            + (f" fix: {f.remediation}" if f.remediation else ""))
        lines.append(
            f"::{_GITHUB_LEVEL[f.severity]} title={title}::{message}")
    if not visible:
        lines.append("::notice title=apkhawk::no findings"
                     + (" at or above --min-severity "
                        + result.display_floor
                        if result.hidden_count else ""))
    return "\n".join(lines) + "\n"
