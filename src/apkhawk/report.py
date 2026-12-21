from __future__ import annotations

import json

from .models import SEVERITIES, ScanResult

_LEVEL = {"critical": "error", "high": "error", "medium": "warning",
          "low": "note", "info": "note"}


def to_json(result: ScanResult) -> str:
    return json.dumps(result.to_dict(), indent=2, ensure_ascii=False)


def to_text(result: ScanResult) -> str:
    m = result.manifest
    counts = result.counts()
    lines = [
        f"APKHawk scan: {result.target}",
        f"  package : {m.package or '(unknown)'}"
        f"  version {m.version_name or '?'} ({m.version_code or '?'})",
        f"  sdk     : min {m.min_sdk} / target {m.target_sdk}",
        f"  score   : {result.score}/100 ({result.grade})   "
        + "  ".join(f"{s}={counts[s]}" for s in reversed(SEVERITIES)),
        "",
    ]
    if not result.visible_findings:
        lines.append("No findings. Either it's clean, or it's very good at hiding.")
    for f in result.visible_findings:
        lines.append(f"[{f.severity.upper():8}] {f.rule_id} {f.title}")
        lines.append(f"           {f.detail}")
        if f.evidence:
            lines.append(f"           evidence: {f.evidence}")
        if f.remediation:
            lines.append(f"           fix: {f.remediation}")
        lines.append("")
    if result.hidden_count:
        lines.append(f"({result.hidden_count} finding(s) below "
                     f"--min-severity {result.display_floor} hidden; "
                     "score/counts above still include them)")
    lines.extend(_sdk_lines_text(result))
    return "\n".join(lines).rstrip() + "\n"


def to_markdown(result: ScanResult) -> str:
    m = result.manifest
    counts = result.counts()
    lines = [
        f"# APKHawk report — `{m.package or result.target}`",
        "",
        f"**Score:** {result.score}/100 ({result.grade}) · "
        + " · ".join(f"{s}: {counts[s]}" for s in reversed(SEVERITIES)),
        "",
        f"- Version: {m.version_name or '?'} ({m.version_code or '?'})",
        f"- SDK: min {m.min_sdk} / target {m.target_sdk}",
        f"- Permissions: {len(m.permissions)} · Components: {len(m.components)}",
        "",
        "| Severity | Rule | Finding | Evidence |",
        "|---|---|---|---|",
    ]
    for f in result.visible_findings:
        evidence = f.evidence.replace("|", "\\|")
        lines.append(f"| {f.severity} | {f.rule_id} | {f.title} | {evidence} |")
    if not result.visible_findings:
        lines.append("| — | — | No findings | — |")
    if result.hidden_count:
        lines.append("")
        lines.append(f"_{result.hidden_count} finding(s) below "
                     f"--min-severity {result.display_floor} hidden; "
                     "score/counts above still include them._")
    lines.extend(_sdk_lines_markdown(result))
    lines.append("")
    return "\n".join(lines)


def to_sarif(result: ScanResult) -> str:
    rules: dict[str, dict] = {}
    results = []
    for f in result.visible_findings:
        rules.setdefault(f.rule_id, {
            "id": f.rule_id,
            "name": f.title,
            "shortDescription": {"text": f.title},
            "fullDescription": {"text": f.detail},
            "help": {"text": f.remediation or f.detail},
            "properties": {"severity": f.severity, "tags": ["security", "android"]},
        })
        results.append({
            "ruleId": f.rule_id,
            "level": _LEVEL[f.severity],
            "message": {"text": f"{f.title}. {f.detail}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": result.target},
                }
            }],
            "properties": {"severity": f.severity, "evidence": f.evidence},
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "APKHawk",
                "informationUri": "https://github.com/nocoe-ohayo/apkhawk",
                "rules": list(rules.values()),
            }},
            "results": results,
        }],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False)


def _sdk_lines_text(result: ScanResult) -> list[str]:
    if not result.sdks:
        return []
    lines = ["", f"Bundled Chinese SDKs ({len(result.sdks)}, via "
                 f"{result.sdk_source or 'cn-sdk-atlas'}):"]
    for sdk in result.sdks:
        name = sdk["name_zh"] or sdk["name_en"]
        lines.append(
            f"  - {name} ({sdk['name_en']}) · {sdk['vendor']} · "
            f"{sdk['category']} · confidence {sdk['confidence']}")
        lines.append(f"      evidence: {', '.join(sdk['evidence'])}")
        if sdk["data_types"]:
            lines.append(f"      data: {', '.join(sdk['data_types'])}")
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
        name = f"{sdk['name_zh']} ({sdk['name_en']})".replace("|", "\\|")
        lines.append(
            f"| {name} | {sdk['vendor']} | {sdk['category']} | "
            f"{sdk['confidence']} | {', '.join(sdk['evidence'])} | "
            f"{', '.join(sdk['data_types'])} |")
    lines.append("")
    return lines


_SEV_COLOR = {
    "critical": "#b91c1c", "high": "#ea580c", "medium": "#d97706",
    "low": "#65a30d", "info": "#64748b",
}


def to_html(result: ScanResult) -> str:
    """Standalone HTML report: inline CSS, no scripts, no external
    resources — safe to attach to an issue or open from disk. Every
    interpolated value is escaped; findings come from an untrusted APK,
    so package names and evidence are attacker-controlled strings."""
    import html as _html

    esc = lambda v: _html.escape(str(v), quote=True)  # noqa: E731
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
            f'<td><span class="sev" style="color:{_SEV_COLOR[f.severity]}">'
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
.ev{{color:#475569}} .fix{{color:#166534}} .note{{color:#64748b;font-size:.85rem}}
code{{background:#f1f5f9;padding:.05rem .3rem;border-radius:.25rem}}
@media (prefers-color-scheme:dark){{body{{background:#0f172a;color:#e2e8f0}}th{{background:#1e293b}}th,td{{border-color:#334155}}code{{background:#1e293b}}.ev{{color:#94a3b8}}}}
</style>
</head>
<body>
<h1>APKHawk report — {title}</h1>
<p><span class="score">{result.score}/100</span> ({esc(result.grade)})</p>
<p>{chips}</p>
<ul>
<li>Target: <code>{esc(result.target)}</code></li>
<li>Version: {esc(m.version_name or '?')} ({esc(m.version_code or '?')})</li>
<li>SDK: min {esc(m.min_sdk)} / target {esc(m.target_sdk)}</li>
<li>Permissions: {len(m.permissions)} · Components: {len(m.components)}</li>
</ul>
<h2>Findings</h2>
{findings_html}
{hidden_html}
{sdk_html}
<p class="note">Generated by <a href="https://github.com/nocoe-ohayo/apkhawk">APKHawk</a> — a first pass, not an audit.</p>
</body>
</html>
"""
