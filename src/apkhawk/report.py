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
