"""APK diff and baseline suppression.

Diff answers "what changed between these two builds?" — permissions,
exported components, bundled SDKs, signing, score, and which findings
are new. Baseline answers "we know, stop telling us": record today's
findings once, suppress exactly those (by fingerprint) in CI, and
only new findings trip --fail-on.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from typing import Any

from .models import Finding, ScanResult
from .report import clean, md_cell, scrub_obj


def fingerprint(finding: Finding) -> str:
    # severity is in here on purpose. without it a finding that went
    # low -> high between builds had the same fingerprint, so diff
    # showed nothing and --fail-on-new slept through the escalation
    # (same for baseline suppression, btw).
    # clean() the title/evidence: baseline files and JSON reports
    # store them scrubbed (secret shapes redacted, ANSI/bidi
    # stripped), and load_baseline_doc recomputes from those stored
    # fields. Hashing the raw strings meant a baseline could not
    # suppress its own finding whenever the title carried a
    # credential-shaped component name or a bidi mark.
    raw = (f"{finding.rule_id}|{finding.severity}|"
           f"{clean(finding.title)}|{clean(finding.evidence)}")
    return hashlib.sha256(" ".join(raw.split()).encode()).hexdigest()


def baseline_document(result: ScanResult) -> dict[str, Any]:
    # scrub_obj: titles can embed filenames/labels, see report.py
    return scrub_obj({
        "tool": "apkhawk-baseline",
        "version": 2,   # v2 fingerprints include severity
        "target": result.target,
        "package": result.manifest.package,
        "findings": [
            {**f.to_dict(), "fingerprint": fingerprint(f)}
            for f in result.findings
        ],
    })


def load_baseline(text: str) -> Counter:
    """Accept a baseline file or a plain `--format json` report.

    Returns a Counter of fingerprints: one recorded finding
    suppresses one occurrence. A set meant a baseline with a single
    "secret in a.txt" entry also suppressed the second, different
    secret that later landed in a.txt with the same redacted
    evidence, and duplicate components rode in free."""
    counter, _package = load_baseline_doc(text)
    return counter


def load_baseline_doc(text: str) -> tuple[Counter, str]:
    """(fingerprint counter, package the baseline was recorded for)."""
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"baseline is not valid JSON: {exc}") from exc
    entries = doc.get("findings") if isinstance(doc, dict) else None
    if not isinstance(entries, list):
        raise ValueError("baseline has no findings list")
    package = ""
    if isinstance(doc, dict):
        package = str(doc.get("package") or "")
        if not package and isinstance(doc.get("manifest"), dict):
            package = str(doc["manifest"].get("package") or "")
    out: Counter = Counter()
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        if entry.get("rule_id"):
            # Recompute from the fields, one count per entry. Old
            # (v1) baselines stored severity-less fingerprints;
            # recomputing keeps them working at the recorded
            # severity, and an escalation still won't match. The
            # stored fingerprint field is not trusted on top of the
            # fields: an entry whose fingerprint points at a
            # different finding used to suppress both.
            out[fingerprint(Finding(
                str(entry["rule_id"]), str(entry.get("severity", "info")),
                str(entry.get("title", "")), str(entry.get("detail", "")),
                str(entry.get("evidence", "")),
                str(entry.get("remediation", ""))))] += 1
        elif entry.get("fingerprint"):
            out[str(entry["fingerprint"])] += 1
    return out, package


def apply_baseline(result: ScanResult, fingerprints) -> int:
    # Counter input is consumed copy-wise; a plain set from an older
    # caller counts once per fingerprint.
    remaining = Counter(fingerprints)
    kept, suppressed = [], []
    for f in result.findings:
        key = fingerprint(f)
        if remaining.get(key, 0) > 0:
            remaining[key] -= 1
            suppressed.append(f)
        else:
            kept.append(f)
    result.findings = kept
    result.suppressed = suppressed
    return len(suppressed)


def _component_key(c) -> str:
    return f"{c.kind} {c.name}"


def _component_state(c) -> dict[str, Any]:
    return {
        "exported": c.exported_attr,
        "permission": c.permission,
        "actions": sorted(c.actions),
        "categories": sorted(c.categories),
        "data_schemes": sorted(c.data_schemes),
        # deep-link surface: losing autoVerify between builds is a
        # change worth seeing in the diff, not just in findings
        "intent_filters": sorted(
            ({"schemes": sorted(f["schemes"]),
              "hosts": sorted(f["hosts"]),
              "auto_verify": f["auto_verify"]}
             for f in c.intent_filters if f["schemes"]),
            key=lambda f: json.dumps(f, sort_keys=True)),
    }


def diff_results(old: ScanResult, new: ScanResult) -> dict[str, Any]:
    old_perms, new_perms = set(old.manifest.permissions), set(new.manifest.permissions)
    # Group, don't dict-by-key: duplicate component names (crafted
    # manifests, split declarations) used to overwrite each other,
    # so a second exported copy appearing/disappearing was
    # invisible in the diff.
    def grouped_comps(components):
        out: dict[str, list] = {}
        for c in components:
            out.setdefault(_component_key(c), []).append(
                _component_state(c))
        for states in out.values():
            states.sort(key=lambda s: json.dumps(s, sort_keys=True,
                                                 default=str))
        return out

    old_comps = grouped_comps(old.manifest.components)
    new_comps = grouped_comps(new.manifest.components)
    changed = []
    for key in sorted(old_comps.keys() & new_comps.keys()):
        before, after = old_comps[key], new_comps[key]
        if before != after:
            changed.append({
                "component": key,
                "before": before[0] if len(before) == 1 else before,
                "after": after[0] if len(after) == 1 else after,
            })
    old_sdks = {s["id"]: s for s in old.sdks}
    new_sdks = {s["id"]: s for s in new.sdks}
    # group, don't dict-by-fingerprint: two identical findings in the
    # new build vs one in the old is still a change worth showing
    def grouped(findings):
        out: dict[str, list] = {}
        for f in findings:
            out.setdefault(fingerprint(f), []).append(f)
        return out

    old_findings = grouped(old.findings)
    new_findings = grouped(new.findings)

    def excess(mine, theirs):
        out = []
        for key in sorted(mine):
            extra = len(mine[key]) - len(theirs.get(key, []))
            if extra > 0:
                out.extend(f.to_dict() for f in mine[key][:extra])
        return out
    old_signing = old.metadata.get("signing", {})
    new_signing = new.metadata.get("signing", {})
    return {
        "tool": "apkhawk-diff",
        "old": {"target": old.target, "package": old.manifest.package,
                "version_name": old.manifest.version_name,
                "version_code": old.manifest.version_code,
                "score": old.score, "grade": old.grade},
        "new": {"target": new.target, "package": new.manifest.package,
                "version_name": new.manifest.version_name,
                "version_code": new.manifest.version_code,
                "score": new.score, "grade": new.grade},
        "score_delta": new.score - old.score,
        "package_changed": old.manifest.package != new.manifest.package,
        "sdk_levels": {
            "min": [old.manifest.min_sdk, new.manifest.min_sdk],
            "target": [old.manifest.target_sdk, new.manifest.target_sdk],
        },
        "permissions": {
            "added": sorted(new_perms - old_perms),
            "removed": sorted(old_perms - new_perms),
        },
        "components": {
            "added": sorted(new_comps.keys() - old_comps.keys()),
            "removed": sorted(old_comps.keys() - new_comps.keys()),
            "changed": changed,
        },
        "sdks": {
            "added": [new_sdks[k] for k in sorted(new_sdks.keys() - old_sdks.keys())],
            "removed": [old_sdks[k] for k in sorted(old_sdks.keys() - new_sdks.keys())],
            "scanned": bool(old.sdks or new.sdks
                            or old.sdk_source or new.sdk_source),
        },
        "signing": {
            "before": old_signing,
            "after": new_signing,
            "changed": old_signing != new_signing,
        },
        "findings": {
            "added": excess(new_findings, old_findings),
            "removed": excess(old_findings, new_findings),
        },
    }


def _sdk_label(sdk: dict) -> str:
    return f"{sdk.get('name_zh') or sdk.get('name_en')} ({sdk.get('id')})"


def diff_to_text(diff: dict[str, Any]) -> str:
    lines = [
        f"APKHawk diff: {clean(diff['old']['target'])} -> {clean(diff['new']['target'])}",
        f"  package : {clean(diff['old']['package'])} -> {clean(diff['new']['package'])}"
        + ("  (CHANGED — different app?)" if diff["package_changed"] else ""),
        f"  version : {clean(diff['old']['version_name'])} ({clean(diff['old']['version_code'])})"
        f" -> {clean(diff['new']['version_name'])} ({clean(diff['new']['version_code'])})",
        f"  score   : {diff['old']['score']}/100 ({diff['old']['grade']})"
        f" -> {diff['new']['score']}/100 ({diff['new']['grade']})"
        f"  ({diff['score_delta']:+d})",
        "",
    ]

    def section(title: str, added, removed, fmt=clean):
        if not added and not removed:
            lines.append(f"{title}: no change")
            return
        lines.append(f"{title}:")
        lines.extend(f"  + {fmt(x)}" for x in added)
        lines.extend(f"  - {fmt(x)}" for x in removed)

    section("Permissions", diff["permissions"]["added"], diff["permissions"]["removed"])
    section("Components", diff["components"]["added"], diff["components"]["removed"])
    for change in diff["components"]["changed"]:
        lines.append(f"  ~ {clean(change['component'])}: "
                     f"{clean(change['before'])} -> {clean(change['after'])}")
    if diff["sdks"]["scanned"]:
        section("Bundled SDKs", diff["sdks"]["added"], diff["sdks"]["removed"],
                fmt=lambda s: clean(_sdk_label(s)))
    signing = diff["signing"]
    if signing["changed"]:
        lines.append(f"Signing: {clean(signing['before'])} -> {clean(signing['after'])}")
    else:
        lines.append("Signing: no change")
    section("Findings",
            [f"[{f['severity']}] {f['rule_id']} {f['title']}"
             for f in diff["findings"]["added"]],
            [f"[{f['severity']}] {f['rule_id']} {f['title']}"
             for f in diff["findings"]["removed"]])
    return "\n".join(lines) + "\n"


def diff_to_markdown(diff: dict[str, Any]) -> str:
    lines = [
        f"# APKHawk diff — `{clean(diff['new']['package']).replace('`', '')}`",
        "",
        f"**Score:** {diff['old']['score']}/100 ({diff['old']['grade']}) → "
        f"{diff['new']['score']}/100 ({diff['new']['grade']}) "
        f"({diff['score_delta']:+d})",
        "",
    ]

    def section(title: str, added, removed, fmt=md_cell):
        lines.append(f"## {title}")
        lines.append("")
        if not added and not removed:
            lines.append("_No change._")
        lines.extend(f"- ➕ {fmt(x)}" for x in added)
        lines.extend(f"- ➖ {fmt(x)}" for x in removed)
        lines.append("")

    section("Permissions", diff["permissions"]["added"], diff["permissions"]["removed"])
    section("Components", diff["components"]["added"], diff["components"]["removed"])
    for change in diff["components"]["changed"]:
        lines.append(f"- 🔄 {md_cell(change['component'])}: "
                     f"{md_cell(change['before'])} → {md_cell(change['after'])}")
    if diff["components"]["changed"]:
        lines.append("")
    if diff["sdks"]["scanned"]:
        section("Bundled SDKs", diff["sdks"]["added"], diff["sdks"]["removed"],
                fmt=lambda s: md_cell(_sdk_label(s)))
    lines.append("## Signing")
    lines.append("")
    lines.append("_No change._" if not diff["signing"]["changed"] else
                 f"{md_cell(diff['signing']['before'])} → "
                 f"{md_cell(diff['signing']['after'])}")
    lines.append("")
    section("Findings",
            [f"[{f['severity']}] {f['rule_id']} {f['title']}"
             for f in diff["findings"]["added"]],
            [f"[{f['severity']}] {f['rule_id']} {f['title']}"
             for f in diff["findings"]["removed"]])
    return "\n".join(lines)


def diff_to_json(diff: dict[str, Any]) -> str:
    return json.dumps(scrub_obj(diff), indent=2, ensure_ascii=False)
