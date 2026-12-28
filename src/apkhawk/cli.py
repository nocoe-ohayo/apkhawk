from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from .axml import AxmlError
from .diff import (apply_baseline, baseline_document, diff_results,
                   diff_to_json, diff_to_markdown, diff_to_text,
                   load_baseline_doc)
from .dynamic import (correlate_logcat, frida_script, logcat_to_text,
                      select_hooks)
from .models import SEVERITIES, SEVERITY_RANK
from .report import (to_github, to_html, to_json, to_markdown,
                     to_sarif, to_text)
from .scanner import scan_path

_FORMATTERS = {
    "text": to_text,
    "json": to_json,
    "markdown": to_markdown,
    "sarif": to_sarif,
    "html": to_html,
    "github": to_github,
}

_DIFF_FORMATTERS = {
    "text": diff_to_text,
    "json": diff_to_json,
    "markdown": diff_to_markdown,
}

# Malformed input must exit 2 (scan error), never traceback with
# exit 1 — CI reads 1 as "--fail-on tripped".
_SCAN_ERRORS = (FileNotFoundError, ValueError, AxmlError, OSError,
                RuntimeError, EOFError, NotImplementedError, RecursionError)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="apkhawk",
        description="Static security scan for Android APKs, iOS IPAs "
                    "and manifests. No decompiler, no Java, no network — "
                    "just the manifest/Info.plist, the signing bits, and "
                    "a suspicious eye. "
                    "Subcommands: `apkhawk diff OLD NEW` compares two builds, "
                    "`apkhawk frida APP.apk` writes a Frida hook script for "
                    "the dangerous APIs the scan found, "
                    "`apkhawk logcat APP.apk CAPTURE.log` maps a logcat "
                    "capture back to findings.",
    )
    parser.add_argument("target", help="path to an .apk / .ipa (or a plain/binary AndroidManifest.xml)")
    # type=str.lower everywhere a choice is taken: `--format SARIF`
    # and `--fail-on High` used to die (or, via the Action's boolean
    # inputs, silently do nothing) over capitalization.
    parser.add_argument("-f", "--format", type=str.lower,
                        choices=sorted(_FORMATTERS), default="text",
                        help="report format (default: text)")
    parser.add_argument("-o", "--output", help="write the report to this file instead of stdout")
    parser.add_argument("--fail-on", type=str.lower, choices=SEVERITIES,
                        metavar="SEVERITY",
                        help="exit 1 if any finding is at least this severe "
                             "(info|low|medium|high|critical)")
    parser.add_argument("--min-severity", type=str.lower, choices=SEVERITIES,
                        default="info",
                        help="hide findings below this severity in the report "
                             "(display only: score and --fail-on still count everything)")
    parser.add_argument("--only-rule", action="append", default=[],
                        metavar="AH001[,AH090]",
                        help="only keep findings for these rule ids "
                             "(repeatable, comma-separated). Score "
                             "and --fail-on then cover only the "
                             "kept rules; the report says how many "
                             "were filtered out")
    parser.add_argument("--exclude-rule", action="append",
                        default=[], metavar="AH001[,AH090]",
                        help="drop findings for these rule ids "
                             "(repeatable, comma-separated; wins "
                             "over --only-rule). Same score/"
                             "--fail-on semantics as --only-rule")
    parser.add_argument("--no-secrets", action="store_true",
                        help="skip the bundled-credential scan")
    parser.add_argument("--no-dex", action="store_true",
                        help="skip the dex API-reference scan "
                             "(AH090-AH096, Android only)")
    parser.add_argument("--sdks", action="store_true",
                        help="also fingerprint bundled Chinese SDKs "
                             "(Android only; cn-sdk-atlas data; uses an installed "
                             "cn-sdk-atlas if present, else the embedded "
                             "snapshot)")
    parser.add_argument("--endpoints", action="store_true",
                        help="also list the endpoint inventory: URLs, "
                             "hosts and IPs referenced in dex/assets/"
                             "config (credentials in URLs are redacted; "
                             "inventory only, does not affect the score)")
    parser.add_argument("--baseline", metavar="FILE",
                        help="suppress findings recorded in this baseline "
                             "file (or a previous --format json report); "
                             "score and --fail-on then only count new findings")
    parser.add_argument("--write-baseline", metavar="FILE",
                        help="write current findings as a baseline file "
                             "for later --baseline runs")
    parser.add_argument("--version", action="version", version=f"apkhawk {__version__}")
    return parser


def build_diff_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="apkhawk diff",
        description="Compare two APKs/IPAs/manifests: permissions, components, "
                    "bundled SDKs, signing, score and new findings.",
    )
    parser.add_argument("old", help="path to the old .apk / .ipa / manifest")
    parser.add_argument("new", help="path to the new .apk / .ipa / manifest")
    parser.add_argument("-f", "--format", type=str.lower,
                        choices=sorted(_DIFF_FORMATTERS), default="text",
                        help="report format (default: text)")
    parser.add_argument("-o", "--output", help="write the report to this file instead of stdout")
    parser.add_argument("--fail-on-new", type=str.lower, choices=SEVERITIES,
                        metavar="SEVERITY",
                        help="exit 1 if the new build introduces a finding "
                             "at least this severe")
    parser.add_argument("--no-secrets", action="store_true",
                        help="skip the bundled-credential scan")
    parser.add_argument("--no-dex", action="store_true",
                        help="skip the dex API-reference scan "
                             "(AH090-AH096, Android only)")
    parser.add_argument("--no-sdks", action="store_true",
                        help="skip Chinese SDK fingerprinting (on by default for diff)")
    return parser


def build_frida_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="apkhawk frida",
        description="Write a Frida hook script for the dangerous APIs "
                    "the static scan actually found in this APK. "
                    "Observe-only hooks, argument summaries redacted "
                    "by default. You run it on your own device; "
                    "apkhawk never talks to one. Android only.",
    )
    parser.add_argument("target", help="path to an .apk (or manifest)")
    parser.add_argument("-o", "--output",
                        help="write the script to this file instead of stdout")
    parser.add_argument("--all", action="store_true",
                        help="hook the whole catalog, not just APIs "
                             "named in findings (noisy, your call)")
    parser.add_argument("--rule", action="append", default=[],
                        metavar="AH090",
                        help="only hooks for this rule id (repeatable)")
    parser.add_argument("--min-severity", type=str.lower,
                        choices=SEVERITIES, default="info",
                        help="ignore findings below this severity")
    parser.add_argument("--stack", action="store_true",
                        help="log a Java call stack on every hook "
                             "hit (noisy, but says which call "
                             "site it was)")
    parser.add_argument("--full-args", action="store_true",
                        help="log full argument/return strings instead "
                             "of length+head summaries (your own app, "
                             "your own log)")
    return parser


def build_logcat_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="apkhawk logcat",
        description="Correlate a logcat capture with this APK's "
                    "static findings: observed / runtime-only / "
                    "static-only. Capture per-app "
                    "(adb logcat --pid=...) or runtime-only may "
                    "be some other process. Android only.",
    )
    parser.add_argument("target", help="path to an .apk (or manifest)")
    parser.add_argument("capture",
                        help="logcat capture file, or - for stdin")
    parser.add_argument("-f", "--format", type=str.lower,
                        choices=("text", "json"), default="text",
                        help="report format (default: text)")
    parser.add_argument("--pid", metavar="PID",
                        help="only count capture lines from this "
                             "pid (lines with no pid are filtered "
                             "out too, and counted as such)")
    parser.add_argument("-o", "--output",
                        help="write the report to this file instead of stdout")
    return parser


def _same_file(a: str | None, b: str | None) -> bool:
    """True if two paths name the same file — via symlink, hardlink,
    or just spelling (./app.apk vs app.apk)."""
    if not a or not b:
        return False
    pa, pb = Path(a), Path(b)
    try:
        if pa.exists() and pb.exists():
            return os.path.samefile(pa, pb)
    except OSError:
        pass
    return pa.resolve() == pb.resolve()


def _refuse_overwrite(output: str | None, inputs: list[str],
                      what: str = "report") -> bool:
    """-o pointing at the input APK used to truncate the very file
    being scanned (the scan finished first, so it 'worked' — and the
    APK was gone). Refuse before anything is read or written."""
    for target in inputs:
        if _same_file(output, target):
            print(f"apkhawk: refusing to write {what} over input file "
                  f"{target}; choose a different output path",
                  file=sys.stderr)
            return True
    return False


def _emit(report: str, output: str | None) -> int | None:
    """Write report; return an exit code on failure, None on success."""
    try:
        if output:
            with open(output, "w", encoding="utf-8") as fh:
                fh.write(report if report.endswith("\n") else report + "\n")
        else:
            print(report, end="" if report.endswith("\n") else "\n")
    except BrokenPipeError:
        return 0
    except OSError as exc:
        print(f"apkhawk: cannot write report: {exc}", file=sys.stderr)
        return 2
    return None


def _parse_rule_list(values: list[str]) -> list[str] | None:
    """--only-rule AH001,ah090 --only-rule AH200 -> sorted ids.
    None on a malformed id: a typo'd rule in CI must fail loud
    (exit 2), not quietly gate on nothing."""
    out: list[str] = []
    for value in values:
        for part in value.split(","):
            rule = part.strip().upper()
            if not rule:
                continue
            if len(rule) != 5 or not rule.startswith("AH") \
                    or not rule[2:].isdigit():
                return None
            if rule not in out:
                out.append(rule)
    return sorted(out)


def _scan_main(argv: list[str]) -> int:
    args = build_parser().parse_args(argv)
    only_rules = _parse_rule_list(args.only_rule)
    exclude_rules = _parse_rule_list(args.exclude_rule)
    if only_rules is None or exclude_rules is None:
        print("apkhawk: rule ids look like AH001 "
              "(--only-rule/--exclude-rule)", file=sys.stderr)
        return 2
    if _refuse_overwrite(args.output, [args.target]):
        return 2
    if _refuse_overwrite(args.write_baseline, [args.target],
                         what="baseline"):
        return 2
    # --baseline X --write-baseline X used to write today's findings
    # into X first and then read X back as the baseline, i.e. every
    # finding suppressed itself and --fail-on went quiet. Nope.
    if _same_file(args.baseline, args.write_baseline):
        print("apkhawk: --baseline and --write-baseline point at the "
              "same file; that would just suppress itself, pick two "
              "different files", file=sys.stderr)
        return 2
    if _same_file(args.output, args.write_baseline) or \
            _same_file(args.output, args.baseline):
        print("apkhawk: -o would clobber the baseline file; "
              "use a different output path", file=sys.stderr)
        return 2
    try:
        result = scan_path(args.target, scan_secrets=not args.no_secrets,
                           include_sdks=args.sdks,
                           include_endpoints=args.endpoints,
                           scan_dex=not args.no_dex)
        if only_rules or exclude_rules:
            before = len(result.findings)
            result.findings = [
                f for f in result.findings
                if (not only_rules or f.rule_id in only_rules)
                and f.rule_id not in exclude_rules]
            result.rule_only = only_rules
            result.rule_exclude = exclude_rules
            result.rule_filtered_out = before - len(result.findings)
            if only_rules and before and not result.findings:
                # All filtered out is either a clean subset or a
                # typo'd id. Either way it must not look like a
                # clean scan with no explanation.
                print("apkhawk: warning: --only-rule "
                      + ",".join(only_rules)
                      + f" kept 0 of {before} findings; check "
                      "the rule ids", file=sys.stderr)
        # read the old baseline before writing anything, just in case
        known = None
        if args.baseline:
            with open(args.baseline, encoding="utf-8") as fh:
                known, baseline_package = load_baseline_doc(fh.read())
            if baseline_package and result.manifest.package \
                    and baseline_package != result.manifest.package:
                # Not a hard error (package renames happen), but a
                # baseline recorded for another app suppressing this
                # one's findings should never be silent.
                print(f"apkhawk: warning: baseline was recorded for "
                      f"{baseline_package}, this APK is "
                      f"{result.manifest.package}; suppressing anyway",
                      file=sys.stderr)
        if args.write_baseline:
            with open(args.write_baseline, "w", encoding="utf-8") as fh:
                json.dump(baseline_document(result), fh, indent=2,
                          ensure_ascii=False)
                fh.write("\n")
        if known is not None:
            apply_baseline(result, known)
    except _SCAN_ERRORS as exc:
        print(f"apkhawk: {exc}", file=sys.stderr)
        return 2

    result.display_floor = args.min_severity
    failure = _emit(_FORMATTERS[args.format](result), args.output)
    if failure is not None:
        return failure

    if args.fail_on:
        threshold = SEVERITY_RANK[args.fail_on]
        if any(SEVERITY_RANK[f.severity] >= threshold for f in result.findings):
            return 1
    return 0


def _diff_main(argv: list[str]) -> int:
    args = build_diff_parser().parse_args(argv)
    if _refuse_overwrite(args.output, [args.old, args.new]):
        return 2
    try:
        old = scan_path(args.old, scan_secrets=not args.no_secrets,
                        include_sdks=not args.no_sdks,
                        scan_dex=not args.no_dex)
        new = scan_path(args.new, scan_secrets=not args.no_secrets,
                        include_sdks=not args.no_sdks,
                        scan_dex=not args.no_dex)
    except _SCAN_ERRORS as exc:
        print(f"apkhawk: {exc}", file=sys.stderr)
        return 2
    diff = diff_results(old, new)
    failure = _emit(_DIFF_FORMATTERS[args.format](diff), args.output)
    if failure is not None:
        return failure
    if args.fail_on_new:
        threshold = SEVERITY_RANK[args.fail_on_new]
        if any(SEVERITY_RANK[f["severity"]] >= threshold
               for f in diff["findings"]["added"]):
            return 1
    return 0


def _frida_main(argv: list[str]) -> int:
    args = build_frida_parser().parse_args(argv)
    if _refuse_overwrite(args.output, [args.target], what="script"):
        return 2
    # Same typo rule as --only-rule: --rule AH09O used to select
    # zero hooks and exit 0 with a script that watches nothing.
    parsed_rules = _parse_rule_list(args.rule)
    if parsed_rules is None:
        print("apkhawk: rule ids look like AH001 (--rule)",
              file=sys.stderr)
        return 2
    rules = set(parsed_rules) or None
    try:
        result = scan_path(args.target)
    except _SCAN_ERRORS as exc:
        print(f"apkhawk: {exc}", file=sys.stderr)
        return 2
    if result.metadata.get("kind") == "ipa":
        print("apkhawk: frida hooks here are Android/Java only; "
              "that target is an ipa", file=sys.stderr)
        return 2
    targets, unhooked = select_hooks(
        result, include_all=args.all, rules=rules,
        min_severity=args.min_severity)
    script = frida_script(result, include_all=args.all, rules=rules,
                          min_severity=args.min_severity,
                          full_args=args.full_args,
                          show_stack=args.stack)
    failure = _emit(script, args.output)
    if failure is not None:
        return failure
    if not targets:
        print("apkhawk: no hookable API named in findings; script "
              "watches nothing (try --all for the whole catalog)",
              file=sys.stderr)
    elif unhooked:
        print(f"apkhawk: {len(targets)} hooks; no hook for "
              + ", ".join(unhooked), file=sys.stderr)
    return 0


def _logcat_main(argv: list[str]) -> int:
    args = build_logcat_parser().parse_args(argv)
    inputs = [args.target] + ([] if args.capture == "-"
                              else [args.capture])
    if _refuse_overwrite(args.output, inputs):
        return 2
    if args.pid is not None and not args.pid.isdigit():
        print(f"apkhawk: --pid wants a numeric pid, got "
              f"{args.pid!r}", file=sys.stderr)
        return 2
    try:
        result = scan_path(args.target)
        if result.metadata.get("kind") == "ipa":
            print("apkhawk: logcat correlation is Android only; "
                  "that target is an ipa", file=sys.stderr)
            return 2
        if args.capture == "-":
            report = correlate_logcat(result, sys.stdin,
                                      pid=args.pid)
        else:
            # errors="replace": a capture with binary junk in it
            # is still a capture, don't die on one bad byte.
            with open(args.capture, encoding="utf-8",
                      errors="replace") as fh:
                report = correlate_logcat(result, fh, pid=args.pid)
    except _SCAN_ERRORS as exc:
        print(f"apkhawk: {exc}", file=sys.stderr)
        return 2
    text = (json.dumps(report, indent=2, ensure_ascii=False)
            if args.format == "json" else logcat_to_text(report))
    failure = _emit(text, args.output)
    return failure if failure is not None else 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "diff":
        return _diff_main(argv[1:])
    if argv and argv[0] == "frida":
        return _frida_main(argv[1:])
    if argv and argv[0] == "logcat":
        return _logcat_main(argv[1:])
    if argv and argv[0] == "scan":
        argv = argv[1:]
    return _scan_main(argv)


if __name__ == "__main__":
    raise SystemExit(main())
