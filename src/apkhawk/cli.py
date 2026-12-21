from __future__ import annotations

import argparse
import sys

from . import __version__
from .axml import AxmlError
from .models import SEVERITIES, SEVERITY_RANK
from .report import to_html, to_json, to_markdown, to_sarif, to_text
from .scanner import scan_path

_FORMATTERS = {
    "text": to_text,
    "json": to_json,
    "markdown": to_markdown,
    "sarif": to_sarif,
    "html": to_html,
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="apkhawk",
        description="Static security scan for Android APKs and manifests. "
                    "No decompiler, no Java, no network — just the manifest, "
                    "the signing block, and a suspicious eye.",
    )
    parser.add_argument("target", help="path to an .apk (or a plain/binary AndroidManifest.xml)")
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
    parser.add_argument("--no-secrets", action="store_true",
                        help="skip the bundled-credential scan")
    parser.add_argument("--sdks", action="store_true",
                        help="also fingerprint bundled Chinese SDKs "
                             "(cn-sdk-atlas data; uses an installed "
                             "cn-sdk-atlas if present, else the embedded "
                             "snapshot)")
    parser.add_argument("--version", action="version", version=f"apkhawk {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        result = scan_path(args.target, scan_secrets=not args.no_secrets,
                           include_sdks=args.sdks)
    except (FileNotFoundError, ValueError, AxmlError) as exc:
        print(f"apkhawk: {exc}", file=sys.stderr)
        return 2

    result.display_floor = args.min_severity

    report = _FORMATTERS[args.format](result)
    try:
        if args.output:
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(report if report.endswith("\n") else report + "\n")
        else:
            print(report, end="" if report.endswith("\n") else "\n")
    except OSError as exc:
        # Exit 2 (scan/IO error), not a traceback with exit 1 — CI
        # reads 1 as "--fail-on tripped" and would blame findings
        # for what is actually an unwritable output path.
        print(f"apkhawk: cannot write report: {exc}", file=sys.stderr)
        return 2

    if args.fail_on:
        threshold = SEVERITY_RANK[args.fail_on]
        if any(SEVERITY_RANK[f.severity] >= threshold for f in result.findings):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
