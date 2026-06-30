"""Command-line interface for IAM Pathfinder."""

from __future__ import annotations

import argparse
import sys
from typing import List, Optional

from . import __version__
from .engine import analyze
from .findings import Severity, sort_findings
from .loader import load_paths
from .report import render_json, render_sarif, render_text

_SEV_BY_NAME = {s.value: s for s in Severity}


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="iam-pathfinder",
        description=(
            "Static analyzer for AWS IAM policies. Flags wildcard permissions, "
            "over-permissive trust relationships, and known privilege-escalation paths "
            "so they can be remediated."
        ),
    )
    p.add_argument("paths", nargs="+", help="Policy JSON files or directories to scan.")
    p.add_argument(
        "-f",
        "--format",
        choices=["text", "json", "sarif"],
        default="text",
        help="Output format (default: text).",
    )
    p.add_argument(
        "-o",
        "--output",
        help="Write the report to this file instead of stdout.",
    )
    p.add_argument(
        "--no-paths",
        action="store_true",
        help="Disable multi-step cross-principal path analysis.",
    )
    p.add_argument(
        "--min-severity",
        choices=list(_SEV_BY_NAME),
        default="info",
        help="Only report findings at or above this severity (default: info).",
    )
    p.add_argument(
        "--fail-on",
        choices=list(_SEV_BY_NAME) + ["never"],
        default="high",
        help=(
            "Exit non-zero if any finding is at or above this severity. "
            "Use 'never' to always exit 0 (default: high)."
        ),
    )
    p.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI colors in text output.",
    )
    p.add_argument("--version", action="version", version=f"iam-pathfinder {__version__}")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = _build_parser().parse_args(argv)

    try:
        principals = load_paths(args.paths)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if not principals:
        print("error: no policy documents found in the given paths", file=sys.stderr)
        return 2

    findings = analyze(principals, include_paths=not args.no_paths)

    min_sev = _SEV_BY_NAME[args.min_severity]
    findings = [f for f in findings if f.severity.rank >= min_sev.rank]
    findings = sort_findings(findings)

    if args.format == "json":
        report = render_json(findings)
    elif args.format == "sarif":
        report = render_sarif(findings)
    else:
        color = sys.stdout.isatty() and not args.no_color
        report = render_text(findings, color=color)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(report + "\n")
        print(f"Wrote {len(findings)} finding(s) to {args.output}", file=sys.stderr)
    else:
        print(report)

    # Exit code policy for CI.
    if args.fail_on == "never":
        return 0
    threshold = _SEV_BY_NAME[args.fail_on]
    if any(f.severity.rank >= threshold.rank for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
