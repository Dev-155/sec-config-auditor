"""Command-line interface for SecConfig Auditor."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Sequence

from .models import SEVERITY_ORDER
from .reporters import format_json, format_markdown, format_sarif, format_text
from .scanner import scan_path


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secaudit",
        description="Static security & CIS Docker Benchmark auditor with SARIF 2.1.0 output.",
    )
    parser.add_argument("--path", "-p", default=".", help="File or directory path to scan.")
    parser.add_argument(
        "--format",
        "-f",
        choices=("text", "json", "markdown", "sarif"),
        default="text",
        help="Output report format.",
    )
    parser.add_argument("--output", "-o", help="Optional output file path.")
    parser.add_argument(
        "--fail-on",
        choices=("none", "low", "medium", "high", "critical"),
        default="none",
        help="Exit with code 1 if any finding meets or exceeds this severity threshold.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    report = scan_path(args.path)

    if args.format == "json":
        rendered = format_json(report)
    elif args.format == "markdown":
        rendered = format_markdown(report)
    elif args.format == "sarif":
        rendered = format_sarif(report)
    else:
        rendered = format_text(report)

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

    if args.fail_on != "none":
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER.get(f.severity, 99) <= threshold for f in report.findings):
            return 1

    return 0
