"""Command-line interface.

Exit codes (CI-friendly):
* ``0`` — no findings.
* ``1`` — one or more findings (a failed gate).
* ``2`` — usage error: bad arguments, missing path, bad allowlist.

Usage::

    secretscan scan src/ config/            # text report, exit 1 on findings
    secretscan scan . --json > report.json   # machine-readable report
    secretscan scan . --min-severity high   # only block on high findings
    secretscan scan . --allowlist .secretscan.json
    echo 'AKIAIOSFODNN7EXAMPLE' | secretscan scan -
    secretscan rules                         # list the built-in rules
"""

from __future__ import annotations

import argparse
import sys

from . import __version__
from .allowlist import load_allowlist
from .report import format_json, format_text
from .rules import BUILTIN_RULES
from .scanner import Scanner


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secretscan",
        description="Scan files and directories for leaked secrets.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Scan paths for secrets.")
    scan.add_argument(
        "paths",
        nargs="+",
        help="Files or directories to scan ('-' reads stdin).",
    )
    scan.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit a JSON report instead of text.",
    )
    scan.add_argument(
        "--min-severity",
        choices=["low", "medium", "high"],
        default="low",
        help="Only report findings at or above this severity (default: low).",
    )
    scan.add_argument(
        "--allowlist",
        metavar="FILE",
        default=None,
        help="JSON allowlist file (default: none; use .secretscan.json explicitly).",
    )
    scan.add_argument(
        "--max-file-size",
        type=int,
        default=5 * 1024 * 1024,
        metavar="BYTES",
        help="Skip files larger than this (default: 5242880).",
    )
    scan.add_argument(
        "--include-hidden",
        action="store_true",
        help="Also scan hidden files and directories (skipped by default).",
    )
    scan.add_argument(
        "--no-entropy",
        action="store_true",
        help="Disable the generic high-entropy-string check.",
    )

    sub.add_parser("rules", help="List the built-in detection rules.")
    return parser


def _cmd_scan(args: argparse.Namespace) -> int:
    try:
        allowlist = load_allowlist(args.allowlist)
    except ValueError as exc:
        print(f"secretscan: {exc}", file=sys.stderr)
        return 2

    scanner = Scanner(
        allowlist=allowlist,
        min_severity=args.min_severity,
        max_file_size=args.max_file_size,
        include_hidden=args.include_hidden,
        enable_entropy=not args.no_entropy,
    )

    if args.paths == ["-"]:
        text = sys.stdin.read()
        findings = scanner.scan_text(text)
        from .scanner import ScanResult

        result = ScanResult(findings=findings, files_scanned=1)
    else:
        try:
            result = scanner.scan_paths(args.paths)
        except FileNotFoundError as exc:
            print(f"secretscan: {exc}", file=sys.stderr)
            return 2

    print(format_json(result) if args.as_json else format_text(result))
    return 1 if result.has_findings else 0


def _cmd_rules() -> int:
    width = max(len(rule.id) for rule in BUILTIN_RULES)
    for rule in BUILTIN_RULES:
        print(f"{rule.id:<{width}}  [{rule.severity:<6}] {rule.description}")
    print(f"\n{len(BUILTIN_RULES)} built-in rules + generic high-entropy check.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        return _cmd_scan(args)
    if args.command == "rules":
        return _cmd_rules()
    parser.error(f"unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    sys.exit(main())
