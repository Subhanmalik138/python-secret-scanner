"""Reporters: turn findings into human- or machine-readable output.

A scanner that prints live secrets into CI logs would leak the very
thing it guards, so every reporter masks matched values: the first and
last few characters stay visible (enough to recognise which key it is)
and the middle becomes ``…``.
"""

from __future__ import annotations

import json

from .scanner import Finding, ScanResult

_SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}


def mask_secret(value: str) -> str:
    """Show the edges of a secret, hide the middle.

    Short values (a password under 8 chars, a short token) are fully
    masked — their edges carry no identifying information anyway.
    """
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:4]}…{value[-4:]}"


def redact_line(line: str, matched_text: str) -> str:
    """Replace the matched secret inside a source line with its mask."""
    idx = line.find(matched_text)
    if idx == -1:
        return line
    return line[:idx] + mask_secret(matched_text) + line[idx + len(matched_text):]


def format_text(result: ScanResult) -> str:
    """One finding per line, sorted by severity then location."""
    findings = sorted(
        result.findings,
        key=lambda f: (_SEVERITY_ORDER.get(f.severity, 3), f.path, f.line, f.column),
    )
    lines: list[str] = []
    for finding in findings:
        location = f"{finding.path}:{finding.line}:{finding.column}"
        lines.append(
            f"{location} [{finding.severity}] {finding.rule_id}: "
            f"{mask_secret(finding.matched_text)}"
        )
        lines.append(f"    {redact_line(finding.line_text, finding.matched_text).strip()}")
    high = sum(1 for f in findings if f.severity == "high")
    medium = sum(1 for f in findings if f.severity == "medium")
    low = sum(1 for f in findings if f.severity == "low")
    lines.append(
        f"\n{len(findings)} finding(s) in {result.files_scanned} file(s) "
        f"({high} high, {medium} medium, {low} low); "
        f"{result.files_skipped} file(s) skipped."
    )
    return "\n".join(lines)


def format_json(result: ScanResult) -> str:
    """Machine-readable report: findings plus a summary block."""
    findings = sorted(
        result.findings,
        key=lambda f: (_SEVERITY_ORDER.get(f.severity, 3), f.path, f.line, f.column),
    )
    payload = {
        "findings": [f.to_dict() for f in findings],
        "summary": {
            "total": len(findings),
            "high": sum(1 for f in findings if f.severity == "high"),
            "medium": sum(1 for f in findings if f.severity == "medium"),
            "low": sum(1 for f in findings if f.severity == "low"),
            "files_scanned": result.files_scanned,
            "files_skipped": result.files_skipped,
        },
    }
    return json.dumps(payload, indent=2)
