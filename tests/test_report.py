"""Tests for reporters: masking, redaction, text and JSON output."""

import json

from secretscan.report import format_json, format_text, mask_secret, redact_line
from secretscan.scanner import Finding, ScanResult


def _finding(**overrides):
    base = {
        "path": "src/app.py",
        "line": 3,
        "column": 9,
        "rule_id": "aws-access-key",
        "rule_name": "AWS access key ID",
        "severity": "high",
        "matched_text": "AKIAIOSFODNN7EXAMPLE",
        "line_text": 'key = "AKIAIOSFODNN7EXAMPLE"',
    }
    base.update(overrides)
    return Finding(**base)


def test_mask_secret_shows_edges():
    assert mask_secret("AKIAIOSFODNN7EXAMPLE") == "AKIA…MPLE"


def test_mask_secret_fully_hides_short_values():
    assert mask_secret("hunter2") == "*******"
    assert mask_secret("abc") == "***"


def test_redact_line_replaces_secret_with_mask():
    line = 'key = "AKIAIOSFODNN7EXAMPLE"'
    assert redact_line(line, "AKIAIOSFODNN7EXAMPLE") == 'key = "AKIA…MPLE"'


def test_redact_line_returns_line_unchanged_when_absent():
    assert redact_line("clean line", "AKIAIOSFODNN7EXAMPLE") == "clean line"


def test_format_text_never_contains_raw_secret():
    result = ScanResult(findings=[_finding()], files_scanned=1)
    output = format_text(result)
    assert "AKIAIOSFODNN7EXAMPLE" not in output
    assert "AKIA…MPLE" in output
    assert "src/app.py:3:9" in output
    assert "[high] aws-access-key" in output


def test_format_text_summary_counts():
    result = ScanResult(
        findings=[
            _finding(),
            _finding(rule_id="jwt-token", severity="medium", matched_text="eyJabc", line_text="t = eyJabc"),
            _finding(rule_id="generic-high-entropy", severity="low", matched_text="xK9mQ2vL8pR4tY7wZ1aB3cD5eF6gH0jN", line_text="s = xK9mQ2vL8pR4tY7wZ1aB3cD5eF6gH0jN"),
        ],
        files_scanned=5,
        files_skipped=2,
    )
    output = format_text(result)
    assert "3 finding(s) in 5 file(s) (1 high, 1 medium, 1 low); 2 file(s) skipped." in output


def test_format_json_is_valid_and_masked():
    result = ScanResult(findings=[_finding()], files_scanned=1)
    payload = json.loads(format_json(result))
    assert payload["summary"] == {
        "total": 1,
        "high": 1,
        "medium": 0,
        "low": 0,
        "files_scanned": 1,
        "files_skipped": 0,
    }
    assert payload["findings"][0]["matched"] == "AKIA…MPLE"
    assert payload["findings"][0]["path"] == "src/app.py"
    assert payload["findings"][0]["line"] == 3


def test_format_text_sorts_high_first():
    low = _finding(rule_id="generic-high-entropy", severity="low", path="z.py", line=1)
    high = _finding(path="a.py", line=1)
    result = ScanResult(findings=[low, high], files_scanned=2)
    output = format_text(result)
    assert output.index("a.py:1:9") < output.index("z.py:1:9")
