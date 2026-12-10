"""Tests for the scanning engine."""

from pathlib import Path

import pytest

from secretscan.allowlist import Allowlist
from secretscan.scanner import Scanner


@pytest.fixture()
def scanner():
    return Scanner()


def test_scan_text_finds_aws_key(scanner):
    findings = scanner.scan_text("aws_key = AKIAIOSFODNN7EXAMPLE\n")
    assert len(findings) == 1
    assert findings[0].rule_id == "aws-access-key"
    assert findings[0].line == 1
    assert findings[0].severity == "high"


def test_scan_text_reports_line_and_column(scanner):
    findings = scanner.scan_text("first line\nsecond AKIAIOSFODNN7EXAMPLE here\n")
    assert findings[0].line == 2
    assert findings[0].column == 8  # "second " is 7 chars


def test_scan_text_finds_private_key_header(scanner):
    findings = scanner.scan_text("-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n")
    assert [f.rule_id for f in findings] == ["private-key"]


def test_clean_text_has_no_findings(scanner):
    findings = scanner.scan_text("def hello():\n    return 'world'\n")
    assert findings == []


def test_entropy_check_flags_random_token(scanner):
    findings = scanner.scan_text('token = "xK9mQ2vL8pR4tY7wZ1aB3cD5eF6gH0jN"\n')
    assert any(f.rule_id == "generic-high-entropy" for f in findings)


def test_entropy_check_ignores_plain_english(scanner):
    findings = scanner.scan_text("message = 'the quick brown fox jumps over the lazy dog today'\n")
    assert findings == []


def test_entropy_check_can_be_disabled():
    scanner = Scanner(enable_entropy=False)
    findings = scanner.scan_text('token = "xK9mQ2vL8pR4tY7wZ1aB3cD5eF6gH0jN"\n')
    assert findings == []


def test_named_rule_claims_span_so_entropy_does_not_double_report(scanner):
    # A GitHub token is also high-entropy; it must be reported once.
    # Built from parts so the literal token never appears in the file
    # (GitHub push protection scans file contents for secret formats).
    token = "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789"
    findings = scanner.scan_text(f"token = {token}\n")
    assert len(findings) == 1
    assert findings[0].rule_id == "github-token"


def test_min_severity_filters_low_findings():
    scanner = Scanner(min_severity="high")
    findings = scanner.scan_text('token = "xK9mQ2vL8pR4tY7wZ1aB3cD5eF6gH0jN"\n')
    assert findings == []
    findings = scanner.scan_text("aws_key = AKIAIOSFODNN7EXAMPLE\n")
    assert len(findings) == 1


def test_allowlist_ignores_rule_id():
    scanner = Scanner(allowlist=Allowlist(ignore_rules=["aws-access-key"]))
    findings = scanner.scan_text("aws_key = AKIAIOSFODNN7EXAMPLE\n")
    assert findings == []


def test_allowlist_ignores_known_example_string():
    scanner = Scanner(allowlist=Allowlist(ignore_strings=["AKIAIOSFODNN7EXAMPLE"]))
    findings = scanner.scan_text("aws_key = AKIAIOSFODNN7EXAMPLE\n")
    assert findings == []


def test_scan_paths_scans_directory(tmp_path, scanner):
    (tmp_path / "clean.py").write_text("x = 1\n")
    (tmp_path / "secret.py").write_text("key = AKIAIOSFODNN7EXAMPLE\n")
    result = scanner.scan_paths([str(tmp_path)])
    assert result.files_scanned == 2
    assert len(result.findings) == 1
    assert result.findings[0].path == "secret.py"


def test_scan_paths_skips_git_directory(tmp_path, scanner):
    git_dir = tmp_path / ".git"
    git_dir.mkdir()
    (git_dir / "config").write_text("key = AKIAIOSFODNN7EXAMPLE\n")
    (tmp_path / "main.py").write_text("x = 1\n")
    result = scanner.scan_paths([str(tmp_path)])
    assert result.files_scanned == 1
    assert result.findings == []


def test_scan_paths_skips_binary_files(tmp_path, scanner):
    (tmp_path / "blob.bin").write_bytes(b"\x00\x01\x02AKIAIOSFODNN7EXAMPLE")
    result = scanner.scan_paths([str(tmp_path)])
    assert result.files_scanned == 0
    assert result.files_skipped == 1
    assert result.findings == []


def test_scan_paths_skips_oversized_files(tmp_path):
    scanner = Scanner(max_file_size=10)
    (tmp_path / "big.txt").write_text("key = AKIAIOSFODNN7EXAMPLE\n")
    result = scanner.scan_paths([str(tmp_path)])
    assert result.files_skipped == 1
    assert result.findings == []


def test_scan_paths_missing_path_raises(scanner):
    with pytest.raises(FileNotFoundError):
        scanner.scan_paths(["/definitely/not/a/real/path"])


def test_hidden_files_skipped_by_default(tmp_path, scanner):
    (tmp_path / ".env").write_text("key = AKIAIOSFODNN7EXAMPLE\n")
    result = scanner.scan_paths([str(tmp_path)])
    assert result.findings == []
    scanner2 = Scanner(include_hidden=True)
    result2 = scanner2.scan_paths([str(tmp_path)])
    assert len(result2.findings) == 1


def test_scan_result_summary(tmp_path, scanner):
    (tmp_path / "a.py").write_text("key = AKIAIOSFODNN7EXAMPLE\n")
    (tmp_path / "b.py").write_text('password = "hunter2secret"\n')
    result = scanner.scan_paths([str(tmp_path)])
    assert result.has_findings
    assert len(result.by_severity("high")) == 1
    assert len(result.by_severity("medium")) == 1
