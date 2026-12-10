"""End-to-end CLI tests (exit codes, output shapes, stdin mode)."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

BUILD_DIR = Path(__file__).parent.parent


def run_cli(*args, stdin_text=None, cwd=None):
    """Run the CLI as a module with the project src on sys.path."""
    env = {"PYTHONPATH": str(BUILD_DIR / "src"), "PATH": "/usr/bin:/bin"}
    return subprocess.run(
        [sys.executable, "-m", "secretscan.cli", *args],
        input=stdin_text,
        capture_output=True,
        text=True,
        cwd=cwd or BUILD_DIR,
        env=env,
    )


def test_scan_clean_directory_exits_zero(tmp_path):
    (tmp_path / "app.py").write_text("def f():\n    return 42\n")
    proc = run_cli("scan", str(tmp_path))
    assert proc.returncode == 0
    assert "0 finding(s)" in proc.stdout


def test_scan_dirty_directory_exits_one(tmp_path):
    (tmp_path / "config.py").write_text('AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n')
    proc = run_cli("scan", str(tmp_path))
    assert proc.returncode == 1
    assert "aws-access-key" in proc.stdout
    assert "AKIAIOSFODNN7EXAMPLE" not in proc.stdout  # masked in output


def test_scan_json_output(tmp_path):
    (tmp_path / "config.py").write_text('AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n')
    proc = run_cli("scan", "--json", str(tmp_path))
    assert proc.returncode == 1
    payload = json.loads(proc.stdout)
    assert payload["summary"]["total"] == 1
    assert payload["findings"][0]["rule_id"] == "aws-access-key"


def test_scan_missing_path_exits_two():
    proc = run_cli("scan", "/definitely/not/a/real/path")
    assert proc.returncode == 2
    assert "no such file" in proc.stderr


def test_scan_stdin_mode():
    proc = run_cli("scan", "-", stdin_text='key = "AKIAIOSFODNN7EXAMPLE"\n')
    assert proc.returncode == 1
    assert "aws-access-key" in proc.stdout


def test_scan_stdin_clean():
    proc = run_cli("scan", "-", stdin_text="hello world\n")
    assert proc.returncode == 0


def test_min_severity_high_ignores_low_findings(tmp_path):
    (tmp_path / "t.py").write_text('token = "xK9mQ2vL8pR4tY7wZ1aB3cD5eF6gH0jN"\n')
    proc = run_cli("scan", "--min-severity", "high", str(tmp_path))
    assert proc.returncode == 0


def test_allowlist_flag_suppresses_findings(tmp_path):
    (tmp_path / "config.py").write_text('AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n')
    allowlist = tmp_path / ".secretscan.json"
    allowlist.write_text(json.dumps({"ignore_strings": ["AKIAIOSFODNN7EXAMPLE"]}))
    proc = run_cli("scan", "--allowlist", str(allowlist), str(tmp_path))
    assert proc.returncode == 0


def test_bad_allowlist_exits_two(tmp_path):
    (tmp_path / "config.py").write_text("x = 1\n")
    bad = tmp_path / "bad.json"
    bad.write_text("{oops")
    proc = run_cli("scan", "--allowlist", str(bad), str(tmp_path))
    assert proc.returncode == 2


def test_rules_command_lists_rules():
    proc = run_cli("rules")
    assert proc.returncode == 0
    assert "aws-access-key" in proc.stdout
    assert "github-token" in proc.stdout
    assert "private-key" in proc.stdout


def test_no_entropy_flag(tmp_path):
    (tmp_path / "t.py").write_text('token = "xK9mQ2vL8pR4tY7wZ1aB3cD5eF6gH0jN"\n')
    proc = run_cli("scan", "--no-entropy", str(tmp_path))
    assert proc.returncode == 0
