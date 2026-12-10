"""Tests for allowlist loading and matching."""

import json

import pytest

from secretscan.allowlist import Allowlist, load_allowlist


def test_empty_allowlist_ignores_nothing():
    allowlist = Allowlist()
    assert not allowlist.ignores("src/app.py", "aws-access-key", "AKIAIOSFODNN7EXAMPLE")


def test_ignore_rules():
    allowlist = Allowlist(ignore_rules=["aws-access-key"])
    assert allowlist.ignores("src/app.py", "aws-access-key", "whatever")
    assert not allowlist.ignores("src/app.py", "github-token", "whatever")


def test_ignore_strings():
    allowlist = Allowlist(ignore_strings=["AKIAIOSFODNN7EXAMPLE"])
    assert allowlist.ignores("src/app.py", "aws-access-key", "AKIAIOSFODNN7EXAMPLE")
    assert not allowlist.ignores("src/app.py", "aws-access-key", "AKIAOTHERKEY123456")


def test_ignore_paths_glob_matches_relative_path():
    allowlist = Allowlist(ignore_paths=["tests/fixtures/**"])
    assert allowlist.ignores("tests/fixtures/keys.py", "aws-access-key", "x")
    assert not allowlist.ignores("src/app.py", "aws-access-key", "x")


def test_ignore_paths_glob_matches_file_name():
    allowlist = Allowlist(ignore_paths=["*.min.js"])
    assert allowlist.ignores("static/bundle.min.js", "generic-high-entropy", "x")
    assert not allowlist.ignores("static/bundle.js", "generic-high-entropy", "x")


def test_load_allowlist_missing_file_returns_empty(tmp_path):
    assert load_allowlist(tmp_path / "nope.json") == Allowlist()
    assert load_allowlist(None) == Allowlist()


def test_load_allowlist_reads_json(tmp_path):
    path = tmp_path / ".secretscan.json"
    path.write_text(json.dumps({"ignore_rules": ["jwt-token"], "ignore_paths": ["docs/**"]}))
    allowlist = load_allowlist(path)
    assert allowlist.ignore_rules == ["jwt-token"]
    assert allowlist.ignore_paths == ["docs/**"]


def test_load_allowlist_rejects_bad_json(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text("{not json")
    with pytest.raises(ValueError, match="invalid JSON"):
        load_allowlist(path)


def test_load_allowlist_rejects_non_object(tmp_path):
    path = tmp_path / "list.json"
    path.write_text('["aws-access-key"]')
    with pytest.raises(ValueError, match="expected a JSON object"):
        load_allowlist(path)


def test_load_allowlist_rejects_unknown_keys(tmp_path):
    path = tmp_path / "weird.json"
    path.write_text(json.dumps({"ignore_everything": True}))
    with pytest.raises(ValueError, match="unknown keys"):
        load_allowlist(path)


def test_load_allowlist_rejects_non_string_list(tmp_path):
    path = tmp_path / "bad2.json"
    path.write_text(json.dumps({"ignore_rules": ["ok", 42]}))
    with pytest.raises(ValueError, match="must be a list of strings"):
        load_allowlist(path)
