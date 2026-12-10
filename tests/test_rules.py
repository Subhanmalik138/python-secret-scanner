"""Tests for the built-in detection rules."""

import pytest

from secretscan.rules import BUILTIN_RULES, rule_by_id


def _join(*parts: str) -> str:
    """Assemble a test secret from parts at runtime.

    The vectors below are synthetic, but GitHub's push protection scans
    file contents for secret formats, so the literal tokens never appear
    in this file — they are built from pieces when the tests run.
    """
    return "".join(parts)


def _matches(rule_id: str, text: str) -> bool:
    rule = rule_by_id(rule_id)
    assert rule is not None, f"no rule {rule_id}"
    return rule.pattern.search(text) is not None


def test_rule_ids_are_unique():
    ids = [rule.id for rule in BUILTIN_RULES]
    assert len(ids) == len(set(ids))


def test_all_rules_have_known_severity():
    for rule in BUILTIN_RULES:
        assert rule.severity in {"high", "medium", "low"}


@pytest.mark.parametrize(
    "rule_id, text",
    [
        ("aws-access-key", "key = AKIAIOSFODNN7EXAMPLE"),
        ("aws-access-key", "key = ASIAIOSFODNN7EXAMPLE"),
        ("github-token", _join("token = ghp_", "abcdefghijklmnopqrstuvwxyz0123456789")),
        ("github-token", _join("token = gho_", "abcdefghijklmnopqrstuvwxyz0123456789")),
        ("github-pat", _join("github_pat_11ABCDEFG0aBcDeFgHiJkL_", "mNoPqRsTuVwXyZ")),
        ("slack-token", _join("xoxb-123456789012-", "1234567890123-AbCdEfGhIjKlMnOpQrStUv")),
        ("stripe-secret-key", _join("sk_live_", "4eC39HqLyjWDarjtT1zdp7dc")),
        ("google-api-key", _join("AIzaSyD4iK7vX9zQ2mN8pL6tR3wY5uI0oP", "1aB2c")),
        ("private-key", "-----BEGIN RSA PRIVATE KEY-----"),
        ("private-key", "-----BEGIN OPENSSH PRIVATE KEY-----"),
        ("jwt-token", _join("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.", "eyJzdWIiOiIxMjM0NTY3ODkwIn0.", "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c")),
        ("password-assignment", 'password = "hunter2secret"'),
        ("password-assignment", "PASSWORD='CorrectHorseBatteryStaple'"),
        ("twilio-api-key", _join("SK0123456789abcdef", "0123456789abcdef")),
        ("sendgrid-api-key", _join("SG.abcdefghijklmnopqrstuv.", "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG")),
        ("generic-api-key", 'api_key = "aB3dE5gH7jK9mN2pQ4rS6t"'),
        ("aws-secret-key", _join("aws_secret_access_key = wJalrXUtnFEMI/", "K7MDENG/bPxRfiCYEXAMPLEKEY")),
    ],
)
def test_rules_match_known_secrets(rule_id, text):
    assert _matches(rule_id, text), f"{rule_id} did not match {text!r}"


@pytest.mark.parametrize(
    "rule_id, text",
    [
        ("aws-access-key", "key = AKIAIOSFODNN7EXAMP"),  # too short
        ("aws-access-key", "key = AKIAIOSFODNN7EXAMPLEX"),  # too long (21 chars)
        ("github-token", "token = ghp_short"),
        ("stripe-secret-key", _join("sk_test_", "4eC39HqLyjWDarjtT1zdp7dc")),  # test key, ignored
        ("password-assignment", 'password = "short"'),  # under 8 chars
        ("password-assignment", 'password = ""'),
        ("private-key", "-----BEGIN PUBLIC KEY-----"),
        ("google-api-key", "AIzaSyD4iK7vX9zQ2mN8pL6tR3wY5uI0oP1a"),  # 38 chars, one short
    ],
)
def test_rules_reject_lookalikes(rule_id, text):
    assert not _matches(rule_id, text), f"{rule_id} wrongly matched {text!r}"


def test_rule_by_id_returns_none_for_unknown():
    assert rule_by_id("no-such-rule") is None
