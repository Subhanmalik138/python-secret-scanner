"""Built-in detection rules.

Each rule is one well-known secret format: a regex, a severity, and a
short description. Patterns are deliberately specific — a rule should
only fire on strings that are secrets with high confidence. Anything
vaguer (a long random-looking token with no known format) is handled by
the entropy check in :mod:`secretscan.entropy`, not by a regex here.

Severity guidance:
* ``high``   — a live credential format (cloud keys, service tokens).
* ``medium`` — a credential that needs context to be dangerous
  (a password assignment, a JWT that may be expired).
* ``low``    — a weak signal worth a human glance.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    """One secret pattern."""

    id: str
    name: str
    pattern: re.Pattern[str]
    severity: str  # "high" | "medium" | "low"
    description: str


def _compile(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern)


BUILTIN_RULES: tuple[Rule, ...] = (
    Rule(
        id="aws-access-key",
        name="AWS access key ID",
        pattern=_compile(r"(?<![A-Z0-9])(AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])"),
        severity="high",
        description="AWS access key ID (20 chars, AKIA/ASIA prefix).",
    ),
    Rule(
        id="aws-secret-key",
        name="AWS secret access key",
        pattern=_compile(
            r"(?i)(aws_secret_access_key|aws_secret_key)\s*[:=]\s*['\"]?"
            r"([A-Za-z0-9/+=]{40})['\"]?"
        ),
        severity="high",
        description="AWS secret access key assigned to a known variable name.",
    ),
    Rule(
        id="github-token",
        name="GitHub personal access token",
        pattern=_compile(r"(?<![A-Za-z0-9_])(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}(?![A-Za-z0-9_])"),
        severity="high",
        description="GitHub classic/fine-grained token (ghp_/gho_/…).",
    ),
    Rule(
        id="github-pat",
        name="GitHub fine-grained PAT",
        pattern=_compile(r"github_pat_[A-Za-z0-9_]{22,255}"),
        severity="high",
        description="GitHub fine-grained personal access token.",
    ),
    Rule(
        id="slack-token",
        name="Slack token",
        pattern=_compile(r"(?<![A-Za-z0-9-])xox[baprs]-[A-Za-z0-9-]{10,}(?![A-Za-z0-9-])"),
        severity="high",
        description="Slack API/bot token (xoxb-/xoxp-/…).",
    ),
    Rule(
        id="stripe-secret-key",
        name="Stripe secret key",
        pattern=_compile(r"(?<![A-Za-z0-9_])sk_live_[A-Za-z0-9]{16,}(?![A-Za-z0-9_])"),
        severity="high",
        description="Stripe live secret key. Test keys (sk_test_) are ignored.",
    ),
    Rule(
        id="google-api-key",
        name="Google API key",
        pattern=_compile(r"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])"),
        severity="high",
        description="Google Cloud API key (AIza… prefix, 39 chars).",
    ),
    Rule(
        id="private-key",
        name="Private key block",
        pattern=_compile(r"-----BEGIN (RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"),
        severity="high",
        description="PEM private key header — the key material follows it.",
    ),
    Rule(
        id="jwt-token",
        name="JSON Web Token",
        pattern=_compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+(?![A-Za-z0-9_-])"),
        severity="medium",
        description="JWT (header.payload.signature). May be expired — verify before use.",
    ),
    Rule(
        id="password-assignment",
        name="Hardcoded password",
        pattern=_compile(
            r"(?i)(password|passwd|pwd)\s*[:=]\s*['\"]"
            r"([^'\"\s]{8,})['\"]"
        ),
        severity="medium",
        description="Password assigned as a string literal.",
    ),
    Rule(
        id="twilio-api-key",
        name="Twilio API key",
        pattern=_compile(r"(?<![A-Za-z0-9_])SK[0-9a-f]{32}(?![A-Za-z0-9_])"),
        severity="high",
        description="Twilio API key SID (SK + 32 hex chars).",
    ),
    Rule(
        id="sendgrid-api-key",
        name="SendGrid API key",
        pattern=_compile(r"(?<![A-Za-z0-9_])SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])"),
        severity="high",
        description="SendGrid API key (SG.… format).",
    ),
    Rule(
        id="generic-api-key",
        name="Generic API key assignment",
        pattern=_compile(
            r"(?i)(api[_-]?key|apikey|access[_-]?token|secret)\s*[:=]\s*['\"]"
            r"([A-Za-z0-9_\-/+=]{20,})['\"]"
        ),
        severity="medium",
        description="A 20+ char value assigned to a key/token/secret variable.",
    ),
)


def rule_by_id(rule_id: str) -> Rule | None:
    """Look a built-in rule up by id, or return ``None``."""
    for rule in BUILTIN_RULES:
        if rule.id == rule_id:
            return rule
    return None
