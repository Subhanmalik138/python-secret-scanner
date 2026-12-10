# SecretScan

A zero-dependency CLI that finds leaked secrets in source trees before
they ship — API keys, tokens, private keys, and high-entropy strings
that look generated. Built for pre-commit hooks and CI gates.

## Why this exists

Secrets end up in repositories the same way every time: someone pastes
a key into a config file "just for testing" and forgets it. The damage
is done at push time, not at deploy time. SecretScan is the cheap check
that runs before the push: fast, local, no network, no account, and it
never prints a secret in full — findings are masked in every report.

## Features

- **13 built-in rules** for well-known secret formats: AWS keys, GitHub
  tokens (classic + fine-grained), Slack, Stripe live keys, Google API
  keys, Twilio, SendGrid, PEM private keys, JWTs, hardcoded passwords,
  and generic `api_key` / `secret` assignments.
- **High-entropy detection** for secrets with no known format: long,
  random-looking tokens are flagged as `generic-high-entropy`. Git SHAs
  and ordinary words are excluded by design.
- **Line-precise findings** — every hit carries `file:line:column`, so
  it plugs straight into editor and CI annotations.
- **Allowlists** (`.secretscan.json`): ignore known-safe paths, rule
  ids, or literal example values such as the AWS documentation keys.
- **CI-friendly exit codes**: `0` clean, `1` findings, `2` usage error.
- **Masked output**: secrets are never echoed raw in text or JSON
  reports — only the first and last four characters are shown.

## Installation

Requires Python 3.10+. No third-party dependencies.

```bash
git clone https://github.com/Subhanmalik138/python-secret-scanner
cd python-secret-scanner
pip install .
```

That installs the `secretscan` command. Or run it without installing:

```bash
PYTHONPATH=src python -m secretscan scan src/
```

## Usage

```bash
# Scan a directory (recursive; skips .git, node_modules, binaries, …)
secretscan scan src/

# Scan one file
secretscan scan config/settings.py

# JSON report for CI tooling
secretscan scan . --json > secrets.json

# Only fail the build on high-severity findings
secretscan scan . --min-severity high

# Pipe content in (e.g. from git diff)
git diff --cached | secretscan scan -

# Use an allowlist
secretscan scan . --allowlist .secretscan.json

# See the built-in rules
secretscan rules
```

Example output:

```
config/settings.py:12:11 [high] aws-access-key: AKIA…MPLE
    AWS_KEY = "AKIA…MPLE"

1 finding(s) in 34 file(s) (1 high, 0 medium, 0 low); 3 file(s) skipped.
```

## Allowlists

Create `.secretscan.json` in your project (see
`.secretscan.example.json`):

```json
{
  "ignore_paths": ["tests/fixtures/**", "*.min.js"],
  "ignore_rules": ["generic-high-entropy"],
  "ignore_strings": ["AKIAIOSFODNN7EXAMPLE"]
}
```

- `ignore_paths` — glob patterns matched against the path relative to
  the scan root and against the bare file name.
- `ignore_rules` — rule ids silenced everywhere.
- `ignore_strings` — literal values that are safe (documentation
  examples, test fixtures). Match is exact.

This repo dogfoods it: `.secretscan.json` ignores the `tests/`
directory (its fixtures are synthetic secrets by design) and the two
well-known AWS documentation example keys, so `secretscan scan .`
passes clean on its own tree.

## Design decisions

1. **Rules are specific, entropy is the fallback.** A regex only fires
   on a format that is a secret with high confidence. Anything vaguer
   goes through the entropy check, which needs length (20+ chars),
   entropy (≥ 4.5 bits/char), and a mixed character set — so ordinary
   identifiers and English text pass silently.
2. **One finding per secret.** When a named rule claims a span of a
   line, the entropy check skips it, so a GitHub token is reported
   once, not twice.
3. **Binary files are skipped, not decoded.** A NUL byte in the first
   8 KiB marks a file binary; decoding it would only produce garbage
   matches.
4. **Secrets are masked at the reporting layer, not the call site.**
   `Finding` keeps the raw value only so allowlists can match it;
   every reporter goes through `mask_secret`, so a secret cannot leak
   into CI logs by accident.
5. **Zero dependencies.** The scanner is a pre-commit/CI tool — it
   should install in seconds and never break because a transitive
   dependency moved.

## Exit codes

| Code | Meaning |
| ---- | ------- |
| 0 | No findings |
| 1 | One or more findings |
| 2 | Usage error (bad arguments, missing path, bad allowlist) |

## Running the tests

```bash
pip install pytest
python -m pytest
```

## License

MIT — see [LICENSE](LICENSE).
