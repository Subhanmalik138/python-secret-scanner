"""The scanning engine: walk paths, read files, apply rules.

Design decisions:

* **Line-oriented scanning.** Secrets are matched per line, so every
  finding carries an exact ``line`` and ``column`` — the same
  coordinates an editor or a CI annotation needs.
* **Binary files are skipped, not decoded.** A NUL byte in the first
  8 KiB marks a file binary; decoding it as text would only produce
  garbage matches. (A PEM key inside a binary blob is out of scope —
  keys belong in text files.)
* **Two detectors, one pass.** Built-in regex rules run first; the
  entropy check then looks at long tokens the rules did not already
  claim, so one secret is never reported twice.
* **Secrets are never echoed in full.** :class:`Finding` stores the
  matched text for allowlist matching, but every report goes through
  :func:`secretscan.report.mask_secret` first.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from .allowlist import Allowlist
from .entropy import looks_random
from .rules import BUILTIN_RULES

# Directories that are never worth scanning: version control, caches,
# dependency trees and build output. Users can still scan them by
# passing the directory explicitly — these are only skipped during
# recursive walks.
SKIPPED_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "__pycache__",
        ".venv",
        "venv",
        ".tox",
        "node_modules",
        "dist",
        "build",
        ".idea",
        ".mypy_cache",
        ".pytest_cache",
    }
)

# A file bigger than this is skipped: scanning a 500 MB minified bundle
# or a database dump is slow and almost never finds a real secret.
DEFAULT_MAX_FILE_SIZE = 5 * 1024 * 1024

# First NUL byte within this many bytes marks a file as binary.
BINARY_PROBE_BYTES = 8192

# Candidate tokens for the entropy check: long runs of token characters.
_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_-]{20,}")

# The synthetic rule id reported for entropy-only findings.
ENTROPY_RULE_ID = "generic-high-entropy"


@dataclass(frozen=True)
class Finding:
    """One secret found in one file."""

    path: str  # path as given on the command line / relative to scan root
    line: int  # 1-based
    column: int  # 1-based, start of the match
    rule_id: str
    rule_name: str
    severity: str
    matched_text: str
    line_text: str  # full source line (secrets masked at report time)

    def to_dict(self) -> dict:
        """JSON-safe form; the matched value is masked, never raw."""
        from .report import mask_secret

        return {
            "path": self.path,
            "line": self.line,
            "column": self.column,
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "severity": self.severity,
            "matched": mask_secret(self.matched_text),
        }


@dataclass
class ScanResult:
    """Everything one scan run produced."""

    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    files_skipped: int = 0

    @property
    def has_findings(self) -> bool:
        return bool(self.findings)

    def by_severity(self, severity: str) -> list[Finding]:
        return [f for f in self.findings if f.severity == severity]


class Scanner:
    """Scan files and directories for secrets."""

    def __init__(
        self,
        allowlist: Allowlist | None = None,
        min_severity: str = "low",
        max_file_size: int = DEFAULT_MAX_FILE_SIZE,
        include_hidden: bool = False,
        enable_entropy: bool = True,
    ) -> None:
        self.allowlist = allowlist or Allowlist()
        self.min_severity = min_severity
        self.max_file_size = max_file_size
        self.include_hidden = include_hidden
        self.enable_entropy = enable_entropy

    # -- public API ----------------------------------------------------

    def scan_paths(self, paths: list[str | Path]) -> ScanResult:
        """Scan every path (file or directory) and return the result."""
        result = ScanResult()
        for raw in paths:
            path = Path(raw)
            if path.is_file():
                self._scan_file(path, str(path), result)
            elif path.is_dir():
                for file_path in self._iter_files(path):
                    rel = str(file_path.relative_to(path)) if path != Path(".") else str(file_path)
                    self._scan_file(file_path, rel, result)
            else:
                raise FileNotFoundError(f"no such file or directory: {raw}")
        return result

    def scan_text(self, text: str, path: str = "<stdin>") -> list[Finding]:
        """Scan an in-memory string; used by tests and the stdin mode."""
        findings: list[Finding] = []
        for lineno, line in enumerate(text.splitlines(), start=1):
            findings.extend(self._scan_line(line, lineno, path))
        return findings

    # -- file walking --------------------------------------------------

    def _iter_files(self, root: Path) -> list[Path]:
        """All scannable files under *root*, sorted for stable output."""
        collected: list[Path] = []
        for dirpath, dirnames, filenames in _walk(root):
            dirnames[:] = [
                d
                for d in dirnames
                if d not in SKIPPED_DIRS
                and (self.include_hidden or not d.startswith("."))
            ]
            dirnames.sort()
            for name in sorted(filenames):
                if not self.include_hidden and name.startswith("."):
                    continue
                collected.append(dirpath / name)
        return collected

    def _scan_file(self, path: Path, display: str, result: ScanResult) -> None:
        try:
            size = path.stat().st_size
        except OSError:
            result.files_skipped += 1
            return
        if size > self.max_file_size:
            result.files_skipped += 1
            return
        try:
            raw = path.read_bytes()
        except OSError:
            result.files_skipped += 1
            return
        if b"\x00" in raw[:BINARY_PROBE_BYTES]:
            result.files_skipped += 1
            return
        result.files_scanned += 1
        text = raw.decode("utf-8", errors="replace")
        for lineno, line in enumerate(text.splitlines(), start=1):
            result.findings.extend(self._scan_line(line, lineno, display))

    # -- line scanning -------------------------------------------------

    def _scan_line(self, line: str, lineno: int, path: str) -> list[Finding]:
        findings: list[Finding] = []
        claimed: list[tuple[int, int]] = []  # spans already matched by a rule
        for rule in BUILTIN_RULES:
            if not _severity_at_least(rule.severity, self.min_severity):
                continue
            for match in rule.pattern.finditer(line):
                start, end = match.span()
                if self.allowlist.ignores(path, rule.id, match.group(0)):
                    continue
                findings.append(
                    Finding(
                        path=path,
                        line=lineno,
                        column=start + 1,
                        rule_id=rule.id,
                        rule_name=rule.name,
                        severity=rule.severity,
                        matched_text=match.group(0),
                        line_text=line,
                    )
                )
                claimed.append((start, end))
        if self.enable_entropy and _severity_at_least("low", self.min_severity):
            for token in _TOKEN_RE.finditer(line):
                start, end = token.span()
                if any(s <= start < e for s, e in claimed):
                    continue  # a named rule already claimed this span
                candidate = token.group(0)
                if not looks_random(candidate):
                    continue
                if self.allowlist.ignores(path, ENTROPY_RULE_ID, candidate):
                    continue
                findings.append(
                    Finding(
                        path=path,
                        line=lineno,
                        column=start + 1,
                        rule_id=ENTROPY_RULE_ID,
                        rule_name="High-entropy string",
                        severity="low",
                        matched_text=candidate,
                        line_text=line,
                    )
                )
        return findings


def _walk(root: Path):
    """os.walk wrapper that yields (dirpath, dirnames, filenames)."""
    import os

    for dirpath, dirnames, filenames in os.walk(root):
        yield Path(dirpath), dirnames, filenames


_SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2}


def _severity_at_least(severity: str, minimum: str) -> bool:
    return _SEVERITY_RANK.get(severity, 0) >= _SEVERITY_RANK.get(minimum, 0)
