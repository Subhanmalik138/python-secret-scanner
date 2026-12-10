"""Allowlist support: let teams mark known-safe findings as ignored.

An allowlist is a JSON file (default name ``.secretscan.json``) with
three optional keys::

    {
      "ignore_paths":   ["tests/fixtures/**", "*.min.js"],
      "ignore_rules":   ["generic-high-entropy"],
      "ignore_strings": ["AKIAIOSFODNN7EXAMPLE"]
    }

* ``ignore_paths`` — glob patterns, matched against the path relative
  to the scan root and against the bare file name.
* ``ignore_rules`` — rule ids to silence everywhere.
* ``ignore_strings`` — literal secret values (e.g. the well-known AWS
  example keys from the docs) that are safe to leave in the tree.

A finding is ignored when any one of the three matches. Allowlist
files are loaded with :func:`load_allowlist`; a missing file is not an
error — it simply means "no allowlist".
"""

from __future__ import annotations

import fnmatch
import json
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Allowlist:
    """Parsed allowlist configuration."""

    ignore_paths: list[str] = field(default_factory=list)
    ignore_rules: list[str] = field(default_factory=list)
    ignore_strings: list[str] = field(default_factory=list)

    def ignores(self, rel_path: str, rule_id: str, matched_text: str) -> bool:
        """True when this finding should be suppressed."""
        if rule_id in self.ignore_rules:
            return True
        if matched_text in self.ignore_strings:
            return True
        name = rel_path.rsplit("/", 1)[-1]
        for pattern in self.ignore_paths:
            if (
                fnmatch.fnmatch(rel_path, pattern)
                or fnmatch.fnmatch(name, pattern)
                or fnmatch.fnmatch(rel_path, pattern.lstrip("/"))
            ):
                return True
        return False


def load_allowlist(path: str | Path | None) -> Allowlist:
    """Load an allowlist file, returning an empty one when absent.

    Raises :class:`ValueError` on malformed JSON or on a JSON document
    that is not an object, so a typo'd config fails loudly instead of
    silently scanning without its exclusions.
    """
    if path is None:
        return Allowlist()
    path = Path(path)
    if not path.exists():
        return Allowlist()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"allowlist {path}: invalid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"allowlist {path}: expected a JSON object")
    unknown = set(data) - {"ignore_paths", "ignore_rules", "ignore_strings"}
    if unknown:
        raise ValueError(f"allowlist {path}: unknown keys: {sorted(unknown)}")
    for key in ("ignore_paths", "ignore_rules", "ignore_strings"):
        value = data.get(key, [])
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            raise ValueError(f"allowlist {path}: {key!r} must be a list of strings")
    return Allowlist(
        ignore_paths=list(data.get("ignore_paths", [])),
        ignore_rules=list(data.get("ignore_rules", [])),
        ignore_strings=list(data.get("ignore_strings", [])),
    )
