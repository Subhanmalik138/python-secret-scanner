"""SecretScan — find leaked secrets in source trees before they ship.

Zero-dependency: standard library only.
"""

from .scanner import Finding, ScanResult, Scanner
from .rules import BUILTIN_RULES, Rule

__all__ = ["BUILTIN_RULES", "Finding", "Rule", "ScanResult", "Scanner"]
__version__ = "1.0.0"
