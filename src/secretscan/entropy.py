"""Shannon entropy helpers.

High-entropy strings are the tell-tale shape of generated secrets:
random-looking tokens carry far more information per character than
human-written words. Entropy alone is a weak signal (a long URL or a
base64-encoded image can score high too), so the scanner pairs it with
length and character-class checks before flagging anything.
"""

from __future__ import annotations

import math
from collections import Counter

# A token shorter than this is almost never a real secret; flagging short
# tokens would drown the user in false positives.
MIN_TOKEN_LENGTH = 20

# English text sits around 4.0-4.5 bits/char; random base64 lands near 5.5.
# 4.5 keeps real secrets while letting ordinary words and identifiers pass.
ENTROPY_THRESHOLD = 4.5


def shannon_entropy(text: str) -> float:
    """Bits of Shannon entropy per character of *text*.

    Empty input scores 0.0. A string of one repeated character also
    scores 0.0; a perfectly uniform 64-symbol alphabet scores 6.0.
    """
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((n / length) * math.log2(n / length) for n in counts.values())


def looks_random(token: str) -> bool:
    """Heuristic: does *token* look like a generated secret?

    Requires length, entropy, and a mixed character set. Pure hex strings
    of 40 characters are excluded — in a codebase those are almost always
    git commit SHAs, not secrets. Tokens made of a single repeated
    character (``aaaa…``) fail the entropy test on their own.
    """
    if len(token) < MIN_TOKEN_LENGTH:
        return False
    if shannon_entropy(token) < ENTROPY_THRESHOLD:
        return False
    # A git SHA-1 (40 hex chars) is a commit reference, not a credential.
    if len(token) == 40 and all(c in "0123456789abcdef" for c in token.lower()):
        return False
    classes = 0
    if any(c.islower() for c in token):
        classes += 1
    if any(c.isupper() for c in token):
        classes += 1
    if any(c.isdigit() for c in token):
        classes += 1
    if any(c in "+/=_-" for c in token):
        classes += 1
    return classes >= 2
