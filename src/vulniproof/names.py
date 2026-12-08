"""Package names and versions."""

from __future__ import annotations

import re

from packaging.version import InvalidVersion, Version

_NORM = re.compile(r"[-_.]+")


def normalize(name: str) -> str:
    """PEP 503 normalised name."""
    return _NORM.sub("-", name).lower().strip()


def next_fix(version: str, fixed: list[str]) -> str | None:
    """The fix to aim for: the highest fixed version in the release line (major.minor) of the lowest fixed
    version above the installed one. Sources sometimes disagree on the fix of one vulnerability; taking the
    highest in that line closes all of them without jumping to a later major line."""
    try:
        current = Version(version)
    except InvalidVersion:
        return None
    candidates: list[tuple[Version, str]] = []
    for text in fixed:
        try:
            v = Version(text)
        except InvalidVersion:
            continue
        if v > current:
            candidates.append((v, text))
    if not candidates:
        return None
    low = min(candidates)[0]
    return max(c for c in candidates if c[0].release[:2] == low.release[:2])[1]
