"""One requirement string (PEP 508) -> a component to check, or the reason it cannot be checked."""

from __future__ import annotations

import contextlib

from packaging.requirements import InvalidRequirement, Requirement
from packaging.version import InvalidVersion, Version

from vulniproof.model import Component, Unchecked
from vulniproof.names import normalize


def from_requirement(text: str, location: str, line: int | None) -> Component | Unchecked:
    try:
        req = Requirement(text)
    except InvalidRequirement as exc:
        return Unchecked(name=text[:80], location=location, line=line, reason=f"could not parse: {exc}")
    name = normalize(req.name)
    if req.url:
        return Unchecked(name=name, location=location, line=line, reason="direct URL, no version to check")
    exact = [s.version for s in req.specifier if s.operator in ("==", "===") and "*" not in s.version]
    if exact:
        return Component(name=name, version=exact[0], location=location, line=line, pinned=True)
    lower = []
    for s in req.specifier:
        if s.operator in (">=", "~=", "=="):
            with contextlib.suppress(InvalidVersion):
                lower.append(Version(s.version.rstrip(".*")))
    if lower:
        # the lowest version the range allows: what a fresh install may still get
        return Component(name=name, version=str(min(lower)), location=location, line=line, pinned=False)
    return Unchecked(name=name, location=location, line=line, reason="no version pinned or lower bound")
