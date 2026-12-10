"""Targets list the components of a project (architecture §3)."""

from __future__ import annotations

from dataclasses import dataclass, field

from vulniproof.model import Component, Issue, Unchecked

MAX_FILE_BYTES = 20 * 1024 * 1024  # a manifest larger than this is refused (hostile input)


@dataclass
class Inventory:
    components: list[Component] = field(default_factory=list)
    unchecked: list[Unchecked] = field(default_factory=list)
    issues: list[Issue] = field(default_factory=list)
    # location -> normalised name -> {"version": str, "requires": [Requires-Dist]}: only targets with installed metadata
    requires: dict[str, dict[str, dict[str, object]]] = field(default_factory=dict)


class TargetError(Exception):
    """A target could not be read; the scan reports it and exits 2 (never a silent 'no findings')."""


def read_text(path: str) -> str:
    import os

    size = os.path.getsize(path)
    if size > MAX_FILE_BYTES:
        raise TargetError(f"{path}: {size} bytes is larger than the {MAX_FILE_BYTES} byte limit")
    with open(path, encoding="utf-8-sig", errors="strict") as fh:
        try:
            return fh.read()
        except UnicodeDecodeError as exc:
            raise TargetError(f"{path}: not UTF-8 text ({exc.reason})") from exc
