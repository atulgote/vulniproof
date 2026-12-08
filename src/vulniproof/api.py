"""The public API (AD-1): the only import surface that stays stable within 0.x. Everything else is internal.

Plugins (targets, sources, checks; architecture §5) implement these protocols and register through
entry points. vulniproof-pro builds on the same contracts.
"""

from __future__ import annotations

from typing import Any, Protocol, runtime_checkable

from vulniproof.model import (
    SCHEMA_VERSION,
    Component,
    Cvss,
    Finding,
    ScanResult,
    Severity,
    SourceInfo,
    TargetInfo,
    Unchecked,
)
from vulniproof.targets import Inventory

__all__ = [
    "SCHEMA_VERSION",
    "Component",
    "Cvss",
    "Finding",
    "Inventory",
    "ScanResult",
    "Severity",
    "Source",
    "SourceInfo",
    "Target",
    "TargetInfo",
    "Unchecked",
]


@runtime_checkable
class Target(Protocol):
    """Lists the components of something: a requirement file, a lock file, a virtual environment."""

    kind: str

    def detect(self, path: str) -> bool: ...

    def inventory(self, path: str, root: str) -> Inventory: ...


@runtime_checkable
class Source(Protocol):
    """Looks components up in an advisory database."""

    name: str
    attribution: str

    def lookup(self, components: list[Component], http: Any) -> list[Finding]: ...
