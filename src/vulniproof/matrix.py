"""The generated dependency matrix (BRD BR-10..BR-16; architecture §4h, AD-26..AD-32).

One matrix per project. This module builds it from a scan; writing it (main only) and comparing a feature
branch with it come on top. Step 1 (BR-15): the inventory, every package in every place it was found:
the environments (what really runs) and the requirement files (what is declared), with the flags

- *declared and installed*: in an environment and in at least one requirement file;
- *installed, not declared*: in an environment, in no requirement file (requirement files are often incomplete);
- *declared, not installed*: in a requirement file, in no scanned environment;
- *declared, no environment scanned*: the project has requirement files only.

Which files belong to which environment comes from settings.toml [environments] (`vulniproof init` asks for it).
An environment named there is checked against its own files only; one not named is checked against every file
of the project, and a file paired with no environment counts for the unnamed ones.
"""

from __future__ import annotations

from pydantic import BaseModel, Field

from vulniproof.model import ScanResult

DECLARED_AND_INSTALLED = "declared and installed"
INSTALLED_NOT_DECLARED = "installed, not declared"
DECLARED_NOT_INSTALLED = "declared, not installed"
DECLARED_NO_ENVIRONMENT = "declared, no environment scanned"

ENVIRONMENT_KINDS = frozenset({"venv"})
DECLARATION_KINDS = frozenset({"requirements", "pyproject", "lockfile", "notebook"})


class Declared(BaseModel):
    """One place that declares the package."""

    file: str = Field(description="requirement file, pyproject.toml, lock file or notebook, relative, '/' separators")
    line: int | None = None
    version: str | None = Field(None, description="the pinned version, or the lowest one a range allows")
    pinned: bool = Field(False, description="True: exactly this version (==)")
    note: str = Field("", description="why no version is known, e.g. 'no version pinned or lower bound'")
    not_installed_in: list[str] = Field(
        default_factory=list, description="environments paired with this file that do not have the package"
    )


class Installed(BaseModel):
    """The package in one environment."""

    environment: str = Field(description="the environment, relative, '/' separators")
    version: str
    declared_here: bool = Field(
        False, description="declared in a requirement file of this environment (settings.toml [environments])"
    )


class InventoryRow(BaseModel):
    """One package of the project: where it runs, where it is declared, and the flag."""

    package: str = Field(description="PEP 503 normalised name")
    installed: list[Installed] = Field(default_factory=list)
    declared: list[Declared] = Field(default_factory=list)
    status: str = Field(description="one of the four flags in this module's doc")
    version_differs: bool = Field(
        False, description="a pinned declared version differs from an installed version of the same package"
    )


def inventory(result: ScanResult, pairs: dict[str, list[str]] | None = None) -> list[InventoryRow]:
    """Every package of a scan, sorted by name. Environments and declarations come from the scan's targets;
    `pairs`: settings.toml [environments], environment -> its requirement files."""
    pairs = pairs or {}
    kinds = {t.path: t.kind for t in result.targets}
    envs = {path for path, kind in kinds.items() if kind in ENVIRONMENT_KINDS}

    def covers(env: str, file: str) -> bool:
        return env not in pairs or file in pairs[env]

    rows: dict[str, InventoryRow] = {}

    def row(name: str) -> InventoryRow:
        return rows.setdefault(name, InventoryRow(package=name, status=""))

    for c in result.components:
        kind = kinds.get(c.location)
        if kind in ENVIRONMENT_KINDS:
            entry = row(c.name)
            if not any(i.environment == c.location and i.version == c.version for i in entry.installed):
                entry.installed.append(Installed(environment=c.location, version=c.version))
        elif kind in DECLARATION_KINDS:
            row(c.name).declared.append(Declared(file=c.location, line=c.line, version=c.version, pinned=c.pinned))
    for u in result.unchecked:
        if kinds.get(u.location) in DECLARATION_KINDS and _is_name(u.name):
            row(u.name).declared.append(Declared(file=u.location, line=u.line, note=u.reason))

    for entry in rows.values():
        entry.installed.sort(key=lambda i: (i.environment, i.version))
        entry.declared.sort(key=lambda d: (d.file, d.line or 0))
        have = {i.environment: i.version for i in entry.installed}
        for i in entry.installed:
            i.declared_here = any(covers(i.environment, d.file) for d in entry.declared)
        for d in entry.declared:
            d.not_installed_in = sorted(e for e in envs if e in pairs and d.file in pairs[e] and e not in have)
        entry.version_differs = any(
            d.pinned
            and d.version
            and (seen := {v for e, v in have.items() if covers(e, d.file)})
            and d.version not in seen
            for d in entry.declared
        )
        entry.status = _status(entry, bool(envs))
    return [rows[name] for name in sorted(rows)]


def _status(entry: InventoryRow, any_environment: bool) -> str:
    """The flag that needs action comes first: a package running somewhere without a declaration."""
    if any(not i.declared_here for i in entry.installed):
        return INSTALLED_NOT_DECLARED
    if any(d.not_installed_in for d in entry.declared) or (entry.declared and not entry.installed):
        return DECLARED_NOT_INSTALLED if any_environment else DECLARED_NO_ENVIRONMENT
    return DECLARED_AND_INSTALLED


def _is_name(text: str) -> bool:
    """An unparsable line keeps its text as the name; only real package names become matrix rows."""
    return bool(text) and all(ch.isalnum() or ch in "-_." for ch in text)
