"""The generated dependency matrix (BRD BR-10..BR-16; architecture §4h, AD-26..AD-32).

One matrix per project. This module builds it from a scan; writing it (main only) and comparing a feature
branch with it come on top. Step 1 (BR-15): the inventory, every package in every place it was found:
the environments (what really runs) and the requirement files (what is declared), with the flags

- *declared and installed*: in an environment and in at least one requirement file;
- *installed, pulled in by a declared package*: not in a requirement file, but a declared package of the same
  environment needs it (directly or through others): kept, nothing to do;
- *installed on its own, not declared*: in an environment, in no requirement file, and nothing declared needs it
  (an install from outside the requirement files, BR-12);
- *declared, not installed*: in a requirement file, in no scanned environment;
- *declared, no environment scanned*: the project has requirement files only.

Which files belong to which environment comes from settings.toml [environments] (`vulniproof init` asks for it).
An environment named there is checked against its own files only; one not named is checked against every file
of the project, and a file paired with no environment counts for the unnamed ones.
"""

from __future__ import annotations

import urllib.parse
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from typing import Literal

from packaging.markers import default_environment
from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.version import InvalidVersion, Version
from pydantic import BaseModel, Field

from vulniproof.deps import TOOLING, _applies, _fits, _requirement
from vulniproof.http import HttpClient, HttpError
from vulniproof.model import ScanResult
from vulniproof.names import normalize

Lookup = Callable[[str, str], "list[str] | None"]
"""(package, version) -> its Requires-Dist on PyPI; None: the look-up failed."""

PYPI_VERSION = "https://pypi.org/pypi/{name}/{version}/json"

DECLARED_AND_INSTALLED = "declared and installed"
INSTALLED_PULLED_IN = "installed, pulled in by a declared package"
INSTALLED_NOT_DECLARED = "installed on its own, not declared"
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
    pulled_in_by: list[str] = Field(
        default_factory=list,
        description="not declared here: the declared packages of this environment that need it, directly or through "
        "others (empty: installed on its own)",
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
            and (seen := [v for e, v in have.items() if covers(e, d.file)])
            and not any(_same(d.version, v) for v in seen)
            for d in entry.declared
        )
    _pulled_in(rows, result._graph)
    for entry in rows.values():
        entry.status = _status(entry, bool(envs))
    return [rows[name] for name in sorted(rows)]


def _pulled_in(rows: dict[str, InventoryRow], graph: dict[str, dict[str, dict[str, object]]]) -> None:
    """For each package installed but not declared in an environment: the declared packages that need it there."""
    declared: dict[str, set[str]] = {env: set() for env in graph}
    for entry in rows.values():
        for i in entry.installed:
            if i.declared_here and i.environment in declared:
                declared[i.environment].add(entry.package)
    needs = {env: {d: _needs(packages, d) for d in declared[env]} for env, packages in graph.items()}
    for entry in rows.values():
        for i in entry.installed:
            if not i.declared_here and i.environment in needs:
                reach = needs[i.environment]
                i.pulled_in_by = sorted(d for d, got in reach.items() if entry.package in got)


def _needs(packages: dict[str, dict[str, object]], start: str) -> set[str]:
    """Every installed package `start` needs, directly or through others, following the extras a requirement asks
    for (jupyter-events needs jsonschema[format-nongpl], and that extra needs webcolors)."""
    seen: set[tuple[str, frozenset[str]]] = set()
    found: set[str] = set()
    todo = [(start, frozenset[str]())]
    while todo:
        name, extras = todo.pop()
        if (name, extras) in seen or name not in packages:
            continue
        seen.add((name, extras))
        texts = packages[name].get("requires")
        for text in texts if isinstance(texts, list) else []:
            req = _requirement(str(text))
            if req is None or not _applies_with(req, extras) or (dep := normalize(req.name)) not in packages:
                continue
            found.add(dep)
            todo.append((dep, frozenset(normalize(e) for e in req.extras)))
    found.discard(start)
    return found


def _applies_with(req: Requirement, extras: frozenset[str]) -> bool:
    if req.marker is None:
        return True
    env: dict[str, str] = {k: str(v) for k, v in default_environment().items()}
    for extra in ("", *sorted(extras)):
        try:
            if req.marker.evaluate({**env, "extra": extra}):
                return True
        except Exception:  # an unknown marker variable: count it as applying (the safe reading)
            return True
    return False


def _same(pin: str, installed: str) -> bool:
    """`==pin` accepts the installed version (PEP 440: 2.6.0 accepts 2.6.0+cpu)."""
    try:
        return SpecifierSet(f"=={pin}").contains(Version(installed), prereleases=True)
    except (InvalidVersion, ValueError):
        return pin == installed


def _status(entry: InventoryRow, any_environment: bool) -> str:
    """The flag that needs action comes first: a package running somewhere that nothing declared needs."""
    if any(not i.declared_here and not i.pulled_in_by for i in entry.installed):
        return INSTALLED_NOT_DECLARED
    if any(d.not_installed_in for d in entry.declared) or (entry.declared and not entry.installed):
        return DECLARED_NOT_INSTALLED if any_environment else DECLARED_NO_ENVIRONMENT
    if any(not i.declared_here for i in entry.installed):
        return INSTALLED_PULLED_IN
    return DECLARED_AND_INSTALLED


def _is_name(text: str) -> bool:
    """An unparsable line keeps its text as the name; only real package names become matrix rows."""
    return bool(text) and all(ch.isalnum() or ch in "-_." for ch in text)


# ---------------------------------------------------------------- ties and groups (BR-10, step 2)


class Tie(BaseModel):
    """`package` requires `requires` within `limit`, in one place."""

    package: str
    version: str = Field(description="the version of `package` that states the limit")
    requires: str
    limit: str = Field(description="the version range, e.g. '>=0.21,<0.22'; 'any version' when none")
    where: str = Field(description="the environment, or the requirement file when the tie comes from PyPI")
    source: Literal["installed", "pypi"] = Field(
        description="installed: the environment's own metadata (offline); pypi: PyPI requires_dist of the declared "
        "version (a requirement-only package, D4)"
    )
    holds: bool | None = Field(
        description="the version of `requires` in that place is inside the limit; None: its version is not known"
    )
    tight: bool = Field(description="an exact pin or one release series (e.g. ==2.5.1, ~=4.4, >=0.21,<0.22)")


class Group(BaseModel):
    """Packages that move together: changing one means changing the others."""

    name: str
    packages: list[str]
    places: list[str] = Field(description="environments or requirement files; empty: everywhere (team rule)")
    reasons: list[str]


class Matrix(BaseModel):
    """The matrix content of one scan (the file, its header and its history come with VP-103)."""

    rows: list[InventoryRow]
    ties: list[Tie]
    groups: list[Group]
    pairs: dict[str, list[str]] = Field(description="settings.toml [environments] used")
    lookups_failed: list[str] = Field(default_factory=list, description="PyPI look-ups that failed: ties unknown")


def tight(spec: str | SpecifierSet) -> bool:
    """An exact pin or one minor series: ==2.5.1, ===x, ==2.5.*, ~=4.4.0, >=0.21,<0.22. Not tight: ~=3.0 or ==3.*
    (a whole major series), >=2.0,<3."""
    spec = SpecifierSet(str(spec))
    for s in spec:
        parts = len(s.version.removesuffix(".*").split("."))
        if s.operator == "===" or (s.operator == "==" and (not s.version.endswith(".*") or parts >= 2)):
            return True
        if s.operator == "~=" and parts >= 3:
            return True
    low = [s for s in spec if s.operator in (">=", ">")]
    high = [s for s in spec if s.operator in ("<", "<=")]
    if not (low and high):
        return False
    try:
        lo, hi = Version(low[0].version).release, Version(high[0].version).release
    except InvalidVersion:
        return False
    lo, hi = (*lo, 0)[:2], (*hi, 0)[:2]
    return hi[0] == lo[0] and hi[1] <= lo[1] + 1


def pypi_lookup(http: HttpClient) -> Lookup:
    """Requires-Dist of one version from PyPI, kept for the run."""
    seen: dict[tuple[str, str], list[str] | None] = {}

    def lookup(name: str, version: str) -> list[str] | None:
        if (name, version) not in seen:
            url = PYPI_VERSION.format(name=urllib.parse.quote(name, safe=""), version=urllib.parse.quote(version))
            try:
                doc = http.get_json(url)
                info = doc.get("info") if isinstance(doc, dict) else None
                rd = info.get("requires_dist") if isinstance(info, dict) else None
                seen[(name, version)] = [str(r) for r in rd] if isinstance(rd, list) else []
            except HttpError:
                seen[(name, version)] = None
        return seen[(name, version)]

    return lookup


def _env_ties(graph: dict[str, dict[str, dict[str, object]]]) -> list[Tie]:
    out = []
    for env, packages in graph.items():
        for name, entry in packages.items():
            texts = entry.get("requires")
            for text in texts if isinstance(texts, list) else []:
                req = _requirement(str(text))
                if req is None or not _applies(req) or (dep := normalize(req.name)) not in packages or dep == name:
                    continue
                out.append(
                    Tie(
                        package=name,
                        version=str(entry.get("version", "")),
                        requires=dep,
                        limit=str(req.specifier) or "any version",
                        where=env,
                        source="installed",
                        holds=_fits(req, str(packages[dep].get("version", ""))),
                        tight=tight(req.specifier),
                    )
                )
    return out


def _pypi_ties(rows: list[InventoryRow], lookup: Lookup) -> tuple[list[Tie], list[str]]:
    """Ties of packages declared in requirement files and installed nowhere, between declared packages (D4)."""
    declared: dict[str, dict[str, Declared]] = {}
    for row in rows:
        for d in row.declared:
            declared.setdefault(d.file, {}).setdefault(row.package, d)
    asks = sorted({(row.package, d.version) for row in rows if not row.installed for d in row.declared if d.version})
    with ThreadPoolExecutor(max_workers=8) as pool:
        answers = dict(zip(asks, pool.map(lambda a: lookup(*a), asks), strict=True))
    failed = [f"PyPI {name} {version}" for (name, version), got in answers.items() if got is None]
    out = []
    for file, here in declared.items():
        for name, d in here.items():
            for text in answers.get((name, d.version or "")) or []:
                req = _requirement(text)
                if req is None or not _applies(req) or (dep := normalize(req.name)) not in here or dep == name:
                    continue
                other = here[dep]
                out.append(
                    Tie(
                        package=name,
                        version=d.version or "",
                        requires=dep,
                        limit=str(req.specifier) or "any version",
                        where=file,
                        source="pypi",
                        holds=_fits(req, other.version) if other.pinned and other.version else None,
                        tight=tight(req.specifier),
                    )
                )
    return out, failed


def groups(ties: list[Tie], result: ScanResult) -> list[Group]:
    """Move-together groups: tight ties (not tooling), advise's also-move sets, and the team's groups (D5)."""
    parent: dict[tuple[str, str], tuple[str, str]] = {}
    why: dict[tuple[str, str], set[str]] = {}

    def find(x: tuple[str, str]) -> tuple[str, str]:
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def join(place: str, a: str, b: str, reason: str) -> None:
        ra, rb = find((place, a)), find((place, b))
        parent[ra] = rb
        why.setdefault(rb, set()).update(why.pop(ra, set()) if ra != rb else set())
        why[rb].add(reason)

    for t in ties:
        if t.tight and t.package not in TOOLING and t.requires not in TOOLING:
            join(t.where, t.package, t.requires, f"{t.package} requires {t.requires} {t.limit}")
    for a in result.advice:
        for m in a.also_move:
            join(a.location, a.package, m.package, f"advise: {a.package} {a.recommended} moves {m.package} to {m.to}")
    members: dict[tuple[str, str], list[str]] = {}
    for place, name in list(parent):
        members.setdefault(find((place, name)), []).append(name)
    merged: dict[frozenset[str], Group] = {}
    for root, found in members.items():
        key = frozenset(found)
        g = merged.setdefault(key, Group(name="", packages=sorted(found), places=[], reasons=[]))
        g.places = sorted({*g.places, root[0]})
        g.reasons = sorted({*g.reasons, *why.get(root, set())})
    out = list(merged.values())
    for g in out:
        g.name = f"tied-{g.packages[0]}"
    if result.matrix:
        for name, mg in sorted(result.matrix.groups.items()):
            out.append(Group(name=name, packages=sorted(mg.packages), places=sorted(mg.locations),
                             reasons=["team rule (vulniproof/matrix.toml)"]))  # fmt: skip
    names: set[str] = set()
    for g in sorted(out, key=lambda g: (g.name, g.packages, g.places)):
        base, n = g.name, 2
        while g.name in names:
            g.name, n = f"{base}-{n}", n + 1
        names.add(g.name)
    return sorted(out, key=lambda g: g.name)


def build(result: ScanResult, pairs: dict[str, list[str]] | None = None, lookup: Lookup | None = None) -> Matrix:
    """The matrix of one scan. `lookup`: PyPI for requirement-only packages (None: offline, those ties unknown)."""
    rows = inventory(result, pairs)
    ties = _env_ties(result._graph)
    failed: list[str] = []
    if lookup is not None:
        more, failed = _pypi_ties(rows, lookup)
        ties += more
    ties.sort(key=lambda t: (t.where, t.package, t.requires))
    return Matrix(rows=rows, ties=ties, groups=groups(ties, result), pairs=dict(pairs or {}), lookups_failed=failed)
