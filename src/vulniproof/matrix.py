"""The generated dependency matrix (BRD BR-10..BR-16; architecture §4h, AD-26..AD-32).

One matrix per project. This module builds it from a scan; writing it (main only) and comparing a feature
branch with it come on top. Step 1 (BR-15): the inventory, every package in every place it was found:
the environments (what really runs) and the requirement files (what is declared), with the flags

- *declared and installed*: in an environment and in at least one requirement file;
- *installed, pulled in by a declared package*: not in a requirement file, but a declared package of the same
  environment needs it (directly or through others): kept, nothing to do;
- *environment tooling*: pip, setuptools, wheel, not declared and not needed by a declared package: they come
  with the environment;
- *installed on its own, not declared*: in an environment, in no requirement file, and nothing declared needs it
  (an install from outside the requirement files, BR-12);
- *declared, not installed*: in a requirement file, in no scanned environment;
- *declared, no environment scanned*: the project has requirement files only.

Which files belong to which environment comes from settings.toml [environments] (`vulniproof init` asks for it).
An environment named there is checked against its own files only; one not named is checked against every file
of the project, and a file paired with no environment counts for the unnamed ones.
"""

from __future__ import annotations

import hashlib
import json
import os
import urllib.parse
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from typing import Literal

from packaging.markers import default_environment
from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.version import InvalidVersion, Version
from pydantic import BaseModel, ConfigDict, Field

from vulniproof.deps import TOOLING, _applies, _fits, _requirement
from vulniproof.http import HttpClient, HttpError
from vulniproof.model import AlsoMove, Finding, ScanResult
from vulniproof.names import normalize

Lookup = Callable[[str, str], "list[str] | None"]
"""(package, version) -> its Requires-Dist on PyPI; None: the look-up failed."""

PYPI_VERSION = "https://pypi.org/pypi/{name}/{version}/json"

DECLARED_AND_INSTALLED = "declared and installed"
INSTALLED_PULLED_IN = "installed, pulled in by a declared package"
INSTALLED_NOT_DECLARED = "installed on its own, not declared"
ENVIRONMENT_TOOLING = "environment tooling"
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
    flag: Literal["declared", "pulled in", "environment tooling", "on its own"] = Field(
        "on its own", description="this package in this environment, from the two fields above"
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
        for i in entry.installed:
            i.flag = (
                "declared"
                if i.declared_here
                else "pulled in"
                if i.pulled_in_by
                else "environment tooling"
                if entry.package in TOOLING
                else "on its own"
            )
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
    flags = {i.flag for i in entry.installed}
    if "on its own" in flags:
        return INSTALLED_NOT_DECLARED
    if any(d.not_installed_in for d in entry.declared) or (entry.declared and not entry.installed):
        return DECLARED_NOT_INSTALLED if any_environment else DECLARED_NO_ENVIRONMENT
    if "pulled in" in flags:
        return INSTALLED_PULLED_IN
    if "environment tooling" in flags:
        return ENVIRONMENT_TOOLING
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


class Move(BaseModel):
    """advise: moving `package` to its recommended version moves `other` too. Kept in the matrix, so a later scan
    (which runs no advise) keeps the group."""

    place: str
    package: str
    other: str
    reason: str


Readiness = Literal[
    "ready: pip proved the set installs",
    "breaks a tie: move the other package too",
    "blocked: see advise",
    "pip could not install the set",
    "no fix known",
    "not proved: pip could not decide (see the proof note)",
    "not proved: run vulniproof advise",
]


class Impact(BaseModel):
    """BR-13: one vulnerable package in one place, before any fix starts: its open ids, the group it moves with,
    the safe target, what moves with it, the proof, and what the fix touches in the matrix."""

    package: str
    version: str
    place: str = Field(description="the environment or requirement file")
    ids: list[str] = Field(description="the open vulnerability ids (canonical: CVE first)")
    severity: str = Field(description="the worst of them, as the advisory sources state it")
    kev: bool = Field(False, description="at least one is in CISA KEV")
    groups: list[str] = Field(default_factory=list, description="matrix groups the package moves with")
    target: str | None = Field(None, description="the safe target version; None: no fix known")
    target_from: Literal["advise", "osv", "none"] = Field(
        description="advise: the smallest safe step, checked against the rules and the matrix; osv: the version "
        "OSV says fixes every id (not checked: run advise); none: no fix known. advise with no target: blocked or no "
        "fix (advice_status)"
    )
    advice_status: str | None = Field(None, description="advise's status (RECOMMENDED, BLOCKED, ...); None: not run")
    moves: list[AlsoMove] = Field(default_factory=list, description="other packages that change with the fix")
    proof: str = Field("not run", description="pip's proof that the set installs: yes | no | not known | not run")
    proof_note: str = Field("", description="advise's note on the proof, e.g. why pip could not decide")
    impact: list[str] = Field(
        default_factory=list, description="what the fix touches in the matrix: ties it leaves, pins, group members"
    )
    readiness: Readiness


class Matrix(BaseModel):
    """The matrix content of one scan."""

    model_config = ConfigDict(populate_by_name=True)

    rows: list[InventoryRow] = Field(alias="packages", description="every package of the project")
    ties: list[Tie]
    groups: list[Group]
    moves: list[Move] = Field(default_factory=list, description="advise's also-move pairs in force")
    pairs: dict[str, list[str]] = Field(description="settings.toml [environments] used")
    lookups_failed: list[str] = Field(default_factory=list, description="PyPI look-ups that failed: ties unknown")
    impacts: list[Impact] = Field(
        default_factory=list, description="every vulnerable package by place: what its fix moves (BR-13)"
    )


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


def groups(ties: list[Tie], result: ScanResult, moves: list[Move] | None = None) -> list[Group]:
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
    for mv in moves or []:
        join(mv.place, mv.package, mv.other, mv.reason)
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


def build(
    result: ScanResult,
    pairs: dict[str, list[str]] | None = None,
    lookup: Lookup | None = None,
    before: list[Move] | None = None,
    impacts_before: list[Impact] | None = None,
) -> Matrix:
    """The matrix of one scan. `lookup`: PyPI for requirement-only packages (None: offline, those ties unknown).
    `before`: the also-move pairs of the matrix on file; used when this run has no advice (a scan), as long as
    both packages are still in that place."""
    rows = inventory(result, pairs)
    moves = [
        Move(place=a.location, package=a.package, other=m.package,
             reason=f"advise: {a.package} {a.recommended} moves {m.package} to {m.to}")
        for a in result.advice
        for m in a.also_move
    ]  # fmt: skip
    if not result.advice:
        here = {(i.environment, r.package) for r in rows for i in r.installed} | {
            (d.file, r.package) for r in rows for d in r.declared
        }
        moves = [m for m in before or [] if (m.place, m.package) in here and (m.place, m.other) in here]
    ties = _env_ties(result._graph)
    failed: list[str] = []
    if lookup is not None:
        more, failed = _pypi_ties(rows, lookup)
        ties += more
    ties.sort(key=lambda t: (t.where, t.package, t.requires))
    m = Matrix(
        rows=rows,
        ties=ties,
        groups=groups(ties, result, moves),
        moves=moves,
        pairs=dict(pairs or {}),
        lookups_failed=failed,
    )
    m.impacts = impacts(m, result, impacts_before)
    return m


def _newest(versions: list[str]) -> str | None:
    try:
        return max(versions, key=Version) if versions else None
    except InvalidVersion:
        return None


def impacts(m: Matrix, result: ScanResult, before: list[Impact] | None = None) -> list[Impact]:
    """BR-13, per vulnerable package and place. The target and what moves come from advise when it ran; a scan
    keeps the last advise result while the package and its version are the same (`before`); else OSV's fixed
    version, not checked. The impact is the install check of the target (and what moves with it) on the matrix."""
    advice = {(a.location, a.package): a for a in result.advice}
    old = {(i.place, i.package, i.version): i for i in before or []}
    envs = {i.environment for r in m.rows for i in r.installed}
    found: dict[tuple[str, str, str], list[Finding]] = {}
    for f in result.findings:
        for loc in f.locations:
            found.setdefault((loc, f.package, f.version), []).append(f)
    out: list[Impact] = []
    for (place, pkg, version), fs in sorted(found.items()):
        a, prev = advice.get((place, pkg)), old.get((place, pkg, version))
        imp = Impact(
            package=pkg,
            version=version,
            place=place,
            ids=sorted({f.id for f in fs}),
            severity=max(fs, key=lambda f: f.severity.rank).severity.value,
            kev=any(f.kev for f in fs),
            groups=[g.name for g in m.groups if pkg in g.packages and (not g.places or place in g.places)],
            target_from="none",
            readiness="no fix known",
        )
        if a is not None:
            imp.target, imp.target_from, imp.advice_status = a.recommended, "advise", a.status
            imp.moves, imp.proof, imp.proof_note = list(a.also_move), a.proof, a.proof_note
        elif prev is not None and prev.target_from == "advise":
            imp.target, imp.target_from, imp.advice_status = prev.target, "advise", prev.advice_status
            imp.moves, imp.proof, imp.proof_note = prev.moves, prev.proof, prev.proof_note
        else:
            fixes = [f.next_fix for f in fs if f.next_fix]
            imp.target = _newest(fixes) if len(fixes) == len(fs) else None
            imp.target_from = "osv" if imp.target else "none"
        tie = False
        if imp.target:
            moving = {pkg: imp.target, **{x.package: x.to for x in imp.moves}}
            check = install_check(m, place, moving) if place in envs else install_check(m, None, moving, file=place)
            imp.impact = [f"{c.kind}: {c.detail}" for c in check.conflicts]
            tie = any(c.kind == "tie" for c in check.conflicts)
        imp.readiness = (
            "blocked: see advise"
            if imp.advice_status == "BLOCKED"
            else "no fix known"
            if imp.target is None
            else "breaks a tie: move the other package too"
            if tie
            else "ready: pip proved the set installs"
            if imp.proof == "yes"
            else "pip could not install the set"
            if imp.proof == "no"
            else "not proved: pip could not decide (see the proof note)"
            if imp.proof == "not known"
            else "not proved: run vulniproof advise"
        )
        out.append(imp)
    return out


# ---------------------------------------------------------------- the files on main (BR-10, BR-14; AD-27)

SCHEMA: Literal["vulniproof-matrix/v1"] = "vulniproof-matrix/v1"
JSON_FILE = "matrix.json"
MD_FILE = "matrix.md"
APPROVAL = "approved when a maintainer commits this file on the main branch (BR-14)"


class Generated(BaseModel):
    """Who and what made this matrix. Not part of the content hash: the same content made again is unchanged."""

    by: str = Field(description="the git user (user.name) of the scanned project")
    at: str = Field(description="UTC, YYYY-MM-DD HH:MM")
    tool_version: str
    branch: str | None = Field(None, description="None: not a git work tree")
    commit: str | None = None
    dirty: bool | None = Field(None, description="uncommitted changes outside vulniproof/")
    main_branch: str
    approval: str = APPROVAL


class EnvironmentSummary(BaseModel):
    packages: int = 0
    declared: int = 0
    pulled_in: int = 0
    tooling: int = 0
    on_its_own: int = 0


class FileSummary(BaseModel):
    declared: int = 0
    not_installed: int = 0


class Summary(BaseModel):
    environments: dict[str, EnvironmentSummary]
    requirement_files: dict[str, FileSummary]
    ties: int
    ties_not_holding: int
    groups: int
    version_differs: int
    open_ids: int = Field(0, description="open vulnerability ids (one id in two places counts once)")
    vulnerable_packages: int = Field(0, description="package / place pairs with an open id")


ChangeKind = Literal[
    "added",
    "removed",
    "version changed",
    "newly on its own",
    "flag changed",
    "tie added",
    "tie removed",
    "tie no longer holds",
    "group added",
    "group removed",
    "group changed",
    "vulnerability added",
    "vulnerability closed",
    "impact changed",
]
CHANGE_ORDER: tuple[str, ...] = ChangeKind.__args__  # type: ignore[attr-defined]


class Change(BaseModel):
    """One difference between the matrix on file and this one (BR-11)."""

    kind: ChangeKind
    package: str = Field(description="the package; for a tie: 'package -> requires'; for a group: its name")
    where: str = Field(description="the environment or requirement file; for a group: its places")
    before: str = ""
    after: str = ""


class Changes(BaseModel):
    """What changed since the matrix this one replaces. Earlier changes: the git history of matrix.json."""

    since: str | None = Field(description="date of the matrix this one replaces (its generated.at); None: the first")
    since_commit: str | None = Field(None, description="the commit that matrix was generated at")
    items: list[Change] = Field(default_factory=list)


class MatrixDoc(Matrix):
    """vulniproof/matrix.json (schema vulniproof-matrix/v1): one per project, written on main only."""

    schema_: Literal["vulniproof-matrix/v1"] = Field(SCHEMA, alias="schema")
    project: str
    generated: Generated
    content_sha256: str = Field(
        description="sha256 of the content (everything but `generated`, `summary` and `changes`)"
    )
    summary: Summary
    changes: Changes | None = Field(None, description="what changed since the matrix this one replaced (BR-11)")


def content_hash(m: Matrix) -> str:
    """Over the Matrix fields only: who, when, the summary and the change list do not count."""
    body = Matrix.model_validate(m.model_dump()).model_dump(mode="json", by_alias=True)
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def summary(m: Matrix) -> Summary:
    envs: dict[str, EnvironmentSummary] = {}
    files: dict[str, FileSummary] = {}
    key = {
        "declared": "declared",
        "pulled in": "pulled_in",
        "environment tooling": "tooling",
        "on its own": "on_its_own",
    }
    for r in m.rows:
        for i in r.installed:
            e = envs.setdefault(i.environment, EnvironmentSummary())
            e.packages += 1
            setattr(e, key[i.flag], getattr(e, key[i.flag]) + 1)
        for d in r.declared:
            f = files.setdefault(d.file, FileSummary())
            f.declared += 1
            f.not_installed += bool(d.not_installed_in or (not r.installed and envs_scanned(m)))
    return Summary(
        environments=dict(sorted(envs.items())),
        requirement_files=dict(sorted(files.items())),
        ties=len(m.ties),
        ties_not_holding=sum(t.holds is False for t in m.ties),
        groups=len(m.groups),
        version_differs=sum(r.version_differs for r in m.rows),
        open_ids=len({v for i in m.impacts for v in i.ids}),
        vulnerable_packages=len(m.impacts),
    )


def envs_scanned(m: Matrix) -> bool:
    return any(r.installed for r in m.rows)


def document(m: Matrix, *, project: str, generated: Generated, changes: Changes | None = None) -> MatrixDoc:
    return MatrixDoc(
        **m.model_dump(),
        project=project,
        generated=generated,
        content_sha256=content_hash(m),
        summary=summary(m),
        changes=changes,
    )


def changes(before: MatrixDoc | None, now: Matrix) -> Changes:
    """The change list of BR-11: `now` against the matrix on file."""
    if before is None:
        return Changes(since=None)
    items: list[Change] = []

    def installed(m: Matrix) -> dict[tuple[str, str], Installed]:
        return {(i.environment, r.package): i for r in m.rows for i in r.installed}

    old_i, new_i = installed(before), installed(now)
    for key in sorted(old_i.keys() | new_i.keys()):
        where, pkg = key
        o, n = old_i.get(key), new_i.get(key)
        if o is None and n is not None:
            kind: ChangeKind = "newly on its own" if n.flag == "on its own" else "added"
            items.append(Change(kind=kind, package=pkg, where=where, before="not installed", after=n.version))
        elif n is None and o is not None:
            items.append(Change(kind="removed", package=pkg, where=where, before=o.version, after="not installed"))
        elif o is not None and n is not None:
            if o.version != n.version:
                items.append(
                    Change(kind="version changed", package=pkg, where=where, before=o.version, after=n.version)
                )
            if o.flag != n.flag:
                kind = "newly on its own" if n.flag == "on its own" else "flag changed"
                items.append(Change(kind=kind, package=pkg, where=where, before=o.flag, after=n.flag))

    def declared(m: Matrix) -> dict[tuple[str, str], str]:
        found: dict[tuple[str, str], list[str]] = {}
        for r in m.rows:
            for d in r.declared:
                found.setdefault((d.file, r.package), []).append(_spec(d) or "any version")
        return {k: ", ".join(sorted(v)) for k, v in found.items()}

    old_d, new_d = declared(before), declared(now)
    for where, pkg in sorted(old_d.keys() | new_d.keys()):
        o_spec, n_spec = old_d.get((where, pkg)), new_d.get((where, pkg))
        if o_spec is None:
            items.append(Change(kind="added", package=pkg, where=where, before="not declared", after=n_spec or ""))
        elif n_spec is None:
            items.append(Change(kind="removed", package=pkg, where=where, before=o_spec, after="not declared"))
        elif o_spec != n_spec:
            items.append(Change(kind="version changed", package=pkg, where=where, before=o_spec, after=n_spec))

    def ties(m: Matrix) -> dict[tuple[str, str, str, str], Tie]:
        return {(t.where, t.package, t.requires, t.limit): t for t in m.ties}

    old_t, new_t = ties(before), ties(now)
    for tkey in sorted(old_t.keys() | new_t.keys()):
        where, pkg, req, limit = tkey
        name = f"{pkg} -> {req}"
        ot, nt = old_t.get(tkey), new_t.get(tkey)
        if ot is None and nt is not None:
            items.append(Change(kind="tie added", package=name, where=where, after=f"`{limit}`"))
        elif nt is None and ot is not None:
            items.append(Change(kind="tie removed", package=name, where=where, before=f"`{limit}`"))
        if nt is not None and nt.holds is False and (ot is None or ot.holds is not False):
            items.append(Change(kind="tie no longer holds", package=name, where=where, after=f"`{limit}`"))

    old_g, new_g = {g.name: g for g in before.groups}, {g.name: g for g in now.groups}
    for name in sorted(old_g.keys() | new_g.keys()):
        og, ng = old_g.get(name), new_g.get(name)
        if og is None and ng is not None:
            items.append(
                Change(kind="group added", package=name, where=", ".join(ng.places), after=", ".join(ng.packages))
            )
        elif ng is None and og is not None:
            items.append(
                Change(kind="group removed", package=name, where=", ".join(og.places), before=", ".join(og.packages))
            )
        elif og is not None and ng is not None and (og.packages, og.places) != (ng.packages, ng.places):
            items.append(
                Change(
                    kind="group changed",
                    package=name,
                    where=", ".join(ng.places),
                    before=f"{', '.join(og.packages)} ({', '.join(og.places)})",
                    after=f"{', '.join(ng.packages)} ({', '.join(ng.places)})",
                )
            )

    def ids(m: Matrix) -> dict[tuple[str, str, str], str]:
        return {(i.place, i.package, v): i.version for i in m.impacts for v in i.ids}

    old_v, new_v = ids(before), ids(now)
    for place, pkg, vid in sorted(old_v.keys() | new_v.keys()):
        if (place, pkg, vid) not in old_v:
            items.append(Change(kind="vulnerability added", package=pkg, where=place, after=vid))
        elif (place, pkg, vid) not in new_v:
            items.append(Change(kind="vulnerability closed", package=pkg, where=place, before=vid))

    def plan(i: Impact) -> str:
        return f"target {i.target or 'none'} ({i.target_from}), {i.readiness}"

    old_imp = {(i.place, i.package, i.version): i for i in before.impacts}
    for imp in now.impacts:
        was = old_imp.get((imp.place, imp.package, imp.version))
        if was is not None and was.model_dump(exclude={"ids", "severity", "kev"}) != imp.model_dump(
            exclude={"ids", "severity", "kev"}
        ):
            items.append(
                Change(kind="impact changed", package=imp.package, where=imp.place, before=plan(was), after=plan(imp))
            )
    items.sort(key=lambda c: (CHANGE_ORDER.index(c.kind), c.where, c.package))
    return Changes(since=before.generated.at, since_commit=before.generated.commit, items=items)


def change_counts(ch: Changes) -> str:
    """'1 added, 2 version changed' in the fixed kind order; 'no change' when empty."""
    counts = {k: sum(c.kind == k for c in ch.items) for k in CHANGE_ORDER}
    return ", ".join(f"{n} {k}" for k, n in counts.items() if n) or "no change"


def read(folder: str) -> MatrixDoc | None:
    """The matrix on file; None: none, or not readable as vulniproof-matrix/v1."""
    path = os.path.join(folder, JSON_FILE)
    try:
        with open(path, encoding="utf-8") as fh:
            return MatrixDoc.model_validate_json(fh.read())
    except (OSError, ValueError):
        return None


def write(folder: str, doc: MatrixDoc) -> bool:
    """Writes matrix.json and matrix.md; False: the content on file is the same, nothing written."""
    old = read(folder)
    if old is not None and old.content_sha256 == doc.content_sha256:
        return False
    os.makedirs(folder, exist_ok=True)
    with open(os.path.join(folder, JSON_FILE), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(doc.model_dump_json(by_alias=True, indent=1) + "\n")
    with open(os.path.join(folder, MD_FILE), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(markdown(doc))
    return True


def _few(items: list[str], n: int = 3) -> str:
    return ", ".join(items[:n]) + (f" (+{len(items) - n})" if len(items) > n else "")


def markdown(doc: MatrixDoc) -> str:
    """matrix.md, the layout the owner approved on 2026-12-13 (CIP sample)."""
    g = doc.generated
    envs = list(doc.summary.environments)
    pair_text = "; ".join(f"`{e}`: {', '.join(f'`{f}`' for f in fs)}" for e, fs in sorted(doc.pairs.items()))
    if unpaired := [e for e in envs if e not in doc.pairs]:
        pair_text += ("; " if pair_text else "") + ", ".join(f"`{e}`" for e in unpaired)
        pair_text += ": not paired, every requirement file counts"
    where = f"`{g.branch}` @ `{(g.commit or '')[:7]}`" if g.branch else "not a git work tree"
    lines = [
        f"# Dependency matrix: {doc.project}",
        "",
        "| | |",
        "| --- | --- |",
        f"| Generated by | {g.by} (git user) |",
        f"| Branch / commit | {where}{' (uncommitted changes)' if g.dirty else ''} |",
        f"| Main branch | `{g.main_branch}` |",
        f"| Date | {g.at} |",
        f"| vulniproof | {g.tool_version} |",
        f"| Content hash | `sha256:{doc.content_sha256[:16]}…` (full in matrix.json) |",
        f"| Environments and their files | {pair_text or 'no environment scanned'} |",
        f"| Approval | {g.approval} |",
        "",
        "Flags: **declared** = in a requirement file of that environment; **pulled in** = not declared, but a declared",
        "package needs it (directly or through others): nothing to do; **environment tooling** = pip, setuptools,",
        "wheel, which come with the environment; **on its own** = not declared and nothing declared needs it (an",
        "install from outside the requirement files); **not installed** = declared, missing in the environment.",
        "",
    ]
    if (ch := doc.changes) is not None:
        lines += ["## Changes since the last matrix", ""]
        if ch.since is None:
            lines.append("This is the first matrix of the project: nothing to compare with.")
        else:
            at = f" (`{ch.since_commit[:7]}`)" if ch.since_commit else ""
            lines.append(
                f"Since the matrix of {ch.since}{at}: {change_counts(ch)}. "
                "Earlier changes: the git history of `matrix.json`."
            )
            if ch.items:
                lines += ["", "| Change | Package | Where | Before | After |", "| --- | --- | --- | --- | --- |"]
                lines += [f"| {c.kind} | {c.package} | `{c.where}` | {c.before} | {c.after} |" for c in ch.items]
        lines.append("")
    lines += ["## 1. Summary", ""]
    if envs:
        lines += ["| Environment | Packages | Declared | Pulled in | Tooling | On its own |",
                  "| --- | ---: | ---: | ---: | ---: | ---: |"]  # fmt: skip
        for e, c in doc.summary.environments.items():
            lines.append(f"| `{e}` | {c.packages} | {c.declared} | {c.pulled_in} | {c.tooling} | {c.on_its_own} |")
        lines.append("")
    if doc.summary.requirement_files:
        lines += ["| Requirement file | Packages declared | Not installed |", "| --- | ---: | ---: |"]
        lines += [f"| `{f}` | {c.declared} | {c.not_installed} |" for f, c in doc.summary.requirement_files.items()]
        lines.append("")
    s = doc.summary
    lines += [
        f"Ties: {s.ties} ({s.ties_not_holding} not holding). Move-together groups: {s.groups}. "
        f"Open vulnerability ids: {s.open_ids}, in {s.vulnerable_packages} package / place pair(s) (section 5).",
        "",
    ]
    if doc.lookups_failed:
        lines += [f"PyPI look-ups that failed (their ties are not known): {', '.join(doc.lookups_failed)}.", ""]

    lines += ["## 2. Needs a look", "", "### 2.1 Installed on its own, not declared", ""]
    own = sorted((i.environment, r.package, i.version) for r in doc.rows for i in r.installed if i.flag == "on its own")
    if own:
        lines += ["| Environment | Package | Version |", "| --- | --- | --- |"]
        lines += [f"| `{e}` | {p} | {v} |" for e, p, v in own]
    else:
        lines.append("None.")
    lines += ["", "### 2.2 Declared, not installed", ""]
    missing = sorted(
        (d.file, d.line or 0, r.package, ", ".join(f"`{e}`" for e in d.not_installed_in) or "every environment")
        for r in doc.rows
        for d in r.declared
        if d.not_installed_in or (not r.installed and envs)
    )
    if missing:
        lines += ["| Requirement file | Line | Package | Missing in |", "| --- | ---: | --- | --- |"]
        lines += [f"| `{f}` | {ln or ''} | {p} | {w} |" for f, ln, p, w in missing]
    else:
        lines.append("None." if envs else "No environment was scanned: nothing to compare with.")
    lines += ["", "### 2.3 Pin differs from what is installed", ""]
    differ = [r for r in doc.rows if r.version_differs]
    if differ:
        lines += ["| Package | Pinned | Installed |", "| --- | --- | --- |"]
        for r in differ:
            pins = ", ".join(f"{d.version} (`{d.file}`:{d.line})" for d in r.declared if d.pinned)
            lines.append(
                f"| {r.package} | {pins} | {', '.join(f'{i.version} (`{i.environment}`)' for i in r.installed)} |"
            )
    else:
        lines.append("None.")
    lines += ["", "### 2.4 Ties that do not hold (an installed version outside a range another package needs)", ""]
    bad = [t for t in doc.ties if t.holds is False]
    if bad:
        lines += ["| Where | Package | Needs | Range |", "| --- | --- | --- | --- |"]
        lines += [f"| `{t.where}` | {t.package} {t.version} | {t.requires} | `{t.limit}` |" for t in bad]
    else:
        lines.append("None: every known version is inside the ranges the other packages need.")

    lines += ["", "## 3. Move-together groups", "",
              "Changing one package of a group means changing the others in the same step.", ""]  # fmt: skip
    if doc.groups:
        lines += ["| Group | Packages | Where | Why |", "| --- | --- | --- | --- |"]
        ver: dict[tuple[str, str], str] = {(i.environment, r.package): i.version for r in doc.rows for i in r.installed}
        ver.update({(d.file, r.package): d.version for r in doc.rows for d in r.declared if d.version})
        for grp in doc.groups:
            pk = ", ".join(
                f"{p} {' / '.join(sorted({ver[(pl, p)] for pl in grp.places if (pl, p) in ver}))}".strip()
                for p in grp.packages
            )
            where = ", ".join(f"`{p}`" for p in grp.places) or "everywhere (team rule)"
            lines.append(f"| {grp.name} | {pk} | {where} | {_few(grp.reasons, 2)} |")
    else:
        lines.append("None: no package here must move with another.")

    tight_by: dict[tuple[str, str], list[str]] = {}
    for t in doc.ties:
        if t.tight:
            tight_by.setdefault((t.where, t.requires), []).append(f"{t.package} `{t.limit}`")
    lines += ["", "## 4. Packages by environment", ""]
    if not envs:
        lines += ["No environment was scanned. Declared packages:", "",
                  "| Package | Declared in | Tight limits on it |", "| --- | --- | --- |"]  # fmt: skip
        for r in doc.rows:
            decl = _few([f"`{d.file}`:{d.line} {_spec(d)}".strip() for d in r.declared], 2)
            limits = _few([x for d in r.declared for x in tight_by.get((d.file, r.package), [])], 2)
            lines.append(f"| {r.package} | {decl} | {limits} |")
        lines.append("")
    for n, e in enumerate(envs, 1):
        lines += [
            f"### 4.{n} `{e}`",
            "",
            "| Package | Version | Flag | Declared in | Pulled in by | Tight limits on it |",
        ]
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for r in doc.rows:
            for i in r.installed:
                if i.environment != e:
                    continue
                decl = (
                    _few([f"`{d.file}`:{d.line} {_spec(d)}".strip() for d in r.declared], 2) if i.declared_here else ""
                )
                flag = "**on its own**" if i.flag == "on its own" else i.flag
                limits = _few(tight_by.get((e, r.package), []), 2)
                lines.append(f"| {r.package} | {i.version} | {flag} | {decl} | {_few(i.pulled_in_by)} | {limits} |")
        lines.append("")
    lines += ["## 5. Open vulnerabilities: what a fix moves", "",
              "For each vulnerable package: the safe target, what moves with it, pip's proof, and what the fix "
              "touches in this matrix. *advise*: the smallest safe step, checked against the rules and the matrix; "
              "*osv*: the version that fixes every id, not checked (run `vulniproof advise`).", ""]  # fmt: skip
    if doc.impacts:
        lines += [
            "| Package | Where | Ids | Worst | KEV | Group | Safe target | Moves with it | Proof | Fix touches | "
            "Readiness |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
        for imp in doc.impacts:
            target = f"{imp.target} ({imp.target_from})" if imp.target else "none"
            moves = _few([f"{x.package} {x.version} -> {x.to}" for x in imp.moves], 3)
            lines.append(
                f"| {imp.package} {imp.version} | `{imp.place}` | {_few(imp.ids, 3)} | {imp.severity} | "
                f"{'yes' if imp.kev else ''} | {', '.join(imp.groups)} | {target} | {moves} | {imp.proof} | "
                f"{_few(imp.impact, 2)} | {imp.readiness} |"
            )
    else:
        lines.append("None: no open vulnerability id in this project.")
    lines.append("")
    lines += ["## 6. Everything else", "",
              f"All {len(doc.ties)} ties (every range, also the loose ones), the full hash and every field:",
              f"`matrix.json` (schema `{SCHEMA}`).", ""]  # fmt: skip
    return "\n".join(lines)


def _spec(d: Declared) -> str:
    if d.pinned and d.version:
        return f"=={d.version}"
    return f">={d.version}" if d.version else ""


# ---------------------------------------------------------------- before an install (BR-12, VP-105)


class Conflict(BaseModel):
    """Something in the matrix that an install would break. Advice only: the install goes ahead (BR-41)."""

    kind: Literal["tie", "pin", "group"]
    package: str = Field(description="the package the install moves")
    to: str = Field(description="the version the install puts in")
    other: str = Field(description="tie: the installed package that needs it; pin: file:line; group: its name")
    detail: str
    advice: str


class InstallCheck(BaseModel):
    """What an install changes in one environment of the matrix, and what it conflicts with."""

    environment: str | None = Field(description="the matrix environment installed into; None: not in the matrix")
    changes: list[Change] = Field(default_factory=list, description="added / version changed in that environment")
    conflicts: list[Conflict] = Field(default_factory=list)


def _inside(version: str, limit: str) -> bool | None:
    if limit == "any version":
        return True
    try:
        return SpecifierSet(limit).contains(Version(version), prereleases=True)
    except (InvalidVersion, ValueError):
        return None


def install_check(
    doc: Matrix, environment: str | None, resolved: dict[str, str], *, file: str | None = None
) -> InstallCheck:
    """`resolved`: what pip would install, name -> version. Compares it with the matrix on file: in
    `environment` (a matrix environment, or None when the install goes elsewhere) what is added or moved, which
    installed packages need a moved one inside a range it leaves (ties), which pins it moves away from, and
    which move-together groups it splits. `file`: the same for a requirement file (its declared versions and its
    ties from PyPI) instead of an environment; pins are then checked in every file."""
    place = environment if file is None else file
    if file is None:
        current = {r.package: i.version for r in doc.rows for i in r.installed if i.environment == environment}
    else:
        current = {r.package: d.version for r in doc.rows for d in r.declared if d.file == file and d.version}
    changes: list[Change] = []
    moved: dict[str, str] = {}
    where = place or "-"
    for name, version in sorted(resolved.items()):
        old = current.get(name)
        if old is None:
            changes.append(Change(kind="added", package=name, where=where, before="not installed", after=version))
            moved[name] = version
        elif old != version:
            changes.append(Change(kind="version changed", package=name, where=where, before=old, after=version))
            moved[name] = version
    conflicts: list[Conflict] = []
    if place is not None:
        for t in doc.ties:
            if t.where != place or t.requires not in moved or t.package in moved:
                continue
            to = moved[t.requires]
            if _inside(to, t.limit) is False:
                conflicts.append(Conflict(
                    kind="tie", package=t.requires, to=to, other=t.package,
                    detail=f"{t.package} {t.version} ({'installed' if file is None else 'declared'}) needs "
                    f"{t.requires} `{t.limit}`",
                    advice=f"keep {t.requires} inside `{t.limit}` (add \"{t.requires}{t.limit}\" to the install), "
                    f"or move {t.package} to a version that accepts {t.requires} {to}",
                ))  # fmt: skip
    files = doc.pairs.get(environment or "", None) if file is None else None
    for r in doc.rows:
        new = moved.get(r.package)
        if new is None:
            continue
        for d in r.declared:
            if d.pinned and d.version and (files is None or d.file in files) and not _same(d.version, new):
                conflicts.append(Conflict(
                    kind="pin", package=r.package, to=new, other=f"{d.file}:{d.line}" if d.line else d.file,
                    detail=f"{d.file} pins {r.package}=={d.version}",
                    advice=f"change the pin to =={new} in {d.file} if you keep this install, or install "
                    f"{r.package}=={d.version}",
                ))  # fmt: skip
    tied = {(c.package, c.other) for c in conflicts if c.kind == "tie"}
    for g in doc.groups:
        if place is None or (g.places and place not in g.places):
            continue
        moving = [p for p in g.packages if p in moved]
        staying = [p for p in g.packages if p in current and p not in moved]
        staying = [p for p in staying if not any((m, p) in tied for m in moving)]
        if moving and staying:
            conflicts.append(Conflict(
                kind="group", package=", ".join(moving), to=", ".join(moved[p] for p in moving), other=g.name,
                detail=f"group {g.name} moves together ({_few(g.reasons, 2)}); this install leaves "
                f"{', '.join(staying)} as they are",
                advice=f"move {', '.join(staying)} in the same step (vulniproof advise shows the versions), "
                "or leave the group as it is",
            ))  # fmt: skip
    conflicts.sort(key=lambda c: (("tie", "pin", "group").index(c.kind), c.package, c.other))
    return InstallCheck(environment=environment, changes=changes, conflicts=conflicts)


# ---------------------------------------------------------------- a feature branch against main (BR-16, VP-106)

Verdict = Literal["compatible", "compatible, with warnings", "not compatible"]


class BranchCheck(BaseModel):
    """A branch's dependencies against the matrix committed on main. Recorded in the branch's run (run.json)."""

    verdict: Verdict
    against: str = Field(description="the matrix compared with: git ref, its commit, and the matrix's date")
    reasons: list[str] = Field(default_factory=list, description="why not compatible: a tie the branch breaks")
    warnings: list[str] = Field(default_factory=list, description="worth a look, not a conflict")
    changes: list[Change] = Field(default_factory=list, description="what the branch changes against main")


def _pin(spec: str) -> str | None:
    """'==2.0' -> '2.0'; anything else (a range, several declarations) -> None."""
    return spec[2:] if spec.startswith("==") and "," not in spec else None


def branch_check(main: MatrixDoc, branch: Matrix, against: str) -> BranchCheck:
    """Not compatible: the branch moves a package (installed, or its pin) outside a range another package needs
    in the same place on main, or a tie that holds on main does not hold on the branch. Warnings: a group split,
    a package installed on its own, a pin that differs from what is installed."""
    items = changes(main, branch).items
    envs = {i.environment for m in (main, branch) for r in m.rows for i in r.installed}
    moved: dict[str, dict[str, str]] = {}
    for c in items:
        if c.kind not in ("added", "version changed"):
            continue
        version = c.after if c.where in envs else _pin(c.after)
        if version:
            moved.setdefault(c.where, {})[c.package] = version
    for env in envs:  # a pin changed in a file of the environment: the environment gets it at the next install
        files = main.pairs.get(env) or branch.pairs.get(env)
        for place, pkgs in list(moved.items()):
            if place not in envs and (files is None or place in files):
                for name, version in pkgs.items():
                    moved.setdefault(env, {}).setdefault(name, version)
    reasons: dict[tuple[str, str, str], str] = {}
    for t in main.ties:
        m = moved.get(t.where, {})
        if t.requires in m and t.package not in m and _inside(m[t.requires], t.limit) is False:
            reasons[(t.where, t.package, t.requires)] = (
                f"`{t.where}`: the branch moves {t.requires} to {m[t.requires]}, outside `{t.limit}` that "
                f"{t.package} {t.version} needs (matrix on main)"
            )
    have = {(i.environment, r.package): i.version for r in branch.rows for i in r.installed}
    have.update({(d.file, r.package): d.version for r in branch.rows for d in r.declared if d.pinned and d.version})
    broken = {(t.where, t.package, t.requires): t for t in branch.ties if t.holds is False}
    for c in items:
        if c.kind == "tie no longer holds":
            pkg, _, req = c.package.partition(" -> ")
            bt = broken.get((c.where, pkg, req))
            who = f"{pkg} {bt.version}" if bt else pkg
            got = have.get((c.where, req))
            reasons.setdefault(
                (c.where, pkg, req),
                f"`{c.where}`: {who} needs {req} {c.after}; the branch has {req} {got or '(version not known)'}",
            )
    warnings: list[str] = []
    for g in main.groups:
        for place in g.places or sorted(moved):
            m = moved.get(place, {})
            here = {r.package for r in branch.rows for i in r.installed if i.environment == place} | {
                r.package for r in branch.rows for d in r.declared if d.file == place
            }
            moving = [p for p in g.packages if p in m]
            staying = [p for p in g.packages if p in here and p not in m]
            if moving and staying:
                warnings.append(
                    f"`{place}`: group {g.name} moves together; the branch moves {', '.join(moving)} but not "
                    f"{', '.join(staying)}"
                )
    for c in items:
        if c.kind == "newly on its own":
            warnings.append(f"`{c.where}`: {c.package} {c.after} is installed on its own (in no requirement file)")
    old_differs = {r.package for r in main.rows if r.version_differs}
    warnings += [
        f"{r.package}: a pin differs from what is installed (reinstall the environment, or fix the pin)"
        for r in branch.rows
        if r.version_differs and r.package not in old_differs
    ]
    verdict: Verdict = "not compatible" if reasons else "compatible, with warnings" if warnings else "compatible"
    return BranchCheck(
        verdict=verdict, against=against, reasons=sorted(reasons.values()), warnings=warnings, changes=items
    )
