"""Dependency context of each finding, and the order to fix them in (architecture §4b).

A fix is chosen knowing what needs the package (and with which version limit), what the package needs, where else
the same package is, and which other findings it is tied to. The facts come from an installed virtual environment's
metadata (`Requires-Dist`, read from its files; its Python is never run). A requirement, pyproject or lock file holds
no such metadata: its findings say `known: false` and point to scanning the environment.

Nothing here goes online and nothing changes a finding's severity, deadline or policy result.
"""

from __future__ import annotations

from collections.abc import Iterable

from packaging.markers import default_environment
from packaging.requirements import InvalidRequirement, Requirement
from packaging.version import InvalidVersion, Version

from vulniproof.model import Dependencies, Finding, FixStep, MatrixInfo, RequiredBy, ScanResult, Severity
from vulniproof.names import normalize

# location -> normalised name -> {"version": str, "requires": [Requires-Dist strings]}
Graph = dict[str, dict[str, dict[str, object]]]

TOOLING = frozenset({"pip", "setuptools", "wheel"})  # environment tooling: never ties two findings together


def _requirement(text: str) -> Requirement | None:
    try:
        return Requirement(text)
    except InvalidRequirement:
        return None


def _applies(req: Requirement) -> bool:
    """False: only with an extra nobody asked for, or not on this platform / Python (read with this Python)."""
    if req.marker is None:
        return True
    env: dict[str, str] = {k: str(v) for k, v in default_environment().items()}
    env["extra"] = ""
    try:
        return bool(req.marker.evaluate(env))
    except Exception:  # an unknown marker variable: count it as applying (the safe reading)
        return True


def _fits(req: Requirement, version: str) -> bool:
    if not str(req.specifier):
        return True
    try:
        return req.specifier.contains(Version(version), prereleases=True)
    except InvalidVersion:
        return False


def _requires(entry: dict[str, object]) -> list[Requirement]:
    texts = entry.get("requires")
    if not isinstance(texts, list):
        return []
    return [r for t in texts if isinstance(t, str) and (r := _requirement(t)) is not None]


def direct(env: dict[str, dict[str, object]]) -> dict[str, set[str]]:
    """name -> the installed names it requires itself (requirements that apply)."""
    return {
        name: {normalize(r.name) for r in _requires(entry) if _applies(r) and normalize(r.name) in env}
        for name, entry in env.items()
    }


def _reach(edges: dict[str, set[str]]) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for start in edges:
        seen: set[str] = set()
        todo = list(edges[start])
        while todo:
            x = todo.pop()
            if x not in seen:
                seen.add(x)
                todo += edges.get(x, ())
        out[start] = seen
    return out


def required_by(env: dict[str, dict[str, object]], package: str, fix: str | None) -> list[RequiredBy]:
    out = []
    for name, entry in sorted(env.items()):
        for r in _requires(entry):
            if normalize(r.name) != package:
                continue
            out.append(
                RequiredBy(
                    package=name,
                    version=str(entry.get("version", "")),
                    limit=str(r.specifier) or "any version",
                    applies=_applies(r),
                    fix_fits=None if fix is None else _fits(r, fix),
                )
            )
    return out


def _rank(f: Finding) -> tuple[int, int, int, str]:
    return (0 if f.malicious else 1, 0 if f.kev else 1, -f.severity.rank, f.deadline or "9999-12-31")


def analyze(result: ScanResult, graph: Graph | None = None) -> None:
    """Fills `finding.dependencies` and `result.fix_order` (both are additions to findings/v1)."""
    graph = result._graph if graph is None else graph
    by_loc: dict[str, dict[str, list[Finding]]] = {}
    for f in result.findings:
        for loc in f.locations:
            by_loc.setdefault(loc, {}).setdefault(f.package, []).append(f)
    edges = {loc: direct(env) for loc, env in graph.items()}
    versions: dict[str, set[tuple[str, str]]] = {}
    for c in result.components:
        versions.setdefault(c.name, set()).add((c.location, c.version))
    for f in result.findings:
        dep = Dependencies(known=any(loc in graph for loc in f.locations))
        for loc in f.locations:
            env, vulnerable = graph.get(loc), set(by_loc.get(loc, {}))
            if env is None:
                continue
            dep.required_by += required_by(env, f.package, None if f.malicious else f.next_fix)
            dep.requires_vulnerable += sorted(edges[loc].get(f.package, set()) & vulnerable - {f.package})
            dep.required_by_vulnerable += sorted(
                n for n in vulnerable if f.package in edges[loc].get(n, set()) and n != f.package
            )
        dep.also_at = sorted(f"{loc} {v}" for loc, v in versions.get(f.package, set()) if v != f.version)
        for r in dep.required_by:
            if r.applies and r.fix_fits is False:
                dep.verdict.append(f"BLOCKED BY {r.package} {r.version} ({r.limit}): the fix {f.next_fix} breaks it")
        tied = sorted(set(dep.requires_vulnerable) | set(dep.required_by_vulnerable))
        if tied:
            dep.verdict.append(f"TIED TO {', '.join(tied)} (findings that need it or that it needs)")
        if dep.also_at:
            dep.verdict.append(f"ALSO AT {'; '.join(dep.also_at)}")
        if not dep.known:
            dep.verdict.append("NOT KNOWN: no installed metadata here (scan the virtual environment for this context)")
        elif not dep.verdict:
            dep.verdict.append("STANDALONE")
        f.dependencies = dep
    result.fix_order = order(result.findings, graph, edges, result.matrix)


def _clusters(names: Iterable[str], edges: dict[str, set[str]], ties: Iterable[list[str]] = ()) -> list[list[str]]:
    """Findings where one package requires the other itself, or that share a matrix group (§4c), form one cluster
    (tooling never ties)."""
    vuln = set(names)
    parent = {n: n for n in vuln}

    def find(x: str) -> str:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for a in vuln - TOOLING:
        for b in (edges.get(a, set()) & vuln) - TOOLING:
            parent[find(a)] = find(b)
    for g in ties:
        members = sorted(set(g) & vuln)
        for b in members[1:]:
            parent[find(members[0])] = find(b)
    groups: dict[str, list[str]] = {}
    for n in sorted(vuln):
        groups.setdefault(find(n), []).append(n)
    reach = _reach(edges)
    return [sorted(g, key=lambda n: (len(reach.get(n, set()) & set(g)), n)) for g in groups.values()]


def order(
    findings: list[Finding],
    graph: Graph,
    edges: dict[str, dict[str, set[str]]] | None = None,
    matrix: MatrixInfo | None = None,
) -> list[FixStep]:
    """The fix order: malicious, KEV, worst severity, earliest deadline; one step per cluster, required-first.
    Matrix groups (§4c) tie their members into one step and are named on it."""
    edges = edges if edges is not None else {loc: direct(env) for loc, env in graph.items()}
    per_loc: dict[str, dict[str, list[Finding]]] = {}
    for f in findings:
        for loc in f.locations:
            per_loc.setdefault(loc, {}).setdefault(f.package, []).append(f)
    steps: list[tuple[tuple[int, int, int, str], FixStep]] = []
    for loc, pkgs in sorted(per_loc.items()):
        named = {
            n: g.packages for n, g in (matrix.groups.items() if matrix else []) if not g.locations or loc in g.locations
        }
        for cluster in _clusters(pkgs, edges.get(loc, {}), named.values()):
            fs = [f for n in cluster for f in pkgs[n]]
            best = min(fs, key=_rank)
            worst = max((f.severity for f in fs), key=lambda s: s.rank, default=Severity.UNKNOWN)
            needs = [
                f"{n} needs {', '.join(sorted(edges.get(loc, {}).get(n, set()) & set(cluster)))}"
                for n in cluster
                if edges.get(loc, {}).get(n, set()) & set(cluster)
            ]
            blocked = sorted(
                {
                    f"{f.package} fix blocked by {r.package} {r.limit}"
                    for f in fs
                    if f.dependencies
                    for r in f.dependencies.required_by
                    if r.applies and r.fix_fits is False
                }
            )
            step = FixStep(
                order=0,
                location=loc,
                packages=cluster,
                severity=worst,
                kev=any(f.kev for f in fs),
                malicious=any(f.malicious for f in fs),
                deadline=min((f.deadline for f in fs if f.deadline), default=None),
                known=loc in graph,
                why=needs + blocked,
                groups=sorted(n for n, members in named.items() if set(members) & set(cluster)),
            )
            steps.append((_rank(best), step))
    steps.sort(key=lambda s: (s[0], s[1].location, s[1].packages[0]))
    out = []
    for i, (_, step) in enumerate(steps, 1):
        step.order = i
        out.append(step)
    return out
