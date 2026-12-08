"""A1: requirement files written by hand or by an AI assistant (design §4, owner decisions 2026-12-08).

Per package name: is it on PyPI, how new is it, is it a look-alike of a popular name; per pinned version:
does it exist, is it yanked, is it far older than the newest release. Results are warnings (`issues`).
"""

from __future__ import annotations

import concurrent.futures
import datetime as dt
import re
from collections.abc import Iterable
from dataclasses import dataclass

from packaging.version import InvalidVersion, Version

from vulniproof.ai.popular import POPULAR
from vulniproof.config import Ai
from vulniproof.http import HttpClient, HttpError
from vulniproof.model import Issue, ScanResult, SourceInfo
from vulniproof.names import normalize
from vulniproof.sources import pypi

CHECK = "A1"
_SEP = re.compile(r"[-_.]+")
_AFFIX = re.compile(r"^(?:python3?-?|py-)(?=.)|(?<=.)(?:-python3?|-py)$")  # 'py' alone only with a separator


@dataclass(frozen=True)
class Entry:
    name: str
    version: str | None
    pinned: bool
    where: str


def distance(a: str, b: str) -> int:
    """Optimal string alignment distance: insert, delete, substitute, swap two neighbours."""
    prev2: list[int] = []
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * len(b)
        for j, cb in enumerate(b, 1):
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb))
            if i > 1 and j > 1 and ca == b[j - 2] and a[i - 2] == cb:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        prev2, prev = prev, cur
    return prev[-1]


def _squash(name: str) -> str:
    return _SEP.sub("", name)


def lookalike(name: str, allow: Iterable[str] = ()) -> tuple[str, str] | None:
    """(popular name, why) when `name` looks like a popular package it is not; None otherwise."""
    name = normalize(name)
    if name in POPULAR or name in {normalize(a) for a in allow}:
        return None
    flat = _squash(name)
    bare = _AFFIX.sub("", _SEP.sub("-", name)).strip("-")
    best: tuple[int, str, str] | None = None
    for known in sorted(POPULAR):
        k_flat = _squash(known)
        if flat == k_flat or _squash(bare) == k_flat:
            return known, "the same letters as the popular package, apart from separators or a python/py prefix"
        if abs(len(known) - len(name)) > 2:
            continue
        a, b = name, known
        head_a, _, rest_a = name.partition("-")
        head_b, _, rest_b = known.partition("-")
        if rest_a and rest_b and head_a == head_b:  # plugin families (pytest-env vs pytest-cov): compare the rest
            a, b = rest_a, rest_b
        limit = 2 if len(b) >= 10 else 1 if len(b) >= 5 else 0
        if limit and (d := distance(a, b)) <= limit and (best is None or d < best[0]):
            best = (d, known, f"{d} letter{'s' if d > 1 else ''} away from the popular package")
    return (best[1], best[2]) if best else None


def _version_key(text: str) -> Version | None:
    try:
        return Version(text)
    except InvalidVersion:
        return None


def check(entries: list[Entry], http: HttpClient, cfg: Ai, today: dt.date) -> tuple[list[Issue], SourceInfo]:
    allow = {normalize(a) for a in cfg.allow_names}
    names = sorted({normalize(e.name) for e in entries} - allow)
    projects: dict[str, pypi.Project | None] = {}
    failed = ""
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        futures = {n: pool.submit(pypi.project, n, http) for n in names}
        for n, fut in futures.items():
            try:
                projects[n] = fut.result()
            except (HttpError, ValueError, KeyError) as exc:
                failed = failed or str(exc)
    found: dict[tuple[str, str, str | None], Issue] = {}

    def add(code: str, e: Entry, message: str, suggestion: str | None = None, level: str = "warning") -> None:
        version = e.version if e.pinned else None
        issue = found.setdefault(
            (code, normalize(e.name), version),
            Issue(
                check=CHECK,
                code=code,
                level=level,
                package=normalize(e.name),
                version=version,
                message=message,
                suggestion=suggestion,
            ),
        )
        if e.where not in issue.locations:
            issue.locations = sorted([*issue.locations, e.where])

    for e in entries:
        name = normalize(e.name)
        if name in allow:
            continue
        near = lookalike(name)
        if near:
            add("lookalike", e, f"{near[1]} '{near[0]}'", f"did you mean {near[0]}?")
        if name not in projects:  # the lookup failed: nothing else is said about this name
            continue
        proj = projects[name]
        if proj is None:
            add(
                "not-on-pypi",
                e,
                "not found on PyPI: an invented name, a typo, or a package from a private index",
                f"did you mean {near[0]}?" if near else "check the name, or add it to [tool.vulniproof.ai] allow_names",
            )
            continue
        first = proj.first_upload
        if first and (today - first).days < cfg.new_package_days:
            add(
                "new-package",
                e,
                f"first uploaded to PyPI on {first.isoformat()} ({(today - first).days} days ago)",
                "make sure this is the package you meant",
            )
        if not (e.pinned and e.version):
            continue
        want = _version_key(e.version)
        match = next((v for v in proj.releases if _version_key(v) == want), None) if want else None
        if match is None:
            add(
                "unknown-version",
                e,
                f"version {e.version} does not exist on PyPI (newest: {proj.latest})",
                f"use a released version such as {proj.latest}" if proj.latest else None,
            )
            continue
        rel, newest = proj.releases[match], proj.newest_upload
        if rel.yanked:
            add("yanked-pin", e, f"version {e.version} was yanked (withdrawn) from PyPI", f"newest: {proj.latest}")
        if rel.uploaded and newest and (newest - rel.uploaded).days > cfg.old_pin_years * 365.25:
            years = (newest - rel.uploaded).days / 365.25
            add(
                "old-pin",
                e,
                f"version {e.version} came out {rel.uploaded.isoformat()}, {years:.1f} years before the "
                f"newest release {proj.latest}",
                f"check whether {proj.latest} works",
                level="note",
            )
    info = SourceInfo(
        name=pypi.NAME,
        status="failed" if failed else ("ok" if names else "skipped"),
        detail=f"some names were not looked up: {failed}" if failed else pypi.ATTRIBUTION,
    )
    order = {"not-on-pypi": 0, "lookalike": 1, "new-package": 2, "unknown-version": 3, "yanked-pin": 4, "old-pin": 5}
    return sorted(found.values(), key=lambda i: (order.get(i.code, 9), i.package, i.version or "")), info


def entries_for(result: ScanResult) -> list[Entry]:
    """Declared packages only (owner decision): requirement files, pyproject.toml, lock files, command-line specs;
    not virtual environments. Names without a version are checked too; direct URLs and unparsable lines are not."""
    venvs = {t.path for t in result.targets if t.kind == "venv"}
    out = [
        Entry(c.name, c.version, c.pinned, f"{c.location}:{c.line}" if c.line else c.location)
        for c in result.components
        if c.location not in venvs
    ]
    out += [
        Entry(u.name, None, False, f"{u.location}:{u.line}" if u.line else u.location)
        for u in result.unchecked
        if u.reason.startswith("no version") and u.location not in venvs
    ]
    return out


def run(result: ScanResult, http: HttpClient, cfg: Ai, today: dt.date | None = None) -> None:
    entries = entries_for(result)
    if not entries:
        return
    issues, info = check(entries, http, cfg, today or dt.datetime.now(dt.UTC).date())
    result.issues += issues
    result.sources.append(info)
