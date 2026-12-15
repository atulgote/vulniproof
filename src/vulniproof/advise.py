"""`vulniproof advise` (architecture §4d): the version to move each vulnerable package to, from every resource the
project runs on and how they fit together.

For each vulnerable package in each place it recommends the **smallest safe step**: the lowest version above the
installed one that

1. supports the project's Python (`Requires-Python`) and has a wheel for that Python and platform,
2. has no known advisory itself (OSV, every advisory, not only the one found), is not yanked and not a pre-release,
3. stays inside the owner's matrix hold for the package, if any,
4. is accepted by every installed (or, in a requirement file, pinned) package that needs it, or else names the
   smallest upgrade of that package that
   accepts it (and that passes 1-3 itself): "also move",
5. finds what it needs itself installed, or else names the smallest usable version of that: "also move".

The newest version that passes the same rules is shown as the alternative. Then pip's resolver proves the whole set
of a place installs together (`pip install --dry-run --only-binary :all:` for the project's Python and platform:
nothing is installed and no package code runs). Python itself is a resource too: each newer supported Python is
checked against every installed package. Resources that are not Python packages (a database, an image, a cluster)
come from the matrix file: their end of life and next supported version from endoflife.date, checked against what
the other resources need, as the owner declared it from the vendors' documentation.

What it proves: the versions are declared compatible and install together. What it cannot prove: that the
application behaves the same. Only the project's own tests show that, so every report says so.

Nothing here changes an environment, a finding's severity, deadline or policy result, or the exit code.
"""

from __future__ import annotations

import concurrent.futures
import datetime as dt
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.parse
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

from packaging.version import InvalidVersion, Version

from vulniproof import compat, horizon, progress
from vulniproof.http import HttpClient, HttpError
from vulniproof.model import (
    Advice,
    AlsoMove,
    Finding,
    MatrixInfo,
    PythonOption,
    PythonReadiness,
    ResourceAdvice,
    ScanResult,
    Skipped,
    SourceInfo,
)
from vulniproof.names import normalize
from vulniproof.pipargs import conflict, without_progress
from vulniproof.progress import LOG
from vulniproof.sources import osv

PYPI = "https://pypi.org/pypi/{name}/json"
PYPI_VERSION = "https://pypi.org/pypi/{name}/{version}/json"
EOL_PRODUCT = "https://endoflife.date/api/v1/products/{product}"
LIMIT = (
    "Proves the versions are declared compatible and install together; it cannot prove the application behaves the "
    "same. Run the project's own tests on the new set before it goes live."
)
TRY_UP, TRY_DOWN, TRY_MOVE, MAX_SKIPPED, MAX_PIP, MAX_MOVES = 40, 15, 25, 20, 16, 12
# A package that pins what it needs exactly (torchvision: torch ==x.y.z) has to move many releases at once; its
# releases are read one by one and the search stops at the first that accepts the new version.
TRY_DEPENDENT = 80
TOOLING = frozenset({"pip", "setuptools", "wheel"})
PIP_TIMEOUT = 900

Runner = Callable[[list[str]], tuple[int, str]]
"""Runs a command and returns (exit code, its output). Swapped for a fake pip in tests."""


def _run(cmd: list[str]) -> tuple[int, str]:
    try:
        p = subprocess.run(  # noqa: S603 - an argument list, no shell; pip with options vulniproof sets
            cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=PIP_TIMEOUT, check=False
        )
    except subprocess.TimeoutExpired:
        return 124, f"pip took longer than {PIP_TIMEOUT} s"
    except OSError as exc:
        return 127, str(exc)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


@dataclass
class Options:
    today: dt.date
    python: str | None = None  # --python: the Python the project runs on (overrides pyvenv.cfg)
    platform: str | None = None  # --platform: None = this machine
    resolve: bool = True  # --no-resolve turns pip's proof off
    roots: list[str] = field(default_factory=lambda: ["."])


class Facts:
    """Online facts, each URL asked once per run. 404 from PyPI = not on PyPI; any other failure is remembered and
    shown (a rule with a failed fact says UNKNOWN, never passes)."""

    def __init__(self, http: HttpClient) -> None:
        self.http = http
        self._projects: dict[str, dict[str, Any] | None] = {}
        self._releases: dict[str, dict[str, compat.Release]] = {}
        self._requires: dict[tuple[str, str], list[str] | None] = {}
        self._clean: dict[tuple[str, str], list[str]] = {}
        self._eol: dict[str, list[dict[str, Any]] | None] = {}
        self.missing: set[str] = set()
        self.failed: list[str] = []

    def project(self, name: str) -> dict[str, Any] | None:
        if name not in self._projects:
            try:
                doc = self.http.get_json(PYPI.format(name=urllib.parse.quote(name, safe="")))
                self._projects[name] = doc if isinstance(doc, dict) else None
            except HttpError as exc:
                self._projects[name] = None
                if exc.status == 404:
                    self.missing.add(name)
                else:
                    self.failed.append(f"PyPI {name}: {exc}")
        return self._projects[name]

    def known(self, name: str) -> bool:
        """The project document was read (False: not on PyPI, or the look-up failed)."""
        return self.project(name) is not None

    def releases(self, name: str) -> dict[str, compat.Release]:
        if name not in self._releases:
            self._releases[name] = compat.releases(self.project(name))
        return self._releases[name]

    def prefetch(self, names: Iterable[str]) -> None:
        todo = sorted(set(names) - set(self._projects))
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            list(pool.map(self.project, todo))

    def requires(self, name: str, version: str) -> list[str] | None:
        """Requires-Dist of one release (PyPI shows none for a package without requirements: an empty list).
        None: the look-up failed."""
        key = (name, version)
        if key not in self._requires:
            url = PYPI_VERSION.format(name=urllib.parse.quote(name, safe=""), version=urllib.parse.quote(version))
            try:
                doc = self.http.get_json(url)
                info = doc.get("info") if isinstance(doc, dict) else None
                rd = info.get("requires_dist") if isinstance(info, dict) else None
                self._requires[key] = [str(r) for r in rd] if isinstance(rd, list) else []
            except HttpError as exc:
                self._requires[key] = None
                self.failed.append(f"PyPI {name} {version}: {exc}")
        return self._requires[key]

    def clean(self, name: str, versions: Iterable[str]) -> dict[str, list[str]]:
        """Advisory ids of each version (OSV, all advisories). Raises HttpError / ValueError when OSV fails."""
        todo = sorted({v for v in versions if (name, v) not in self._clean})
        if todo:
            hits = osv.ids([("PyPI", name, v) for v in todo], self.http)
            for v in todo:
                self._clean[(name, v)] = hits.get(("PyPI", name, v), [])
        return {v: self._clean[(name, v)] for v in versions}

    def eol(self, product: str) -> list[dict[str, Any]] | None:
        if product not in self._eol:
            try:
                doc = self.http.get_json(EOL_PRODUCT.format(product=urllib.parse.quote(product, safe="")))
                rel = doc.get("result", {}).get("releases") if isinstance(doc, dict) else None
                self._eol[product] = [r for r in rel if isinstance(r, dict)] if isinstance(rel, list) else None
                if self._eol[product] is None:
                    self.failed.append(f"endoflife.date {product}: no releases in the answer")
            except HttpError as exc:
                self._eol[product] = None
                self.failed.append(f"endoflife.date {product}: {exc}")
        return self._eol[product]


@dataclass
class Where:
    """One place: its Python, platform and what is installed there."""

    location: str
    python: str | None
    python_note: str
    plat: compat.Platform
    installed: dict[str, str]
    unpinned: set[str]
    graph: dict[str, dict[str, object]] | None
    holds: dict[str, str]
    supported: frozenset[Any] = frozenset()
    env: dict[str, str] = field(default_factory=dict)
    elsewhere: set[str] = field(default_factory=set)  # installed only for this machine's platform, not the target's

    def __post_init__(self) -> None:
        self.supported = compat.supported_tags(self.python or "3.11", self.plat)
        self.env = compat.marker_env(self.python or "3.11", self.plat)
        if self.graph and not self.plat.name.startswith("this machine"):
            here = compat.marker_env(self.python or "3.11", compat.platform(None))
            edges: dict[str, list[tuple[bool, bool]]] = {}
            for entry in self.graph.values():
                for text in _requires(entry):
                    r = compat.requirement(text)
                    if r is not None and normalize(r.name) in self.installed:
                        edges.setdefault(normalize(r.name), []).append(
                            (compat.applies(r, here), compat.applies(r, self.env))
                        )
            self.elsewhere = {n for n, es in edges.items() if any(h for h, _ in es) and not any(t for _, t in es)}


def _public(version: str) -> str:
    return version.split("+", 1)[0]


def _requires(entry: dict[str, object]) -> list[str]:
    texts = entry.get("requires")
    return [t for t in texts if isinstance(t, str)] if isinstance(texts, list) else []


def _candidates(rels: dict[str, compat.Release], above: str, prereleases: bool = False) -> list[str]:
    """Versions above `above`, not yanked, not pre-releases (unless the installed one is one), lowest first."""
    try:
        cur = Version(_public(above))
    except InvalidVersion:
        return []
    out = []
    for v, r in rels.items():
        parsed = compat.vkey(v)
        if parsed is None or r.yanked or parsed <= cur or (parsed.is_prerelease and not prereleases):
            continue
        out.append((parsed, v))
    return [v for _, v in sorted(out)]


def _floor(findings: list[Finding], version: str) -> Version | None:
    """The lowest version that can close every finding: for each, its lowest fixed version above the installed one."""
    try:
        cur = Version(_public(version))
    except InvalidVersion:
        return None
    lows = []
    for f in findings:
        fixed = [p for x in f.fixed_versions if (p := compat.vkey(x)) is not None and p > cur]
        if fixed:
            lows.append(min(fixed))
    return max(lows) if lows else None


class Engine:
    def __init__(self, facts: Facts, matrix: MatrixInfo | None) -> None:
        self.facts = facts
        self.matrix = matrix

    # ------------------------------------------------------------ one version of one package

    def usable(self, w: Where, name: str, version: str) -> str | None:
        """Rules 1 and 3 for any version (also the 'also move' ones). None: usable; else why not."""
        rel = self.facts.releases(name).get(version)
        if rel is None:
            return "not on PyPI"
        if rel.yanked:
            return "yanked"
        if w.python and not compat.python_ok(rel, w.python):
            return f"needs Python {rel.requires_python}, the project runs {w.python}"
        files = compat.wheel_ok(rel, w.supported)
        if files == "none":
            return f"no file for Python {w.python} on {w.plat.name}"
        if files == "sdist":
            now = self.facts.releases(name).get(_public(w.installed.get(name, "")))
            if now is None or compat.wheel_ok(now, w.supported) == "wheel":
                return f"no wheel for Python {w.python} on {w.plat.name} (it would be built: its code runs on install)"
        hold = w.holds.get(name)
        if hold and not compat.fits(hold, version):
            return f"outside the matrix hold {name}{hold}"
        return None

    def _dirty(self, name: str, ids: list[str]) -> str:
        mal = [i for i in ids if i.startswith("MAL-")]
        if mal:
            return f"reported malicious ({mal[0]})"
        return f"has {len(ids)} known advisor{'y' if len(ids) == 1 else 'ies'} ({', '.join(ids[:3])})"

    def move_dependency(self, w: Where, name: str, spec: str) -> tuple[str | None, str]:
        """The installed dependency `name` must fit `spec`: its usable, clean version nearest to the installed one."""
        rels = self.facts.releases(name)
        now = compat.vkey(_public(w.installed[name]))
        fit = [(p, v) for v, r in rels.items() if (p := compat.vkey(v)) and not r.yanked and compat.fits(spec, v)]
        fit = [(p, v) for p, v in fit if not p.is_prerelease]
        up = [v for p, v in sorted(fit) if now is None or p >= now]
        down = [v for p, v in sorted(fit, reverse=True) if now is not None and p < now]
        tries = (up + down)[:TRY_MOVE]
        if not tries:
            return None, f"no release of {name} is in {spec}"
        clean = self.facts.clean(name, tries)
        why = ""
        for v in tries:
            why = self.usable(w, name, v) or (self._dirty(name, clean[v]) if clean[v] else "")
            if not why:
                return v, ""
        return None, f"{name} {tries[-1]}: {why}"

    def move_dependent(self, w: Where, dep: str, name: str, version: str) -> tuple[str | None, str]:
        """The installed `dep` refuses `name` `version`: its smallest usable, clean release that accepts it."""
        tries = [v for v in _candidates(self.facts.releases(dep), w.installed[dep]) if not self.usable(w, dep, v)]
        tries = tries[:TRY_DEPENDENT]
        if not tries:
            return None, f"no newer usable {dep} release"
        clean = self.facts.clean(dep, tries)
        for v in tries:
            if clean[v]:
                continue
            reqs = self.facts.requires(dep, v)
            if reqs is None:
                continue
            limits = [
                r
                for t in reqs
                if (r := compat.requirement(t)) and normalize(r.name) == name and compat.applies(r, w.env)
            ]
            if all(compat.fits(r.specifier, version) for r in limits):
                return v, ""
        return None, f"none of the next {len(tries)} {dep} releases accepts {name} {version}"

    def _links(
        self, w: Where, name: str, version: str, plan: dict[str, str]
    ) -> tuple[str | None, list[AlsoMove], list[str]]:
        """Rules 4 and 5 for `name` at `version`, with the packages in `plan` already at their new versions."""
        moves: list[AlsoMove] = []
        notes: list[str] = []
        reqs = self.facts.requires(name, version)
        if reqs is None:
            notes.append(f"{name} {version}: its own requirements could not be read; pip's proof checks them")
        for text in reqs or []:
            r = compat.requirement(text)
            if r is None or not compat.applies(r, w.env):
                continue
            n = normalize(r.name)
            if n == name or n not in w.installed:
                continue
            have = plan.get(n, _public(w.installed[n]))
            if compat.fits(r.specifier, have):
                continue
            if n in plan:
                return f"{name} {version} needs {n}{r.specifier}, but {n} moves to {have}", [], []
            to, reason = self.move_dependency(w, n, str(r.specifier))
            if to is None:
                return f"{name} {version} needs {n}{r.specifier}; no usable {n} fits ({reason})", [], []
            moves.append(
                AlsoMove(package=n, version=w.installed[n], to=to, reason=f"{name} {version} needs {n}{r.specifier}")
            )
        # What needs it: an environment's installed metadata; for a requirement file (no environment) the PyPI
        # metadata of each pinned version, as the dependency matrix reads its ties.
        dependents: dict[str, dict[str, object] | None] = (
            dict(w.graph) if w.graph is not None else {d: None for d in w.installed if d not in w.unpinned}
        )
        for dep, entry in sorted(dependents.items()):
            if dep == name or dep in TOOLING:
                continue
            planned = plan.get(dep)
            if planned:
                texts = self.facts.requires(dep, planned) or []
            elif entry is not None:
                texts = _requires(entry)
            else:
                texts = self.facts.requires(dep, _public(w.installed[dep])) or []
            for text in texts:
                r = compat.requirement(text)
                if r is None or normalize(r.name) != name or not compat.applies(r, w.env):
                    continue
                if compat.fits(r.specifier, version):
                    continue
                if planned:
                    return f"{dep} {planned} (moving) accepts only {name}{r.specifier}", [], []
                to, reason = self.move_dependent(w, dep, name, version)
                if to is None:
                    return f"refused by {dep} {w.installed[dep]} ({name}{r.specifier}); {reason}", [], []
                moves.append(
                    AlsoMove(
                        package=dep,
                        version=w.installed[dep],
                        to=to,
                        reason=f"{dep} {w.installed[dep]} accepts only {name}{r.specifier}",
                    )
                )
                break
        return None, moves, notes

    def check(self, w: Where, name: str, version: str, ids: list[str]) -> tuple[str | None, list[AlsoMove], list[str]]:
        """All five rules for one candidate. (why not | None, also move, notes). Every package that has to move is
        checked the same way in turn (what it needs, what needs it), until nothing more has to move."""
        why = self.usable(w, name, version)
        if why:
            return why, [], []
        if ids:
            return self._dirty(name, ids), [], []
        plan = {name: version}
        moves: list[AlsoMove] = []
        notes: list[str] = []
        queue = [(name, version)]
        while queue:
            n, v = queue.pop(0)
            why, new, more = self._links(w, n, v, plan)
            if why:
                return (why if n == name else f"with {n} {v}: {why}"), [], []
            notes += more
            for m in new:
                if m.package in plan:
                    if plan[m.package] != m.to:
                        return f"{m.package} would have to be at {plan[m.package]} and {m.to}", [], []
                    continue
                if len(moves) >= MAX_MOVES:
                    return f"more than {MAX_MOVES} other packages would have to move with it", [], []
                plan[m.package] = m.to
                moves.append(m)
                queue.append((m.package, m.to))
        return None, moves, notes

    # ------------------------------------------------------------ one vulnerable package in one place

    def advise(self, w: Where, name: str, version: str, findings: list[Finding], today: dt.date) -> Advice:
        a = Advice(
            location=w.location,
            package=name,
            version=version,
            findings=sorted({f.id for f in findings}),
            python=w.python,
            platform=w.plat.name,
            status="UNKNOWN",
            groups=sorted(horizon.group_names(self.matrix, w.location, name)),
        )
        if w.python_note:
            a.notes.append(w.python_note)
        if any(f.malicious for f in findings):
            a.status = "REMOVE"
            fix = next((f.next_fix for f in findings if f.next_fix), None)
            a.notes.append(
                "reported malicious: remove it"
                + (f"; version {fix} is not reported malicious" if fix else "; no clean version is known")
            )
            return a
        if not self.facts.known(name):
            a.notes.append("not on PyPI" if name in self.facts.missing else "the PyPI look-up failed")
            return a
        rels = self.facts.releases(name)
        pv = compat.vkey(_public(version))
        prerel = bool(pv and pv.is_prerelease)
        cands = _candidates(rels, version, prerel)
        floor = _floor(findings, version)
        if floor is not None:
            cands = [c for c in cands if (p := compat.vkey(c)) is not None and p >= floor]
        if not cands:
            a.status = "NO FIX"
            a.notes.append("no released version above the installed one closes every advisory")
            return a
        # The cheap rules (Python, wheel, yanked, hold, advisories) over every candidate; the dependency rules, which
        # read each version's metadata, over the lowest TRY_UP and the highest TRY_DOWN of those that pass them.
        clean = self.facts.clean(name, cands)
        eligible, cheap = [], []
        for v in cands:
            why = self.usable(w, name, v) or (self._dirty(name, clean[v]) if clean[v] else None)
            if why is None:
                eligible.append(v)
            else:
                cheap.append(Skipped(version=v, reason=why))
        up, down = eligible[:TRY_UP], list(reversed(eligible))[:TRY_DOWN]
        deep: list[Skipped] = []
        for v in up:
            why, moves, notes = self.check(w, name, v, [])
            if why is None:
                a.status, a.recommended, a.also_move = "RECOMMENDED", v, moves
                a.notes += notes
                break
            deep.append(Skipped(version=v, reason=why))
        for v in down:
            if a.recommended and compat.vkey(v) == compat.vkey(a.recommended):
                a.newest_safe = v
                break
            why, _, _ = self.check(w, name, v, [])
            if why is None:
                a.newest_safe = v
                break
        below = compat.vkey(a.recommended) if a.recommended else None
        cheap = [s for s in cheap if below is None or (p := compat.vkey(s.version)) is None or p < below]
        n_deep = min(len(deep), MAX_SKIPPED - min(len(cheap), MAX_SKIPPED // 2))  # both kinds shown when both exist
        keep = cheap[: MAX_SKIPPED - n_deep] + deep[:n_deep]
        a.skipped = sorted(keep, key=lambda s: compat.vkey(s.version) or Version("0"))
        if a.recommended is None:
            if all(clean[v] for v in cands):
                a.status = "NO FIX"
                a.notes.append("every released version above the installed one still has a known advisory")
            else:
                a.status = "BLOCKED"
                if not eligible:
                    a.notes.append(f"none of the {len(cands)} newer versions passes the version rules (see skipped)")
                else:
                    a.notes.append(
                        f"none of the {len(up)} lowest usable, clean versions passes the dependency rules (see skipped)"
                    )
                if a.newest_safe:
                    a.notes.append(f"{a.newest_safe} passes: a bigger step than the ones tried")
            return a
        a.change = compat.change(_public(version), a.recommended)
        line = horizon.line_status(self.facts.project(name) or {}, a.recommended, today)
        a.line = line.status
        if line.status == "STALE":
            a.notes.append(f"{a.recommended} is on a release line with no release for 180+ days; plan the line move")
        if a.change == "MAJOR":
            a.notes.append("a major step: read the package's change log for breaking changes before it goes live")
        return a


# ---------------------------------------------------------------- places


def places(result: ScanResult, opts: Options) -> list[Where]:
    plat = compat.platform(opts.platform)
    holds = dict(result.matrix.holds) if result.matrix else {}
    me = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    out = []
    for t in result.targets:
        comps = [c for c in result.components if c.location == t.path]
        if not comps:
            continue
        python, note = opts.python, ""
        if python is None and t.kind == "venv":
            python = next((p for r in opts.roots if (p := horizon.venv_python_full(os.path.join(r, t.path)))), None)
        if python is None:
            python = me
            note = (
                f"Python {me} assumed (vulniproof's own): set python in vulniproof/settings.toml or give --python "
                "for the Python the project runs on"
            )
        out.append(
            Where(
                location=t.path,
                python=python,
                python_note=note,
                plat=plat,
                installed={c.name: c.version for c in comps},
                unpinned={c.name for c in comps if not c.pinned},
                graph=result._graph.get(t.path),
                holds=holds,
            )
        )
    return out


# ---------------------------------------------------------------- pip's proof


def _pip(w: Where, lines: list[str], runner: Runner) -> tuple[bool | None, str, list[str]]:
    """(installs together: True / False / None = pip not available, pip's words, names pip adds)."""
    with tempfile.TemporaryDirectory(prefix="vulniproof-advise-") as tmp:
        req, rep = os.path.join(tmp, "set.txt"), os.path.join(tmp, "report.json")
        with open(req, "w", encoding="utf-8") as fh:
            fh.write("".join(f"{x}\n" for x in lines))
        cmd = [sys.executable, "-m", "pip", "install", "--dry-run", "--ignore-installed", "--only-binary", ":all:",
               "--disable-pip-version-check", "--no-input", "--python-version", w.python or "3.11",
               "--report", rep, "-r", req]  # fmt: skip
        if not w.plat.name.startswith("this machine"):
            for tag in w.plat.tags:
                cmd += ["--platform", tag]
        code, out = runner(cmd)
        if "No module named pip" in out:
            return None, "pip is not available to vulniproof", []
        if code != 0 or not os.path.isfile(rep):
            return False, _excerpt(out), []
        with open(rep, encoding="utf-8") as fh:
            report = json.load(fh)
    names = {normalize(str((i.get("metadata") or {}).get("name", ""))) for i in report.get("install") or []}
    pinned = {normalize(x.split("=", 1)[0].split(">", 1)[0]) for x in lines}
    missing = sorted(pinned - names)
    if missing:
        return False, f"pip's report leaves out {', '.join(missing[:5])}", []
    return True, "", sorted(names - pinned)


def _excerpt(out: str) -> str:
    if why := conflict(out):
        return why
    # pip's "Ignored the following versions that require a different python version: ..." is information and can
    # be 1,000+ characters; kept, it pushed the real reason past the cut (T2, Mind2Web). Long version lists shrink.
    keep = [
        _FROM_VERSIONS.sub(_short_versions, ln.strip())[:300]
        for ln in without_progress(out)
        if re.search(r"conflict|cannot install|requires|because|error|no matching", ln, re.I)
        and not re.search(r"ignored the following versions", ln, re.I)
    ]
    text = " | ".join(keep[-8:]) or (out.strip().splitlines() or ["pip failed without a message"])[-1]
    return text[:900]


_FROM_VERSIONS = re.compile(r"\(from versions: ([^)]*)\)")


def _short_versions(m: re.Match[str]) -> str:
    versions = [v.strip() for v in m.group(1).split(",") if v.strip()]
    if len(versions) <= 6:
        return m.group(0)
    return f"(from versions: {', '.join(versions[:3])}, ... {', '.join(versions[-2:])}; {len(versions)} in all)"


def _set(w: Where, facts: Facts, changes: dict[str, str]) -> tuple[list[str], list[str]]:
    """Requirement lines of the whole place: every installed package at its version, the changes applied.
    Packages pip cannot take as a wheel from PyPI are left out and named."""
    lines, left = [], []
    for n, ver in sorted({**w.installed, **changes}.items()):
        v = _public(changes.get(n, ver))
        if n in w.elsewhere:
            left.append(f"{n} (needed only on this machine's platform)")
            continue
        if not facts.known(n):
            left.append(f"{n} (not on PyPI)" if n in facts.missing else f"{n} (look-up failed)")
            continue
        rel = facts.releases(n).get(v)
        if rel is None:
            left.append(f"{n} {v} (not on PyPI)")
            continue
        if compat.wheel_ok(rel, w.supported) != "wheel":
            left.append(f"{n} {v} (no wheel)")
            continue
        lines.append(f"{n}>={v}" if n in w.unpinned and n not in changes else f"{n}=={v}")
    return lines, left


def _changes(items: Iterable[Advice]) -> tuple[dict[str, str], list[str]]:
    out: dict[str, str] = {}
    clash = []
    for a in items:
        for n, v in [(a.package, a.recommended or ""), *((m.package, m.to) for m in a.also_move)]:
            if not v:
                continue
            if n in out and out[n] != v:
                hi = max(out[n], v, key=lambda x: compat.vkey(x) or Version("0"))
                clash.append(f"{n}: {out[n]} and {v} asked for, {hi} used")
                v = hi
            out[n] = v
    return out, clash


NO_WHEEL = re.compile(r"No matching distribution found for ([A-Za-z0-9][A-Za-z0-9._-]*)")


def prove(w: Where, items: list[Advice], facts: Facts, runner: Runner) -> None:
    todo = [a for a in items if a.status == "RECOMMENDED"]
    if not todo:
        return
    changes, clash = _changes(todo)
    lines, left = _set(w, facts, changes)
    ok, words, added = _pip(w, lines, runner)
    tail = (f" Left out of the proof: {', '.join(left[:8])}{' ...' if len(left) > 8 else ''}." if left else "") + (
        f" Version clash: {'; '.join(clash)}." if clash else ""
    )
    if ok is None:
        for a in todo:
            a.proof, a.proof_note = "not run", words
        return
    if ok:
        note = "the whole set installs together" + (f"; pip adds {', '.join(added[:8])}" if added else "") + "." + tail
        for a in todo:
            a.proof, a.proof_note = "yes", note.strip()
        return
    base_ok, base_words, _ = _pip(w, _set(w, facts, {})[0], runner)
    if base_ok is False:
        no_wheel = sorted(set(NO_WHEEL.findall(base_words)))
        for a in todo:
            a.proof = "not known"
            if no_wheel:
                a.proof_note = (
                    f"pip found no wheel for {', '.join(no_wheel[:4])} (Python {w.python}, {w.plat.name}): published "
                    "as source only, or not for this Python / platform. vulniproof never builds a package (its code "
                    "would run), so the proof cannot run; the recommendation itself still passed the version rules "
                    f"and the advisory check. pip: {base_words}"
                )
            else:
                a.proof_note = (
                    f"the environment as installed does not resolve either, so no change can be proved: {base_words}"
                )
            if w.elsewhere:
                a.proof_note += (
                    f" pip reads environment markers for this machine, not for {w.plat.name}, so it still asks for "
                    f"{', '.join(sorted(w.elsewhere)[:4])}: run advise on {w.plat.name} itself for this proof."
                )
        return

    # Halving, breadth first: a part that installs with the rest as installed is proved; a failing part is split
    # again, down to the single changes that do not install. At most MAX_PIP more pip runs; the last one tries every
    # change still open together.
    def proved(part: list[Advice]) -> None:
        for a in part:
            others = [x.package for x in part if x is not a]
            a.proof = "yes"
            a.proof_note = (
                "installs with the rest as installed"
                + (f", together with {', '.join(others[:6])}{' ...' if len(others) > 6 else ''}" if others else "")
                + "; the whole set does not resolve: "
                + words
            )

    def pip_ok(part: list[Advice]) -> tuple[bool, str]:
        ok1, words1, _ = _pip(w, _set(w, facts, _changes(part)[0])[0], runner)
        return bool(ok1), words1

    queue: list[tuple[list[Advice], str | None]] = [(todo, words)]  # None: this part was not tried
    runs = 0
    while queue and runs < MAX_PIP - 1:
        group, failed = queue.pop(0)
        if failed is None:
            queue.append((group, None))
            break
        if len(group) == 1:
            group[0].proof, group[0].proof_note = "no", failed or "pip did not resolve it"
            continue
        mid = len(group) // 2
        for part in (group[:mid], group[mid:]):
            if runs >= MAX_PIP - 1:
                queue.append((part, None))
                continue
            runs += 1
            ok1, words1 = pip_ok(part)
            if ok1:
                proved(part)
            else:
                queue.append((part, words1))
    rest: list[Advice] = []
    for group, failed in queue:
        if failed is not None and len(group) == 1:  # tried alone: it does not install
            group[0].proof, group[0].proof_note = "no", failed or "pip did not resolve it"
        else:
            rest += group
    if rest:
        ok1, _ = pip_ok(rest)
        if ok1:
            proved(rest)
        else:
            for a in rest:
                a.proof = "not known"
                a.proof_note = (
                    "the whole set does not resolve, and neither do the changes not yet narrowed down, taken "
                    f"together (limit: {MAX_PIP} more pip runs)"
                )


# ---------------------------------------------------------------- Python as a resource


def _cycle(name: str) -> Version | None:
    return compat.vkey(name)


def python_readiness(w: Where, facts: Facts, today: dt.date) -> PythonReadiness | None:
    if not w.python:
        return None
    current = ".".join(w.python.split(".")[:2])
    out = PythonReadiness(location=w.location, current=w.python)
    rels = facts.eol("python")
    if rels is None:
        out.note = "endoflife.date look-up failed: newer Pythons not checked"
        return out
    cur = _cycle(current)
    for r in rels:
        if str(r.get("name")) == current:
            out.eol = str(r.get("eolFrom")) if r.get("eolFrom") else None
    newer = []
    for r in rels:
        c = _cycle(str(r.get("name")))
        if c is None or cur is None or c <= cur or r.get("isEol") is True:
            continue
        try:
            if dt.date.fromisoformat(str(r.get("releaseDate"))) > today:
                continue
        except ValueError:
            continue
        newer.append((c, r))
    for _, r in sorted(newer, key=lambda x: x[0]):
        cyc = str(r.get("name"))
        sup = compat.supported_tags(cyc, w.plat)
        opt = PythonOption(version=cyc, eol=str(r.get("eolFrom")) if r.get("eolFrom") else None, ready=True)
        for n, ver in sorted(w.installed.items()):
            if n in TOOLING or n in w.elsewhere:
                continue
            if not facts.known(n):
                opt.unknown.append(n)
                continue
            rels_n = facts.releases(n)
            now = rels_n.get(_public(ver))
            pure_sdist = now is not None and compat.wheel_ok(now, w.supported) == "sdist"

            def fine(
                rel: compat.Release, sup: frozenset[Any] = sup, pure_sdist: bool = pure_sdist, cyc: str = cyc
            ) -> bool:
                files = compat.wheel_ok(rel, sup)
                return compat.python_ok(rel, cyc) and (files == "wheel" or (pure_sdist and files == "sdist"))

            if now is not None and fine(now):
                opt.as_is += 1
                continue
            nxt = next((v for v in _candidates(rels_n, ver) if fine(rels_n[v])), None)
            if nxt:
                opt.upgrades.append(f"{n} {ver} -> {nxt}")
            else:
                newest = max(rels_n, key=lambda x: compat.vkey(x) or Version("0"), default=None)
                need = rels_n[newest].requires_python if newest else None
                opt.blockers.append(
                    f"{n} {ver}: no release for Python {cyc} on {w.plat.name}"
                    + (f" (newest {newest} needs Python {need})" if need else f" (newest {newest})" if newest else "")
                )
        opt.ready = not opt.blockers
        out.options.append(opt)
    ready = [o for o in out.options if o.ready]
    if ready:
        best = ready[-1]
        out.recommended = best.version
        out.note = (
            f"Python {best.version}: every package has a release for it"
            + (f" ({len(best.upgrades)} need an upgrade first)" if best.upgrades else "")
            + ". Checked: Requires-Python and wheels; a pure-Python package that breaks on a new Python without saying "
            "so shows only in the project's tests."
        )
    elif out.options:
        out.note = "no newer supported Python has a release of every package yet (see blockers)"
    else:
        out.note = "no newer supported Python is released"
    return out


# ---------------------------------------------------------------- resources from the matrix


def _rv(text: str) -> Version | None:
    return compat.vkey(text.strip().lstrip("vV"))


def resources(matrix: MatrixInfo | None, facts: Facts, today: dt.date) -> list[ResourceAdvice]:
    if matrix is None:
        return []
    res = matrix.resources
    out = []
    for name, r in sorted(res.items()):
        a = ResourceAdvice(name=name, version=r.version, product=r.product, status="UNKNOWN")
        if r.note:
            a.notes.append(r.note)
        on_me = {o: x.needs[name] for o, x in res.items() if name in x.needs}
        for other, spec in r.needs.items():
            ov = _rv(res[other].version)
            if ov is None or not compat.fits(spec, str(ov)):
                a.notes.append(f"CONFLICT NOW: {name} needs {other}{spec}, {other} is {res[other].version}")
        cur = _rv(r.version)
        for other, spec in on_me.items():
            if cur is None or not compat.fits(spec, str(cur)):
                a.blocked_by.append(f"now: {other} needs {name}{spec}")

        def accepted(version: str, on_me: dict[str, str] = on_me) -> list[str]:
            v = _rv(version)
            return [f"{o} needs {spec}" for o, spec in on_me.items() if v is None or not compat.fits(spec, str(v))]

        if not r.product:
            a.status = "MANUAL"
            a.notes.append("no endoflife.date product: check its releases and end of life by hand")
            out.append(a)
            continue
        rels = facts.eol(r.product)
        if rels is None or cur is None:
            a.notes.append("endoflife.date look-up failed" if rels is None else f"not a version: {r.version}")
            out.append(a)
            continue
        cycles = []
        for x in rels:
            c = _rv(str(x.get("name", "")))
            if c is not None:
                cycles.append((c, x))
        cycles.sort(key=lambda cx: cx[0])
        mine = [cx for cx in cycles if cx[0].release == cur.release[: len(cx[0].release)]]
        if not mine:
            a.notes.append(f"{r.version} is in no release cycle of {r.product} on endoflife.date")
            out.append(a)
            continue
        cyc, info = max(mine, key=lambda cx: len(cx[0].release))
        a.cycle = str(info.get("name"))
        eol = info.get("eolFrom")
        a.eol = str(eol) if eol else None
        eol_day = dt.date.fromisoformat(str(eol)) if isinstance(eol, str) else None
        if info.get("isEol") is True or (eol_day and eol_day <= today):
            a.status = "EOL"
        elif eol_day and eol_day - dt.timedelta(days=horizon.LEAD_DAYS) <= today:
            a.status = "DUE"
        else:
            a.status = "supported"

        def latest(x: dict[str, Any]) -> str | None:
            lt = x.get("latest")
            return str(lt["name"]) if isinstance(lt, dict) and lt.get("name") else None

        live = []
        for c, x in cycles:
            if c < cyc or x.get("isEol") is True:
                continue
            try:
                if dt.date.fromisoformat(str(x.get("releaseDate"))) > today:
                    continue
            except ValueError:
                pass
            lt = latest(x)
            if lt:
                live.append((c, x, lt))
        passing = [(c, x, lt) for c, x, lt in live if not accepted(lt)]
        if passing:
            a.newest_supported = passing[-1][2]
        if a.status == "supported":
            same = next((lt for c, x, lt in passing if c == cyc), None)
            lt_cur = latest(info)
            if same and (_rv(same) or Version("0")) > cur:
                a.recommended = same
                a.notes.append(f"stay on {a.cycle}: newest patch {same}")
            elif lt_cur and not accepted(lt_cur):
                a.recommended = r.version
                a.notes.append(f"up to date on {a.cycle}")
            elif lt_cur:
                a.blocked_by += [f"{lt_cur}: {x}" for x in accepted(lt_cur)]
        else:
            nxt = next(((c, x, lt) for c, x, lt in passing if c > cyc), None)
            if nxt:
                a.recommended = nxt[2]
                a.notes.append(f"{a.cycle} is {a.status}: move to {nxt[1].get('name')} ({nxt[2]})")
            else:
                for c, _, lt in live:
                    if c > cyc:
                        a.blocked_by += [f"{lt}: {x}" for x in accepted(lt)]
                a.notes.append(f"{a.cycle} is {a.status} and no supported cycle fits what the others need")
        if r.needs and a.recommended and a.recommended != r.version:
            a.notes.append(
                f"what {name} needs of the others is declared for {r.version}: check it for {a.recommended} in the "
                "vendor's documentation"
            )
        out.append(a)
    return out


# ---------------------------------------------------------------- the draft matrix


def _key(name: str) -> str:
    k = re.sub(r"[^A-Za-z0-9_-]+", "-", name).strip("-")
    return k or "group"


def draft_matrix(result: ScanResult, today: dt.date) -> str:
    """A matrix file to review: the groups `advise` found (also-move sets and exact pins between installed packages),
    plus the groups, holds and resources of the matrix in force. Not finalized: the owner checks it and sets
    `finalized` and `review_by`."""
    groups: dict[str, tuple[list[str], list[str], str]] = {}
    seen: set[tuple[frozenset[str], tuple[str, ...]]] = set()

    def add(name: str, pkgs: Iterable[str], locs: list[str], why: str) -> None:
        members = sorted(set(pkgs))
        key = (frozenset(members), tuple(sorted(locs)))
        if len(members) < 2 or key in seen:
            return
        seen.add(key)
        base, n = _key(name), 2
        while _key(name) in groups:
            name = f"{base}-{n}"
            n += 1
        groups[_key(name)] = (members, sorted(locs), why)

    if result.matrix:
        for name, g in result.matrix.groups.items():
            add(name, g.packages, g.locations, "from the matrix in force")
    for a in result.advice:
        if a.also_move:
            add(f"move-{a.package}", [a.package, *(m.package for m in a.also_move)], [a.location],
                f"advise: {a.package} {a.recommended} moves with these")  # fmt: skip
    for loc, env in sorted(result._graph.items()):
        parent = {n: n for n in env}

        def find(x: str, parent: dict[str, str] = parent) -> str:
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x

        for dep, entry in env.items():
            for text in _requires(entry):
                r = compat.requirement(text)
                if r is None or normalize(r.name) not in env or dep in TOOLING:
                    continue
                if any(s.operator in ("==", "===", "~=") for s in r.specifier):
                    parent[find(dep)] = find(normalize(r.name))
        clusters: dict[str, list[str]] = {}
        for n in env:
            clusters.setdefault(find(n), []).append(n)
        for members in sorted(clusters.values()):
            if len(members) > 1:
                add(f"pinned-{sorted(members)[0]}", members, [loc], "exact pins between installed packages")
    q = json.dumps
    lines = [
        f"# vulniproof advise: draft compatibility matrix, {today}.",
        "# Check every group, hold and resource against the vendors' documentation, then set both dates:",
        f"# finalized = {today}",
        f"# review_by = {today + dt.timedelta(days=30)}",
        "",
    ]
    for name, (members, locs, why) in sorted(groups.items()):
        lines += [f"[groups.{name}]  # {why}", f"packages = [{', '.join(q(m) for m in members)}]"]
        if locs:
            lines.append(f"locations = [{', '.join(q(x) for x in locs)}]")
        lines.append("")
    if result.matrix and result.matrix.holds:
        lines.append("[holds]")
        lines += [f"{q(n)} = {q(s)}" for n, s in sorted(result.matrix.holds.items())] + [""]
    for name, res in sorted((result.matrix.resources if result.matrix else {}).items()):
        lines += [f"[resources.{q(name)}]", f"version = {q(res.version)}"]
        if res.product:
            lines.append(f"product = {q(res.product)}")
        if res.needs:
            lines.append("needs = { " + ", ".join(f"{q(o)} = {q(s)}" for o, s in sorted(res.needs.items())) + " }")
        if res.note:
            lines.append(f"note = {q(res.note)}")
        lines.append("")
    if not groups and not (result.matrix and (result.matrix.holds or result.matrix.resources)):
        lines += ["# No groups found: no package here must move with another.", ""]
    return "\n".join(lines)


# ---------------------------------------------------------------- the run


def _covered(items: list[Advice]) -> None:
    """A package that cannot move alone (BLOCKED) may move as part of another package's step: say which one. Its
    target is a clean version (an 'also move' version has no known advisory)."""
    for a in items:
        if a.status != "BLOCKED":
            continue
        for b in items:
            m = next((m for m in b.also_move if m.package == a.package), None) if b.status == "RECOMMENDED" else None
            if m:
                a.notes.append(f"moves to {m.to} as part of {b.package} {b.recommended} (see that row)")
                break


def run(result: ScanResult, http: HttpClient, opts: Options, runner: Runner | None = None) -> None:
    """Fills result.advice, result.python_readiness and result.resources, and adds the 'advise' source."""
    runner = runner or _run
    facts = Facts(http)
    engine = Engine(facts, result.matrix)
    wheres = places(result, opts)
    try:
        names = {n for w in wheres for n in w.installed}
        with progress.waiting(f"PyPI release facts for {len(names)} packages"):
            facts.prefetch(names)
        for w in wheres:
            by_pkg: dict[tuple[str, str], list[Finding]] = {}
            for f in result.findings:
                if w.location in f.locations and f.package in w.installed:
                    by_pkg.setdefault((f.package, w.installed[f.package]), []).append(f)
            LOG.info(
                "      %s: Python %s, %s, %d vulnerable package(s)", w.location, w.python, w.plat.name, len(by_pkg)
            )
            items = []
            for (n, v), fs in sorted(by_pkg.items()):
                with progress.waiting(f"versions of {n}"):
                    a = engine.advise(w, n, v, fs, opts.today)
                LOG.info(
                    "        %-28s %-12s -> %s", n, v, f"{a.recommended} ({a.status})" if a.recommended else a.status
                )
                items.append(a)
            _covered(items)
            if opts.resolve and any(a.status == "RECOMMENDED" for a in items):
                with progress.waiting(f"pip: checking that the set of {w.location} installs together"):
                    prove(w, items, facts, runner)
                rec = [a for a in items if a.status == "RECOMMENDED"]
                other = [f"{a.package} ({a.proof})" for a in rec if a.proof != "yes"]
                LOG.info(
                    "        proof by pip: %d of %d recommended version(s) install with the rest%s",
                    len(rec) - len(other), len(rec),
                    f"; not proved: {', '.join(other)} (the reason is in the report)" if other else "",
                )  # fmt: skip
            result.advice += items
            with progress.waiting(f"Python upgrade readiness for {w.location}"):
                pr = python_readiness(w, facts, opts.today)
            if pr is not None:
                result.python_readiness.append(pr)
        result.resources = resources(result.matrix, facts, opts.today)
    except (HttpError, ValueError, KeyError) as exc:
        facts.failed.append(f"advise stopped: {exc}")
    result.sources.append(
        SourceInfo(
            name="advise",
            status="failed" if facts.failed else "ok",
            detail="; ".join(facts.failed[:10]) if facts.failed else "PyPI release facts, OSV, endoflife.date, pip",
            fetched_at=dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
        )
    )
