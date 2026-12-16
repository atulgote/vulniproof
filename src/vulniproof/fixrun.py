"""Fix dry run and apply (BRD BR-42, BR-44; architecture AD-36; owner decisions Q11-Q14 of 2026-12-15), VP-110.

`vulniproof fix dry-run VR-###` on the record's branch:

1. per place of the record (an environment or a requirement file), the candidate set: every package of that place
   as the matrix records it, with the record's targets and also-moves applied;
2. pip `install --dry-run --report` (wheels only, the place's Python): the set must resolve; no package is
   downloaded (Q12);
3. the resolved set is checked like a scan: the record's ids must be gone and no id may appear that was not open
   in that place before. A requirement file names only the direct packages, so for an id in what they pull in the
   file as it is now is resolved and checked the same way: an id found there too is not new;
4. the download size, from the file sizes PyPI lists;
5. only when asked (`--build-env`, or `--run-tests`): a virtual environment outside the project (Q13), within the
   download limit (BR-44: `download_limit_mb`, default 200 MB; a size PyPI does not list counts as over),
   `pip install --no-deps --require-hashes` of the resolved set, `pip check`;
6. only with `--run-tests`: the project's `test_command` in that environment (Q11).

GO when every step that ran passed, else STOP; written as `vulniproof/fixes/VR-###/dry-run.json` + `dry-run.md`,
bound to the commit. The project and its environments are never changed by a dry run.

`vulniproof fix apply VR-###`: only after GO for the same commit. Requirement-file pins are rewritten (`name==old`
-> `name==new`; a package the file does not declare gets a pin line); an environment moves only with `--install`
(its `pip freeze` is kept outside the project first, the restore point); `rollback.md` names the commit the fix
started from, the pins before and after and how to undo it (VP-111); then the final commit on the fix branch.
Never pushes or merges (D6).
"""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable
from typing import Any, Literal
from urllib.parse import unquote, urlparse

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version
from pydantic import BaseModel, Field

from vulniproof import compat, fix, horizon, register
from vulniproof import matrix as dep_matrix
from vulniproof.http import HttpClient, HttpError
from vulniproof.model import Component, ScanResult
from vulniproof.names import normalize
from vulniproof.pipargs import conflict, pip_command, pip_for, pip_missing, without_progress
from vulniproof.progress import LOG, waiting
from vulniproof.scan import READERS, collect_specs, evaluate
from vulniproof.targets import TargetError, discover

DRY_JSON = "dry-run.json"
DRY_MD = "dry-run.md"
APPLY_JSON = "apply.json"
DRY_SCHEMA: Literal["vulniproof-fix-dry-run/v1"] = "vulniproof-fix-dry-run/v1"
APPLY_SCHEMA: Literal["vulniproof-fix-apply/v1"] = "vulniproof-fix-apply/v1"
DEFAULT_LIMIT_MB = 200
MB = 1024 * 1024
TEST_TIMEOUT = 3600
ENV_DIR_VAR = "VULNIPROOF_ENV_DIR"
MAX_LEFT_OUT = 20
NO_WHEEL = re.compile(r"(?:No matching distribution found for|satisfies the requirement) ([A-Za-z0-9][A-Za-z0-9._-]*)")

Runner = Callable[[list[str], str | None, dict[str, str] | None, int], tuple[int, str]]


def _run(
    cmd: list[str], cwd: str | None = None, env: dict[str, str] | None = None, timeout: int = 1800
) -> tuple[int, str]:
    try:
        p = subprocess.run(  # noqa: S603 - argument list, no shell
            cmd, cwd=cwd, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=timeout, check=False,
        )  # fmt: skip
    except FileNotFoundError as exc:
        return 127, str(exc)
    except subprocess.TimeoutExpired:
        return 124, f"stopped after {timeout} s"
    return p.returncode, (p.stdout or "") + (p.stderr or "")


class Step(BaseModel):
    name: str
    result: Literal["pass", "stop", "not run"]
    note: str = ""


class PlaceRun(BaseModel):
    place: str = Field(description="the environment or requirement file, relative, '/' separators")
    kind: Literal["environment", "requirement file"]
    python: str = Field(description="the Python the set was resolved for")
    platform: str = Field("", description="the platform the set was resolved for; an environment: this machine")
    changes: list[str] = Field(description="'package old -> new' of this record in this place")
    candidate: list[str] = Field(default_factory=list, description="the resolved set, 'name==version'")
    hashes: dict[str, str] = Field(default_factory=dict, description="name -> sha256 of the file pip chose")
    download_mb: float | None = Field(None, description="total download in MB; None: a size is not listed")
    biggest: list[str] = Field(default_factory=list, description="the largest downloads, 'name version: N MB'")
    ids_left: list[str] = Field(default_factory=list, description="the record's ids still found after the fix")
    new_ids: list[str] = Field(default_factory=list, description="ids the candidate has that were not open here")
    indirect_ids: list[str] = Field(
        default_factory=list,
        description="requirement file: ids of packages it does not name, found with the fix and without it: not new",
    )
    steps: list[Step] = Field(default_factory=list)


class DryRun(BaseModel):
    """vulniproof/fixes/VR-###/dry-run.json."""

    schema_: Literal["vulniproof-fix-dry-run/v1"] = Field(DRY_SCHEMA, alias="schema")
    vr: str
    branch: str
    commit: str = Field(description="the commit the dry run ran on; apply needs the same")
    by: str
    at: str
    tool_version: str
    build_env: bool
    run_tests: bool
    download_limit_mb: int
    places: list[PlaceRun]
    verdict: Literal["GO", "STOP"]
    reasons: list[str] = Field(default_factory=list, description="why STOP")
    not_run: list[str] = Field(default_factory=list, description="steps not run and how to ask for them")
    warnings: list[str] = Field(default_factory=list)


class Applied(BaseModel):
    """vulniproof/fixes/VR-###/apply.json."""

    schema_: Literal["vulniproof-fix-apply/v1"] = Field(APPLY_SCHEMA, alias="schema")
    vr: str
    branch: str
    dry_run_commit: str
    by: str
    at: str
    tool_version: str
    files: list[str] = Field(default_factory=list, description="requirement files changed")
    lines: list[str] = Field(default_factory=list, description="'file: old line -> new line'")
    environments: list[str] = Field(default_factory=list, description="environments moved (--install)")
    restore_points: dict[str, str] = Field(
        default_factory=dict, description="environment -> file name of its pip freeze, kept outside the project"
    )
    not_moved: list[str] = Field(default_factory=list, description="environments left as they were, and why")


# ---------------------------------------------------------------- helpers


def env_home(project: str, override: str | None = None) -> str:
    """Where candidate environments and restore points live: never inside the project (Q13)."""
    if override:
        base = override
    elif os.environ.get(ENV_DIR_VAR):
        base = os.environ[ENV_DIR_VAR]
    elif os.name == "nt" and os.environ.get("LOCALAPPDATA"):
        base = os.path.join(os.environ["LOCALAPPDATA"], "vulniproof", "envs")
    else:
        base = os.path.join(os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache"), "vulniproof", "envs")
    return os.path.join(os.path.abspath(base), re.sub(r"[^A-Za-z0-9._-]+", "-", project) or "project")


def inside(path: str, root: str) -> bool:
    try:
        rel = os.path.relpath(os.path.abspath(path), os.path.abspath(root))
    except ValueError:  # another drive (Windows)
        return False
    return rel == "." or not (rel == ".." or rel.startswith(".." + os.sep))


def _slug(place: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "-", place).strip("-") or "place"


def _venv_exe(env: str) -> str:
    return os.path.join(env, "Scripts", "python.exe") if os.name == "nt" else os.path.join(env, "bin", "python")


def _short(version: str) -> str:
    return ".".join(version.split(".")[:2])


def _my_python() -> str:
    return f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"


def changes_by_place(record: fix.FixRecord) -> tuple[dict[str, dict[str, tuple[str, str]]], list[str]]:
    """place -> package -> (old, new), from the record's targets and moves; and the parts with no fix known."""
    out: dict[str, dict[str, tuple[str, str]]] = {}
    missing = []
    for p in record.parts:
        here = out.setdefault(p.place, {})
        if not p.target:
            missing.append(f"{p.package} {p.version} in {p.place}: no fix known")
            continue
        here[p.package] = (p.version, p.target)
        for mv in p.moves:  # "package version -> to"
            m = re.match(r"^(\S+) (\S+) -> (\S+)$", mv)
            if m:
                here.setdefault(normalize(m.group(1)), (m.group(2), m.group(3)))
    return out, missing


def place_kind(m: dep_matrix.MatrixDoc, place: str) -> Literal["environment", "requirement file"]:
    envs = {i.environment for r in m.rows for i in r.installed} | set(m.pairs)
    return "environment" if place in envs else "requirement file"


def candidate_lines(m: dep_matrix.MatrixDoc, place: str, kind: str, changes: dict[str, tuple[str, str]]) -> list[str]:
    """Requirement lines of the whole place with the changes applied."""
    have: dict[str, str] = {}
    for r in m.rows:
        if kind == "environment":
            for i in r.installed:
                if i.environment == place and i.flag != "environment tooling":
                    have[r.package] = f"{r.package}=={i.version}"
        else:
            for d in r.declared:
                if d.file == place:
                    have[r.package] = (
                        f"{r.package}=={d.version}" if d.pinned and d.version
                        else f"{r.package}>={d.version}" if d.version else r.package
                    )  # fmt: skip
    for name, (_old, new) in changes.items():
        have[name] = f"{name}=={new}"
    return [have[k] for k in sorted(have)]


def place_python(root: str, m: dep_matrix.MatrixDoc, place: str, kind: str, setting: str) -> tuple[str, str | None]:
    """(the Python version to resolve for, an interpreter of that version to build with, if one is known)."""
    env = place if kind == "environment" else next((e for e, files in m.pairs.items() if place in files), None)
    env_python = horizon.venv_python_full(os.path.join(root, env)) if env else None
    exe = _venv_exe(os.path.join(root, env)) if env and env_python else None
    if exe and not os.path.isfile(exe):
        exe = None
    if setting:
        if exe and env_python and _short(env_python) == _short(setting):
            return setting, exe
        return setting, sys.executable if _short(_my_python()) == _short(setting) else None
    if env_python:
        return env_python, exe
    return _my_python(), sys.executable


def _hash(item: dict[str, Any]) -> str | None:
    info = (item.get("download_info") or {}).get("archive_info") or {}
    h = (info.get("hashes") or {}).get("sha256")
    if h:
        return str(h)
    old = str(info.get("hash") or "")
    return old.split("=", 1)[1] if old.startswith("sha256=") else None


def resolve(
    lines: list[str], python: str, run: Runner, plat: compat.Platform | None = None
) -> tuple[bool, str, list[dict[str, Any]]]:
    """pip's dry run of the set: (resolves, pip's words when not, the report's install items)."""
    plat = plat or compat.platform(None)
    with tempfile.TemporaryDirectory(prefix="vulniproof-fix-") as tmp:
        req, rep = os.path.join(tmp, "set.txt"), os.path.join(tmp, "report.json")
        with open(req, "w", encoding="utf-8") as fh:
            fh.write("".join(f"{x}\n" for x in lines))
        cmd = [*pip_for(python, plat), "install", "--dry-run", "--ignore-installed", "--only-binary", ":all:",
               "--disable-pip-version-check", "--no-input", "--python-version", python,
               "--report", rep, "-r", req]  # fmt: skip
        if plat.foreign:
            for tag in plat.tags:
                cmd += ["--platform", tag]
        with waiting(f"pip resolves the set for Python {python}, {plat.name}"):
            code, out = run(cmd, None, None, 1800)
        if pip_missing(out):
            return False, "pip is not available to vulniproof", []
        if code != 0 or not os.path.isfile(rep):
            if why := conflict(out):
                return False, why, []
            keep = [  # pip's reasons; its list of versions skipped for another Python is noise and comes first
                ln.strip()[:300]
                for ln in without_progress(out)
                if re.search(r"conflict|cannot|could not|requires|error|no matching", ln, re.I)
                and not re.search(r"Ignored the following (yanked )?versions", ln)
            ]
            return False, (" | ".join(keep[-6:]) or out.strip()[-600:] or "pip failed without a message")[:900], []
        with open(rep, encoding="utf-8") as fh:
            report = json.load(fh)
    return True, "", list(report.get("install") or [])


def sizes(items: list[dict[str, Any]], http: HttpClient) -> tuple[int | None, list[tuple[int, str]]]:
    """Total bytes of the files pip chose, from PyPI's JSON API; None when a size is not listed."""
    total: int | None = 0
    each: list[tuple[int, str]] = []
    for it in items:
        meta = it.get("metadata") or {}
        name, version = str(meta.get("name", "")), str(meta.get("version", ""))
        url = str((it.get("download_info") or {}).get("url", ""))
        filename = unquote(os.path.basename(urlparse(url).path))
        size = None
        try:
            doc = http.get_json(f"https://pypi.org/pypi/{normalize(name)}/{version}/json")
            size = next((int(u["size"]) for u in doc.get("urls") or [] if u.get("filename") == filename), None)
        except (HttpError, ValueError, KeyError, TypeError):
            size = None
        if size is None:
            total = None
            each.append((-1, f"{name} {version}: size not listed"))
        else:
            if total is not None:
                total += size
            each.append((size, f"{name} {version}: {size / MB:.1f} MB"))
    each.sort(key=lambda x: -x[0])
    return total, each


def limit_message(vr: str, place: str, total: int | None, biggest: list[str], limit: int) -> str:
    need = "an unknown amount" if total is None else f"about {total / MB:,.0f} MB"
    top = ", ".join(biggest[:3])
    return (
        f"{vr} dry run, {place}: a candidate environment needs {need} of downloads ({top}), above the download limit "
        f"of {limit} MB (BR-44). Nothing was downloaded. To allow it: set download_limit_mb in "
        f"vulniproof/settings.toml, or run again with --download-limit-mb "
        f"{max(limit * 2, (total or 0) // MB + 100) if total is not None else 'N'}."
    )


def _resolve_wheels(
    lines: list[str], python: str, run: Runner, changes: dict[str, tuple[str, str]], plat: compat.Platform
) -> tuple[bool, str, list[dict[str, Any]], list[str]]:
    """`resolve`, again without the packages that have no wheel (never one of the changes); and their names."""
    ok, words, items = resolve(lines, python, run, plat)
    left: list[str] = []
    while not ok and len(left) < MAX_LEFT_OUT:
        gone = {normalize(n) for n in NO_WHEEL.findall(words)} - set(changes) - set(left)
        if not gone:
            break
        left += sorted(gone)
        lines = [x for x in lines if normalize(re.split(r"[<>=!~\[; ]", x, maxsplit=1)[0]) not in gone]
        ok, words, items = resolve(lines, python, run, plat)
    return ok, words, items, left


def _check(items: list[dict[str, Any]], what: str, place: str, http: HttpClient) -> ScanResult:
    """A scan of the set pip resolved."""
    res = collect_specs([])
    res.root = what
    res.components = [
        Component(
            name=normalize(str((i.get("metadata") or {}).get("name"))),
            version=str((i.get("metadata") or {}).get("version")),
            location=place,
        )
        for i in items
    ]
    res.targets[0].components = len(res.components)
    evaluate(res, http)
    return res


def _found_ids(result_findings: list[Any]) -> dict[str, set[str]]:
    """canonical id -> its names (id + aliases)."""
    return {f.id: {f.id, *f.aliases} for f in result_findings}


# ---------------------------------------------------------------- dry run


def _branch_and_record(root: str, vr: str) -> tuple[str, fix.Started, str]:
    if not fix._VR.match(vr):
        raise fix.FixError(f"{vr}: give a fix record id as VR-###")
    head = fix._run_git(root, "rev-parse", "--abbrev-ref", "HEAD")
    if head.returncode != 0:
        raise fix.FixError("not a git work tree: a fix needs git")
    branch = head.stdout.strip()
    if not branch.startswith(f"{fix.BRANCH_PREFIX}{vr}-"):
        raise fix.FixError(f"on branch {branch}: switch to the branch of {vr} ({fix.BRANCH_PREFIX}{vr}-...) first")
    folder = os.path.join(root, "vulniproof", fix.FOLDER, vr)
    try:
        with open(os.path.join(folder, fix.RECORD), encoding="utf-8") as fh:
            rec = fix.Started.model_validate_json(fh.read())
    except (OSError, ValueError) as exc:
        raise fix.FixError(
            f"no readable vulniproof/{fix.FOLDER}/{vr}/{fix.RECORD}: run 'vulniproof fix start {vr}'"
        ) from exc
    return branch, rec, folder


def _dirty_outside(root: str, vr: str) -> list[str]:
    own = f"vulniproof/{fix.FOLDER}/{vr}/"
    out = fix._run_git(root, "status", "--porcelain", "--untracked-files=all").stdout
    paths = [ln[3:].strip().strip('"') for ln in out.splitlines() if ln.strip()]
    return [p for p in paths if not p.replace("\\", "/").startswith(own)]


def dry_run(
    root: str,
    vr: str,
    *,
    http: HttpClient,
    by: str,
    tool_version: str,
    python_setting: str = "",
    platform_setting: str = "",
    test_command: str = "",
    build_env: bool = False,
    run_tests: bool = False,
    limit_mb: int = DEFAULT_LIMIT_MB,
    env_dir: str | None = None,
    keep_env: bool = False,
    run: Runner | None = None,
) -> DryRun:
    run = run or _run
    branch, rec, folder = _branch_and_record(root, vr)
    if dirty := _dirty_outside(root, vr):
        raise fix.FixError(f"uncommitted changes outside vulniproof/{fix.FOLDER}/{vr}/: {', '.join(dirty[:5])}")
    m = dep_matrix.read(os.path.join(root, "vulniproof"))
    if m is None:
        raise fix.FixError(
            "no vulniproof/matrix.json on this branch: it comes from main (run 'vulniproof scan .' there)"
        )
    commit = fix._run_git(root, "rev-parse", "HEAD").stdout.strip()
    build_env = build_env or run_tests
    home = env_home(os.path.basename(root), env_dir)
    if build_env and inside(home, root):
        raise fix.FixError(f"{home} is inside the project: candidate environments live outside it (Q13)")
    here = compat.platform(None)
    try:
        target_platform = compat.platform(platform_setting or None)
    except compat.PlatformError as exc:
        raise fix.FixError(f"platform in vulniproof/settings.toml: {exc}") from exc
    by_place, missing = changes_by_place(rec.record)
    open_before = {i for imp in m.impacts for i in imp.ids}  # a package pulled in elsewhere: not new to the project
    reasons = list(missing)
    warnings: list[str] = []
    places: list[PlaceRun] = []
    record_ids = set(rec.record.ids)
    for place in sorted(by_place):
        changes = by_place[place]
        kind = place_kind(m, place)
        python, exe = place_python(root, m, place, kind, python_setting)
        plat = here if kind == "environment" else target_platform  # an environment is on this machine
        pr = PlaceRun(place=place, kind=kind, python=python, platform=plat.name,
                      changes=[f"{n} {o} -> {t}" for n, (o, t) in sorted(changes.items())])  # fmt: skip
        places.append(pr)
        if not changes:
            pr.steps.append(Step(name="resolve", result="not run", note="nothing to change here"))
            continue
        if kind == "requirement file":  # what apply will write; a file it cannot change is STOP here, not after GO
            _, notes, problems = edit(root, place, changes, vr)
            if problems:
                pr.steps.append(Step(name="edit", result="stop", note="; ".join(problems)))
                reasons += [f"{place}: {x}" for x in problems]
                continue
            pr.steps.append(Step(name="edit", result="pass", note="; ".join(notes) or "already at the new versions"))
        LOG.info("%s: resolving %s (%d change(s), Python %s, %s)", vr, place, len(changes), python, plat.name)
        lines = candidate_lines(m, place, kind, changes)
        ok, words, items, left = _resolve_wheels(lines, python, run, changes, plat)
        if left:
            note = (f"left out of the candidate (no wheel on PyPI for Python {python}, {plat.name}: source only, not "
                    f"on PyPI, or not for this Python or platform): {', '.join(left)}")  # fmt: skip
            if not python_setting:
                note += (f"; Python {python} was taken because python is empty in vulniproof/settings.toml: if the "
                         'project runs on another Python, set it there (e.g. python = "3.10")')  # fmt: skip
            warnings.append(f"{place}: {note}")
        if not ok:
            pr.steps.append(Step(name="resolve", result="stop", note=words))
            reasons.append(f"{place}: the fixed set does not resolve: {words}")
            continue
        pr.candidate = sorted(
            f"{normalize(str((i.get('metadata') or {}).get('name')))}=={(i.get('metadata') or {}).get('version')}"
            for i in items
        )
        pr.hashes = {normalize(str((i.get("metadata") or {}).get("name"))): h for i in items if (h := _hash(i))}
        pr.steps.append(Step(name="resolve", result="pass", note=f"{len(items)} packages resolve together for "
                             f"{plat.name}" + (f"; {note}" if left else "")))  # fmt: skip
        # re-scan
        res = _check(items, f"fix dry-run {vr} {place}", place, http)
        if res.errors:
            pr.steps.append(Step(name="re-scan", result="stop", note="; ".join(res.errors)[:600]))
            reasons.append(f"{place}: the re-scan did not complete: {res.errors[0]}")
            continue
        found = _found_ids(res.findings)
        before = open_before
        pr.ids_left = sorted(i for i, names in found.items() if names & record_ids)
        pr.new_ids = sorted(i for i, names in found.items() if not names & before and not names & record_ids)
        bad = [f"{f.package} {f.version} {f.id}" for f in res.findings if f.malicious]
        unsure = ""
        if pr.new_ids and kind == "requirement file":
            LOG.info("%s: resolving %s as it is now, to tell new ids from old ones", vr, place)
            ok_now, why_not, items_now, _ = _resolve_wheels(candidate_lines(m, place, kind, {}), python, run, {}, plat)
            now = _check(items_now, f"fix dry-run {vr} {place} as it is now", place, http) if ok_now else None
            if now is None or now.errors:
                why_not = why_not if now is None else now.errors[0]
                unsure = (f" (ids of packages the file does not name may be old: the file as it is now could not be "
                          f"checked: {why_not})")  # fmt: skip
            else:
                open_now = {n for f in now.findings for n in (f.id, *f.aliases)}
                pr.indirect_ids = [i for i in pr.new_ids if found[i] & open_now]
                pr.new_ids = [i for i in pr.new_ids if not found[i] & open_now]
            if pr.indirect_ids:
                old = set(pr.indirect_ids)
                have = sorted({f"{f.package} {f.version}" for f in res.findings if f.id in old})
                warnings.append(
                    f"{place}: {len(old)} known vulnerability id(s) in packages the file does not name "
                    f"({', '.join(have[:8])}{' ...' if len(have) > 8 else ''}) are open with and without this fix: "
                    "not new, not closed by it, and not in the register; scan the environment to see and fix them"
                )
        if pr.ids_left or pr.new_ids or bad:
            note = "; ".join(filter(None, [
                f"still found: {', '.join(pr.ids_left)}" if pr.ids_left else "",
                f"new: {', '.join(pr.new_ids)}{unsure}" if pr.new_ids else "",
                f"malicious: {', '.join(bad)}" if bad else "",
            ]))  # fmt: skip
            pr.steps.append(Step(name="re-scan", result="stop", note=note))
            reasons.append(f"{place}: {note}")
        else:
            pr.steps.append(
                Step(
                    name="re-scan",
                    result="pass",
                    note=f"the record's ids are gone; no new id ({len(found)} still open from before)",
                )
            )
        # download size
        total, each = sizes(items, http)
        pr.download_mb = None if total is None else round(total / MB, 1)
        pr.biggest = [t for _, t in each[:5]]
        shown = "unknown (a size is not listed)" if total is None else f"{total / MB:,.1f} MB"
        over = total is None or total > limit_mb * MB
        where = "above" if over else "within"
        size_note = f"a candidate environment would download {shown}; {where} the download limit of {limit_mb} MB"
        if over and not build_env:
            size_note += " (nothing is downloaded now; the limit applies to --build-env)"
        pr.steps.append(Step(name="download size", result="stop" if over and build_env else "pass", note=size_note))
        if not build_env:
            continue
        if over:
            msg = limit_message(vr, place, total, pr.biggest, limit_mb)
            LOG.warning("%s", msg)
            warnings.append(msg)
            pr.steps.append(Step(name="candidate environment", result="not run", note="not built: nothing downloaded"))
            reasons.append(f"{place}: above the download limit of {limit_mb} MB; nothing downloaded")
            continue
        if not plat.runs_here:
            note = (f"a set for {plat.name} cannot be installed on {here.name}: run the dry run with --build-env on "
                    f"{plat.name}, or without it here")  # fmt: skip
            pr.steps.append(Step(name="candidate environment", result="stop", note=note))
            reasons.append(f"{place}: {note}")
            continue
        if exe is None:
            note = f"no Python {python} on this machine to build it with (settings python, or the environment's own)"
            pr.steps.append(Step(name="candidate environment", result="stop", note=note))
            reasons.append(f"{place}: {note}")
            continue
        missing_hash = [c for c in pr.candidate if c.split("==")[0] not in pr.hashes]
        if missing_hash:
            note = f"pip's report has no sha256 for {', '.join(missing_hash[:4])}: not installed without one"
            pr.steps.append(Step(name="candidate environment", result="stop", note=note))
            reasons.append(f"{place}: {note}")
            continue
        target = os.path.join(home, vr, _slug(place))
        ok_env, note_env = _build(target, exe, pr, run)
        pr.steps.append(Step(name="candidate environment", result="pass" if ok_env else "stop", note=note_env))
        if not ok_env:
            reasons.append(f"{place}: {note_env}")
        elif run_tests:
            ok_t, note_t = _tests(root, target, test_command, run)
            pr.steps.append(Step(name="tests", result="pass" if ok_t else "stop", note=note_t))
            if not ok_t:
                reasons.append(f"{place}: {note_t}")
        if not keep_env:
            shutil.rmtree(target, ignore_errors=True)
            _drop_empty(os.path.dirname(target), stop=os.path.dirname(home))
    not_run = []
    if not build_env:
        not_run.append("candidate environment + pip check: not built (ask with --build-env)")
    if not run_tests:
        not_run.append("the project's tests: not run (ask with --run-tests)")
    out = DryRun(
        vr=vr, branch=branch, commit=commit, by=by, at=register.now(), tool_version=tool_version,
        build_env=build_env, run_tests=run_tests, download_limit_mb=limit_mb, places=places,
        verdict="STOP" if reasons else "GO", reasons=reasons, not_run=not_run, warnings=warnings,
    )  # fmt: skip
    write_dry_run(folder, out)
    return out


def _drop_empty(folder: str, stop: str) -> None:
    """Remove the folders left empty by a removed environment, up to (not including) stop."""
    while os.path.normcase(os.path.abspath(folder)) != os.path.normcase(os.path.abspath(stop)):
        try:
            os.rmdir(folder)
        except OSError:
            return
        folder = os.path.dirname(folder)


def _build(target: str, exe: str, pr: PlaceRun, run: Runner) -> tuple[bool, str]:
    shutil.rmtree(target, ignore_errors=True)
    os.makedirs(os.path.dirname(target), exist_ok=True)
    code, out = run([exe, "-m", "venv", "--without-pip", target], None, None, 600)
    if code != 0:
        return False, f"the virtual environment could not be made: {out.strip()[-300:]}"
    py = _venv_exe(target)
    req = os.path.join(os.path.dirname(target), f"{os.path.basename(target)}-hashed.txt")
    with open(req, "w", encoding="utf-8") as fh:
        fh.write("".join(f"{c} --hash=sha256:{pr.hashes[c.split('==')[0]]}\n" for c in pr.candidate))
    try:
        code, out = run([*pip_command(), "--python", py, "install", "--no-deps", "--require-hashes",
                         "--only-binary", ":all:", "--disable-pip-version-check", "--no-input", "-r", req],
                        None, None, 3600)  # fmt: skip
    finally:
        os.remove(req)
    if code != 0:
        return False, f"pip install into the candidate environment failed: {out.strip()[-400:]}"
    code, out = run([*pip_command(), "--python", py, "check"], None, None, 600)
    if code != 0:
        return False, f"pip check: {out.strip()[-400:]}"
    return True, f"built outside the project and installed with hashes ({len(pr.candidate)} packages); pip check passed"


def _tests(root: str, target: str, test_command: str, run: Runner) -> tuple[bool, str]:
    if not test_command.strip():
        return False, "no test_command in vulniproof/settings.toml: set it (vulniproof init) to run the tests"
    env = dict(os.environ)
    env["VIRTUAL_ENV"] = target
    env["PATH"] = os.path.dirname(_venv_exe(target)) + os.pathsep + env.get("PATH", "")
    env.pop("PYTHONHOME", None)
    cmd = shlex.split(test_command, posix=os.name != "nt")
    LOG.info("running the project's tests in the candidate environment: %s", test_command)
    code, out = run(cmd, root, env, TEST_TIMEOUT)
    tail = out.strip().splitlines()[-1:] or [""]
    if code == 0:
        return True, f"`{test_command}` passed: {tail[0][:200]}"
    return False, f"`{test_command}` exit {code}: {tail[0][:300]}"


def dry_markdown(d: DryRun) -> str:
    lines = [
        f"# {d.vr}: dry run — **{d.verdict}**",
        "",
        "| | |",
        "| --- | --- |",
        f"| Branch / commit | `{d.branch}` @ `{d.commit[:7]}` |",
        f"| Run by | {d.by} (git user), {d.at} |",
        f"| vulniproof | {d.tool_version} |",
        f"| Candidate environment | {'built' if d.build_env else 'not built'} "
        f"(download limit {d.download_limit_mb} MB) |",
        f"| Project tests | {'run' if d.run_tests else 'not run'} |",
        "",
    ]
    if d.reasons:
        lines += ["## Why STOP", ""] + [f"- {r}" for r in d.reasons] + [""]
    if d.warnings:
        lines += ["## Warnings", ""] + [f"- {w}" for w in d.warnings] + [""]
    if d.not_run:
        lines += ["## Not run", ""] + [f"- {x}" for x in d.not_run] + [""]
    for p in d.places:
        lines += [
            f"## {p.kind.capitalize()} `{p.place}` (Python {p.python}{', ' + p.platform if p.platform else ''})",
            "",
            "Changes: " + ("; ".join(p.changes) or "none"),
            "",
        ]
        lines += ["| Step | Result | Note |", "| --- | --- | --- |"]
        lines += [f"| {s.name} | {s.result} | {fix._cell(s.note)} |" for s in p.steps]
        if p.biggest:
            lines += ["", "Largest downloads: " + "; ".join(p.biggest)]
        lines.append("")
    if d.verdict == "GO":
        lines.append(f"Next: `vulniproof fix apply {d.vr}` on this commit (`--install` also moves the environment).")
    return "\n".join(lines) + "\n"


def write_dry_run(folder: str, d: DryRun) -> None:
    os.makedirs(folder, exist_ok=True)
    with open(os.path.join(folder, DRY_JSON), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(d.model_dump_json(by_alias=True, indent=1) + "\n")
    with open(os.path.join(folder, DRY_MD), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(dry_markdown(d))


# ---------------------------------------------------------------- apply


def _letters(name: str) -> str:
    return r"[-_.]+".join(re.escape(x) for x in re.split(r"[-_.]+", name))


def _named_re(name: str) -> re.Pattern[str]:
    """A requirement line for `name` (not `name-more`): before the name, the name and extras, the version part, the
    rest (a marker, a comment)."""
    return re.compile(rf"^(\s*)({_letters(name)}(?:\s*\[[^\]]*\])?)(?![\w.\[-])(\s*)([^;#]*?)(\s*(?:[;#].*)?)$", re.I)


def _same(a: str, b: str) -> bool:
    try:
        return Version(a) == Version(b)
    except InvalidVersion:
        return a == b


def _moved(spec: str, old: str, new: str) -> tuple[str, str]:
    """(the version part that takes `new`, why not). An exact pin moves; a range keeps its shape and its lower limit
    is raised, so that an install can no longer pick an affected version; a name alone gets a lower limit."""
    if not spec:
        return f">={new}", ""
    try:
        SpecifierSet(spec)
    except InvalidSpecifier:
        return spec, "is not a version or a range"
    clauses = spec.split(",")
    pins = [i for i, c in enumerate(clauses) if re.match(r"\s*==", c) and "*" not in c]
    if pins:
        at = clauses[pins[0]].strip().lstrip("=").strip()
        if not _same(at, old) and not _same(at, new):
            return spec, f"is pinned at {at}, the dry run moved it from {old}"
        if not _same(at, new):
            clauses[pins[0]] = re.sub(r"(==\s*)\S+", rf"\g<1>{new}", clauses[pins[0]])
    else:
        low = [i for i, c in enumerate(clauses) if c.strip().startswith(">=")]
        if not low:
            clauses.append(f">={new}")
        elif Version(clauses[low[0]].strip()[2:].strip()) < Version(new):
            clauses[low[0]] = re.sub(r"(>=\s*)\S+", rf"\g<1>{new}", clauses[low[0]])
    moved = ",".join(clauses)
    if not SpecifierSet(moved).contains(new, prereleases=True):
        return spec, f"does not allow {new}"
    return moved, ""


BY_HAND = "change it by hand, commit, then run the dry run again"


def rewrite(text: str, changes: dict[str, tuple[str, str]], vr: str) -> tuple[str, list[str], list[str]]:
    """(new text, 'old -> new' line notes, problems) for a requirement file. A line that already asks for the new
    version (changed by hand) stays as it is."""
    lines = text.splitlines(keepends=True)
    notes, problems = [], []
    for name, (old, new) in sorted(changes.items()):
        named = _named_re(name)
        hits = 0
        for i, ln in enumerate(lines):
            body = ln.rstrip("\r\n")
            m = named.match(body)
            if not m:
                continue
            hits += 1
            spec = m.group(4)
            if hashed := spec.endswith("\\") or "--hash" in spec:  # the hashes are of the old version's files
                spec = spec.split("--hash", 1)[0].rstrip("\\ \t")
            moved, why = _moved(spec, old, new)
            if not why and moved == spec:
                continue
            if hashed:
                why = f"has hashes of {old}: make the file again for {new} (pip-compile, uv pip compile)"
                problems.append(f"{name}: `{spec}` {why}, commit, then run the dry run again")
                continue
            if why:
                problems.append(f"{name}: `{body.strip()}` {why}; set {name} to {new}: {BY_HAND}")
                continue
            parts = (
                (m.group(3), moved) if spec else (moved, m.group(3))
            )  # a name alone: keep the space before a comment
            newline = f"{m.group(1)}{m.group(2)}{''.join(parts)}{m.group(5)}"
            lines[i] = newline + ln[len(body) :]
            notes.append(f"{body.strip()} -> {newline.strip()}")
        if hits == 0:
            nl = "\r\n" if text.endswith("\r\n") else "\n"
            if lines and not lines[-1].endswith(("\n", "\r\n")):
                lines[-1] += nl
            lines.append(f"{name}=={new}  # pinned by vulniproof {vr}{nl}")
            notes.append(f"(not declared) -> {name}=={new}")
    return "".join(lines), notes, problems


def _by_hand(root: str, place: str, kind: str, changes: dict[str, tuple[str, str]]) -> list[str]:
    """pyproject.toml, a lock file, a notebook: never edited by vulniproof. What is still to change in it."""
    try:
        inv = READERS[kind](os.path.join(root, place), root)
    except (TargetError, OSError) as exc:
        return [str(exc)]
    out = []
    for name, (_old, new) in sorted(changes.items()):
        have = [c for c in inv.components if c.name == name]
        if not have or any((compat.vkey(c.version) or Version("0")) < Version(new) for c in have):
            now = f" (now {', '.join(sorted({c.version for c in have}))})" if have else ""
            out.append(f"{name}{now}: vulniproof changes requirement files only; set {name} to {new} here: {BY_HAND}")
    return out


def edit(
    root: str, place: str, changes: dict[str, tuple[str, str]], vr: str
) -> tuple[str | None, list[str], list[str]]:
    """What apply writes in one file: (the new text, None when nothing changes; line notes; problems)."""
    kind = discover.kind_of_file(os.path.basename(place)) or "requirements"
    if kind != "requirements":
        return None, [], _by_hand(root, place, kind, changes)
    try:
        with open(os.path.join(root, place), encoding="utf-8", newline="") as fh:
            text = fh.read()
    except (OSError, ValueError) as exc:
        return None, [], [f"cannot be read: {exc}"]
    new, notes, problems = rewrite(text, changes, vr)
    return (None if new == text else new), notes, problems


def apply(
    root: str,
    vr: str,
    *,
    by: str,
    tool_version: str,
    install: bool = False,
    env_dir: str | None = None,
    run: Runner | None = None,
) -> tuple[Applied, str]:
    """Returns (the record, the new commit)."""
    run = run or _run
    branch, rec, folder = _branch_and_record(root, vr)
    try:
        with open(os.path.join(folder, DRY_JSON), encoding="utf-8") as fh:
            d = DryRun.model_validate_json(fh.read())
    except (OSError, ValueError) as exc:
        raise fix.FixError(f"no readable dry run for {vr}: run 'vulniproof fix dry-run {vr}' first") from exc
    if d.verdict != "GO":
        raise fix.FixError(f"the dry run of {vr} says STOP ({'; '.join(d.reasons[:2])}): nothing applied")
    head = fix._run_git(root, "rev-parse", "HEAD").stdout.strip()
    if d.commit != head:
        raise fix.FixError(f"the dry run ran on {d.commit[:7]}, this is {head[:7]}: run the dry run again")
    if dirty := _dirty_outside(root, vr):
        raise fix.FixError(f"uncommitted changes outside vulniproof/{fix.FOLDER}/{vr}/: {', '.join(dirty[:5])}")
    by_place, _ = changes_by_place(rec.record)
    home = env_home(os.path.basename(root), env_dir)
    # 1. plan every file edit first; any problem: nothing is changed
    edits: dict[str, str] = {}
    out = Applied(vr=vr, branch=branch, dry_run_commit=d.commit, by=by, at=register.now(), tool_version=tool_version)
    problems: list[str] = []
    for p in d.places:
        if p.kind != "requirement file" or not by_place.get(p.place):
            continue
        new, notes, probs = edit(root, p.place, by_place[p.place], vr)
        problems += [f"{p.place}: {x}" for x in probs]
        if new is not None:
            edits[p.place] = new
            out.lines += [f"{p.place}: {n}" for n in notes]
    if problems:
        raise fix.FixError("nothing applied: " + "; ".join(problems[:4]))
    envs = [p for p in d.places if p.kind == "environment" and by_place.get(p.place)]
    if install:
        if inside(home, root):
            raise fix.FixError(f"{home} is inside the project: restore points live outside it")
        for p in envs:
            missing = [c for c in p.candidate if c.split("==")[0] not in p.hashes]
            if missing:
                raise fix.FixError(f"{p.place}: no sha256 for {', '.join(missing[:3])} in the dry run: nothing applied")
    # 2. files
    for place, text in edits.items():
        with open(os.path.join(root, place), "w", encoding="utf-8", newline="") as fh:
            fh.write(text)
    out.files = sorted(edits)
    # 3. environments
    for p in envs:
        if not install:
            out.not_moved.append(
                f"{p.place}: left as it was (move it with --install, or rebuild it from its requirement files)"
            )
            continue
        py = _venv_exe(os.path.join(root, p.place))
        os.makedirs(os.path.join(home, vr), exist_ok=True)
        point = f"restore-point-{_slug(p.place)}-{dt.datetime.now(dt.UTC):%Y%m%d-%H%M%SZ}.txt"
        code, frozen = run([*pip_command(), "--python", py, "freeze", "--all"], None, None, 600)
        if code != 0:
            raise fix.FixError(f"{p.place}: pip freeze failed, the environment was not moved: {frozen.strip()[-300:]}")
        with open(os.path.join(home, vr, point), "w", encoding="utf-8") as fh:
            fh.write(frozen)
        out.restore_points[p.place] = point
        req = os.path.join(home, vr, f"apply-{_slug(p.place)}-hashed.txt")
        with open(req, "w", encoding="utf-8") as fh:
            fh.write("".join(f"{c} --hash=sha256:{p.hashes[c.split('==')[0]]}\n" for c in p.candidate))
        code, words = run([*pip_command(), "--python", py, "install", "--no-deps", "--require-hashes",
                           "--only-binary", ":all:", "--disable-pip-version-check", "--no-input", "-r", req],
                          None, None, 3600)  # fmt: skip
        os.remove(req)
        if code != 0:
            raise fix.FixError(
                f"{p.place}: pip install failed ({words.strip()[-300:]}); its state before is in "
                f"{os.path.join(home, vr, point)}; the requirement files are changed but nothing is committed"
            )
        out.environments.append(p.place)
    # 4. the record, the rollback plan and the final commit
    from vulniproof import fixverify  # here: fixverify imports this module

    with open(os.path.join(folder, APPLY_JSON), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(out.model_dump_json(by_alias=True, indent=1) + "\n")
    with open(os.path.join(folder, fixverify.ROLLBACK_MD), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(fixverify.rollback_text(vr, rec, out))
    rel_folder = f"vulniproof/{fix.FOLDER}/{vr}"
    added = fix._run_git(root, "add", "--", *out.files, rel_folder)
    if added.returncode != 0:
        raise fix.FixError(f"git add: {added.stderr.strip()}")
    moved = sorted({c for p in d.places for c in p.changes})
    msg = (
        f"{vr}: {', '.join(rec.record.packages)} to the fixed versions ({len(rec.record.ids)} vulnerabilities)\n\n"
        f"vulniproof fix apply after the dry run GO on {d.commit[:7]}.\n"
        + "".join(f"- {c}\n" for c in moved)
        + f"Ids: {', '.join(rec.record.ids)}\n"
    )
    done = fix._run_git(root, "commit", "-q", "-m", msg)
    if done.returncode != 0:
        raise fix.FixError(f"git commit: {(done.stderr or done.stdout).strip()[-300:]}")
    return out, fix._run_git(root, "rev-parse", "HEAD").stdout.strip()
