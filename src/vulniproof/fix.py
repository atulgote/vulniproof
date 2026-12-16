"""Fix records and fix branches (BRD BR-42, architecture AD-29, plan D6), phase 5, first part (VP-109):
`vulniproof fix plan` and `vulniproof fix start VR-###`.

The conventions are the reference project's (C2): a fix record `VR-###` covers one or more vulnerability ids that
move together; its branch is `fix/vuln-VR-###-<slug>`; its folder `vulniproof/fixes/VR-###/` holds the record,
the dependency record and, later, the dry run and the evidence.

- `fix plan` reads the matrix and the register as committed on main (no network, no scan) and groups the open
  vulnerabilities into fix records: one record per set of packages that must move together (a matrix group, an
  also-move pair from advise, the same package in another place). Order: KEV first, then the worst severity, then
  the number of ids. A record keeps its number from one plan to the next while it covers the same packages.
  Written as `vulniproof/fixes/plan.json` + `plan.md`, on the main branch only; the maintainer commits it.
- `fix start VR-###` (on main, clean tree, plan committed): creates the branch and the folder; commits nothing,
  never pushes, never merges (D6). The register shows the ids as *being fixed* while the branch exists.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from typing import Literal

from pydantic import BaseModel, Field

from vulniproof import matrix as dep_matrix
from vulniproof import register
from vulniproof.model import Severity

FOLDER = "fixes"
PLAN_JSON = "plan.json"
PLAN_MD = "plan.md"
RECORD = "fix.json"
DEPENDENCIES = "dependencies.md"
PLAN_SCHEMA: Literal["vulniproof-fix-plan/v1"] = "vulniproof-fix-plan/v1"
RECORD_SCHEMA: Literal["vulniproof-fix/v1"] = "vulniproof-fix/v1"
BRANCH_PREFIX = "fix/vuln-"
_VR = re.compile(r"^VR-(\d{3,})$")


class FixError(Exception):
    """A fix command cannot go on: the message says why and what to do."""


class Part(BaseModel):
    """One vulnerable package in one place, inside a fix record (from the matrix impacts, BR-13)."""

    package: str
    version: str
    place: str
    ids: list[str]
    severity: str
    kev: bool = False
    target: str | None = None
    target_from: str = "none"
    moves: list[str] = Field(default_factory=list, description="'package version -> to' that move with it")
    readiness: str
    impact: list[str] = Field(default_factory=list)


class FixRecord(BaseModel):
    vr: str = Field(description="VR-###")
    slug: str
    branch: str = Field(description="fix/vuln-VR-###-<slug>")
    packages: list[str] = Field(description="in fix order: a package another one needs comes first")
    ids: list[str]
    severity: str = Field(description="the worst of its ids")
    kev: bool = False
    groups: list[str] = Field(default_factory=list)
    why_together: list[str] = Field(default_factory=list, description="why these packages are one fix")
    parts: list[Part]


class PlanSource(BaseModel):
    matrix_sha256: str = Field(description="content hash of the matrix the plan was made from")
    matrix_at: str
    register_at: str | None = None
    branch: str | None = None
    commit: str | None = None


class Plan(BaseModel):
    """vulniproof/fixes/plan.json: the fix records of the open vulnerabilities, in order."""

    schema_: Literal["vulniproof-fix-plan/v1"] = Field(PLAN_SCHEMA, alias="schema")
    project: str
    made_by: str
    made_at: str
    tool_version: str
    source: PlanSource
    fixes: list[FixRecord]
    left_out: list[str] = Field(
        default_factory=list, description="open in the matrix but not planned, and why (accepted risk ...)"
    )


class Started(BaseModel):
    """vulniproof/fixes/VR-###/fix.json, written by `fix start` on the fix branch."""

    schema_: Literal["vulniproof-fix/v1"] = Field(RECORD_SCHEMA, alias="schema")
    record: FixRecord
    started_by: str
    started_at: str
    base_branch: str
    base_commit: str
    plan_commit: str = Field(description="the commit holding the plan this record comes from")
    stage: str = "started"


# ---------------------------------------------------------------- plan


def _slug(packages: list[str]) -> str:
    text = "-".join(packages[:3]) + ("-more" if len(packages) > 3 else "")
    return re.sub(r"[^a-z0-9.-]+", "-", text.lower()).strip("-")[:48] or "fix"


def _rank(sev: str) -> int:
    return Severity.parse(sev).rank


def _clusters(impacts: list[dep_matrix.Impact], groups: list[dep_matrix.Group]) -> list[tuple[list[int], list[str]]]:
    """Indices of impacts that are one fix, with the reasons. Joined: the same package in another place, a matrix
    group that holds both packages (in that place, or everywhere), an also-move pair."""
    parent = list(range(len(impacts)))
    why: dict[int, set[str]] = {i: set() for i in range(len(impacts))}

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    def join(a: int, b: int, reason: str) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra
            why[ra] |= why.pop(rb)
        why[find(a)].add(reason)

    for i, a in enumerate(impacts):
        for j in range(i + 1, len(impacts)):
            b = impacts[j]
            if a.package == b.package:
                join(i, j, f"{a.package} in {a.place} and {b.place}: the same package moves everywhere")
                continue
            moved_a = {m.package for m in a.moves}
            moved_b = {m.package for m in b.moves}
            if a.place == b.place and (b.package in moved_a or a.package in moved_b):
                join(i, j, f"{a.package} and {b.package}: advise moves them together in {a.place}")
                continue
            for g in groups:
                if {a.package, b.package} <= set(g.packages) and (
                    not g.places or (a.place in g.places and b.place in g.places)
                ):
                    join(i, j, f"{a.package} and {b.package}: matrix group {g.name}")
                    break
    out: dict[int, list[int]] = {}
    for i in range(len(impacts)):
        out.setdefault(find(i), []).append(i)
    return [(members, sorted(why.get(root, set()))) for root, members in out.items()]


def _order(packages: list[str], ties: list[dep_matrix.Tie]) -> list[str]:
    """A package another one in the fix needs comes first (stable: by name otherwise)."""
    needs = {p: {t.requires for t in ties if t.package == p and t.requires in packages} for p in packages}
    done: list[str] = []
    todo = sorted(packages)
    while todo:
        ready = [p for p in todo if needs[p] <= set(done)] or todo[:1]  # a cycle: take the first by name
        done.append(ready[0])
        todo.remove(ready[0])
    return done


def _numbers(old: Plan | None, folder: str) -> tuple[dict[frozenset[str], str], int]:
    """Numbers already given: by package set in the plan on file; the highest number used (plan or folders)."""
    taken: dict[frozenset[str], str] = {}
    top = 0
    for f in old.fixes if old else []:
        taken[frozenset(f.packages)] = f.vr
        top = max(top, int(f.vr[3:]))
    try:
        for name in os.listdir(folder):
            if m := _VR.match(name):
                top = max(top, int(m.group(1)))
    except OSError:
        pass
    return taken, top


def make_plan(
    m: dep_matrix.MatrixDoc,
    reg: register.RegisterDoc | None,
    old: Plan | None,
    fixes_folder: str,
    *,
    project: str,
    by: str,
    tool_version: str,
    branch: str | None,
    commit: str | None,
) -> Plan:
    status = {e.id: e.status for e in (reg.entries if reg else [])}
    for e in reg.entries if reg else []:
        for a in e.aliases:
            status.setdefault(a, e.status)
    left_out: list[str] = []
    impacts: list[dep_matrix.Impact] = []
    for imp in m.impacts:
        accepted = [i for i in imp.ids if status.get(i) == "accepted risk"]
        rest = [i for i in imp.ids if i not in accepted]
        if accepted:
            left_out.append(f"{imp.package} {imp.version} in {imp.place}: {', '.join(accepted)} accepted risk")
        if rest:
            impacts.append(imp.model_copy(update={"ids": rest}))
    taken, top = _numbers(old, fixes_folder)
    records: list[FixRecord] = []
    for members, why in _clusters(impacts, m.groups):
        parts = [impacts[i] for i in members]
        names = _order(sorted({p.package for p in parts}), m.ties)
        ids = sorted({i for p in parts for i in p.ids})
        worst = max((p.severity for p in parts), key=_rank)
        records.append(
            FixRecord(
                vr="",
                slug=_slug(names),
                branch="",
                packages=names,
                ids=ids,
                severity=worst,
                kev=any(p.kev for p in parts),
                groups=sorted({g for p in parts for g in p.groups}),
                why_together=why,
                parts=[
                    Part(
                        package=p.package,
                        version=p.version,
                        place=p.place,
                        ids=p.ids,
                        severity=p.severity,
                        kev=p.kev,
                        target=p.target,
                        target_from=p.target_from,
                        moves=[f"{x.package} {x.version} -> {x.to}" for x in p.moves],
                        readiness=p.readiness,
                        impact=p.impact,
                    )
                    for p in sorted(parts, key=lambda p: (names.index(p.package), p.place))
                ],
            )
        )
    records.sort(key=lambda r: (not r.kev, -_rank(r.severity), -len(r.ids), r.packages))
    used = set()
    for r in records:  # keep the number of the record on file with the same packages, else the next free one
        vr = taken.get(frozenset(r.packages))
        if vr is None or vr in used:
            top += 1
            vr = f"VR-{top:03d}"
        used.add(vr)
        r.vr, r.branch = vr, f"{BRANCH_PREFIX}{vr}-{r.slug}"
    return Plan(
        project=project,
        made_by=by,
        made_at=register.now(),
        tool_version=tool_version,
        source=PlanSource(
            matrix_sha256=m.content_sha256,
            matrix_at=m.generated.at,
            register_at=reg.updated.at if reg else None,
            branch=branch,
            commit=commit,
        ),
        fixes=records,
        left_out=sorted(left_out),
    )


def read_plan(path: str) -> Plan | None:
    try:
        with open(path, encoding="utf-8") as fh:
            return Plan.model_validate_json(fh.read())
    except (OSError, ValueError):
        return None


def same_plan(a: Plan | None, b: Plan) -> bool:
    if a is None:
        return False
    keep = {"fixes", "left_out"}
    return a.model_dump(include=keep, mode="json") == b.model_dump(include=keep, mode="json") and (
        a.source.matrix_sha256 == b.source.matrix_sha256
    )


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def plan_markdown(p: Plan) -> str:
    s = p.source
    lines = [
        f"# Fix plan: {p.project}",
        "",
        "| | |",
        "| --- | --- |",
        f"| Made by | {p.made_by} (git user) |",
        f"| Date | {p.made_at} |",
        f"| From the matrix | `sha256:{s.matrix_sha256[:16]}…` of {s.matrix_at} |",
        f"| Branch / commit | `{s.branch}` @ `{(s.commit or '')[:7]}` |" if s.branch else "| Branch / commit | — |",
        f"| vulniproof | {p.tool_version} |",
        f"| Fix records | {len(p.fixes)} |",
        "",
        "One fix record (VR-###) per set of packages that must move together. In order: KEV first, then the worst"
        " severity, then the number of ids. Start one with `vulniproof fix start VR-###` on the main branch: it"
        " creates the branch and `vulniproof/fixes/VR-###/`; nothing is committed, pushed or merged by vulniproof.",
        "",
        "| Fix | Packages (in fix order) | Ids | Worst | KEV | Branch |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for r in p.fixes:
        lines.append(
            f"| {r.vr} | {', '.join(r.packages)} | {len(r.ids)} | {r.severity} | {'yes' if r.kev else ''} | "
            f"`{r.branch}` |"
        )
    for r in p.fixes:
        lines += ["", f"## {r.vr}: {', '.join(r.packages)}", ""]
        if r.why_together:
            lines += ["Together because: " + "; ".join(r.why_together) + ".", ""]
        lines += ["| Package | Place | Now | Target | Moves with it | Readiness |", "| --- " * 6 + "|"]
        for x in r.parts:
            target = f"{x.target} ({x.target_from})" if x.target else "no fix known"
            lines.append(
                f"| {x.package} | `{x.place}` | {x.version} | {target} | {_cell('; '.join(x.moves)) or '—'} | "
                f"{_cell(x.readiness)} |"
            )
        lines += ["", "Ids: " + ", ".join(r.ids)]
    if p.left_out:
        lines += ["", "## Not planned", ""] + [f"- {x}" for x in p.left_out]
    return "\n".join(lines) + "\n"


def write_plan(folder: str, p: Plan) -> None:
    os.makedirs(folder, exist_ok=True)
    with open(os.path.join(folder, PLAN_JSON), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(p.model_dump_json(by_alias=True, indent=1) + "\n")
    with open(os.path.join(folder, PLAN_MD), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(plan_markdown(p))


# ---------------------------------------------------------------- start


def _run_git(root: str, *args: str) -> subprocess.CompletedProcess[str]:
    exe = shutil.which("git")
    if exe is None:
        raise FixError("git is not installed: a fix branch needs git")
    return subprocess.run(  # noqa: S603 - fixed argument list, no shell
        [exe, "-c", "core.fsmonitor=false", "-C", root, *args],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60, check=False,
    )  # fmt: skip


def branches(root: str, vr: str) -> list[str]:
    """Fix branches of `vr`, local and on origin (as branch names)."""
    out = _run_git(
        root, "for-each-ref", "--format=%(refname)", f"refs/heads/{BRANCH_PREFIX}{vr}-*",
        f"refs/remotes/origin/{BRANCH_PREFIX}{vr}-*",
    )  # fmt: skip
    names = {ln.removeprefix("refs/heads/").removeprefix("refs/remotes/origin/") for ln in out.stdout.split()}
    return sorted(n for n in names if n)


def under_way(root: str, plan: Plan | None) -> dict[str, register.FixRecord]:
    """vulnerability id -> the fix record whose branch exists (local or origin): the register's *being fixed*."""
    out: dict[str, register.FixRecord] = {}
    for r in plan.fixes if plan else []:
        found = branches(root, r.vr)
        if found:
            for i in r.ids:
                out[i] = register.FixRecord(vr=r.vr, branch=found[0])
    return out


def dependencies_markdown(r: FixRecord) -> str:
    lines = [
        f"# {r.vr}: dependency record",
        "",
        f"Packages in fix order: {', '.join(r.packages)}. Ids: {', '.join(r.ids)}.",
        "",
    ]
    if r.why_together:
        lines += ["Why they are one fix: " + "; ".join(r.why_together) + ".", ""]
    for x in r.parts:
        lines += [
            f"## {x.package} {x.version} in `{x.place}`",
            "",
            f"- Target: {x.target or 'no fix known'} ({x.target_from})",
            f"- Readiness: {x.readiness}",
            f"- Moves with it: {'; '.join(x.moves) or 'nothing'}",
            "- What the fix touches in the matrix:" + ("" if x.impact else " nothing"),
            *[f"  - {i}" for i in x.impact],
            "",
        ]
    lines += [
        "## Next",
        "",
        "1. Change the pins / requirement files to the targets above (all places named), rebuild the environment.",
        "2. Run the project's tests (`test_command` in settings.toml).",
        "3. `vulniproof scan` on this branch: the evidence after the fix; commit it with the change.",
        "4. Push the branch and open the pull request yourself: vulniproof never pushes or merges.",
    ]
    return "\n".join(lines) + "\n"


def start(root: str, vr: str, main_branch: str, by: str) -> tuple[str, str]:
    """Creates the fix branch from main and the record folder (uncommitted). Returns (branch, folder)."""
    if not _VR.match(vr):
        raise FixError(f"{vr}: give a fix record id as VR-### (see vulniproof/fixes/plan.md)")
    head = _run_git(root, "rev-parse", "--abbrev-ref", "HEAD")
    if head.returncode != 0:
        raise FixError("not a git work tree: a fix branch needs git")
    if head.stdout.strip() != main_branch:
        raise FixError(f"on branch {head.stdout.strip()}: start a fix from the main branch {main_branch}")
    if _run_git(root, "status", "--porcelain", "--untracked-files=normal").stdout.strip():
        raise FixError("the working tree has uncommitted changes: commit or stash them first")
    rel = f"vulniproof/{FOLDER}/{PLAN_JSON}"
    shown = _run_git(root, "show", f"HEAD:{rel}")
    if shown.returncode != 0:
        raise FixError(f"no committed {rel} on {main_branch}: run 'vulniproof fix plan', commit it, then start")
    try:
        plan = Plan.model_validate_json(shown.stdout)
    except ValueError as exc:
        raise FixError(f"{rel} on {main_branch} cannot be read: {exc}") from exc
    record = next((r for r in plan.fixes if r.vr == vr), None)
    if record is None:
        raise FixError(f"{vr} is not in the committed plan ({', '.join(r.vr for r in plan.fixes) or 'empty'})")
    if existing := branches(root, vr):
        raise FixError(f"{vr} is already started: branch {existing[0]}")
    commit = _run_git(root, "rev-parse", "HEAD").stdout.strip()
    made = _run_git(root, "switch", "-c", record.branch)
    if made.returncode != 0:
        raise FixError(f"git switch -c {record.branch}: {made.stderr.strip()}")
    folder = os.path.join(root, "vulniproof", FOLDER, vr)
    os.makedirs(folder, exist_ok=True)
    rec = Started(
        record=record, started_by=by, started_at=register.now(), base_branch=main_branch, base_commit=commit,
        plan_commit=commit,
    )  # fmt: skip
    with open(os.path.join(folder, RECORD), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(rec.model_dump_json(by_alias=True, indent=1) + "\n")
    with open(os.path.join(folder, DEPENDENCIES), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(dependencies_markdown(record))
    return record.branch, folder
