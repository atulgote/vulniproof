"""The vulnerability register (BRD BR-21, architecture AD-28): `vulniproof/register.json` (schema
`vulniproof-register/v1`) + `register.md`, one per project. Every vulnerability id ever seen on the main branch,
with one status at a time: open, being fixed (a fix record VR-### is under way), fixed (gone on main, with the
runs that prove it), or accepted risk (an exception in the settings covers it everywhere it is open).

Written with the matrix, under the same rules (AD-27): a complete scan / advise of the whole project on the main
branch; the maintainer commits it. The file is rewritten only when an entry changes, so a run that finds the
same keeps it as it is. A run from a working tree with uncommitted changes can open an id but never marks one
fixed: it is not evidence of a fix."""

from __future__ import annotations

import datetime as dt
import json
import os
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from vulniproof.model import Finding, ScanResult, Severity

SCHEMA: Literal["vulniproof-register/v1"] = "vulniproof-register/v1"
JSON_FILE = "register.json"
MD_FILE = "register.md"

Status = Literal["open", "being fixed", "fixed", "accepted risk"]
STATUS_ORDER: tuple[str, ...] = ("open", "being fixed", "accepted risk", "fixed")


class Event(BaseModel):
    """A change of status, with the run that shows it."""

    status: Status
    at: str = Field(description="UTC, YYYY-MM-DD HH:MM")
    run: str | None = Field(None, description="the run folder (vulniproof/runs/<name>) that shows it")
    commit: str | None = Field(None, description="the commit that run scanned")
    before_run: str | None = Field(
        None, description="fixed: the last run on main that still found it (the evidence before)"
    )
    note: str = ""


class Place(BaseModel):
    package: str
    version: str
    place: str = Field(description="the environment or requirement file")


class FixRecord(BaseModel):
    """The fix record working on it (set by `vulniproof fix start`, VP-109)."""

    vr: str = Field(description="VR-###")
    branch: str = ""


class Entry(BaseModel):
    """One vulnerability id, as the advisory sources name it (canonical: CVE first, else GHSA, else the source id)."""

    model_config = ConfigDict(extra="forbid")

    id: str
    aliases: list[str] = Field(default_factory=list)
    packages: list[str] = Field(description="the packages it was found in")
    severity: str = Field(description="as the advisory sources state it, the latest seen")
    kev: bool = False
    malicious: bool = False
    summary: str = ""
    status: Status
    open_in: list[Place] = Field(default_factory=list, description="where it is open now; empty once fixed")
    fixed_by: list[str] = Field(default_factory=list, description="versions that fix it (OSV)")
    accepted: str | None = Field(None, description="accepted risk: the exception (owner: reason, until date)")
    fix: FixRecord | None = None
    history: list[Event] = Field(description="every change of status, oldest first")


class Updated(BaseModel):
    """The run that last changed the register. Not compared: the same entries again leave the file as it is."""

    by: str = Field(description="the git user (user.name) of the scanned project")
    at: str
    run: str | None = None
    branch: str | None = None
    commit: str | None = None
    tool_version: str


class Summary(BaseModel):
    open: int = 0
    being_fixed: int = 0
    accepted_risk: int = 0
    fixed: int = 0


class RegisterDoc(BaseModel):
    """vulniproof/register.json: one per project, written on main only."""

    model_config = ConfigDict(populate_by_name=True)

    schema_: Literal["vulniproof-register/v1"] = Field(SCHEMA, alias="schema")
    project: str
    updated: Updated
    summary: Summary
    entries: list[Entry]


class Outcome(BaseModel):
    """What one run did to the register: for the log and run.json."""

    opened: list[str] = Field(default_factory=list)
    reopened: list[str] = Field(default_factory=list)
    fixed: list[str] = Field(default_factory=list)
    accepted: list[str] = Field(default_factory=list)
    being_fixed: list[str] = Field(default_factory=list)
    not_confirmed: list[str] = Field(
        default_factory=list, description="not found in a run with uncommitted changes: not marked fixed"
    )


def read(folder: str) -> RegisterDoc | None:
    try:
        with open(os.path.join(folder, JSON_FILE), encoding="utf-8") as fh:
            return RegisterDoc.model_validate_json(fh.read())
    except (OSError, ValueError):
        return None


def _status_now(found: list[Finding], entry: Entry | None) -> tuple[Status, str | None, str]:
    """Status of an id found in this run, the acceptance text, and a note."""
    if all(f.policy == "excepted" for f in found):
        return "accepted risk", found[0].exception, ""
    expired = next((f.exception for f in found if f.policy == "exception-expired"), None)
    note = f"acceptance expired: {expired}" if expired else ""
    if entry is not None and entry.fix is not None:
        return "being fixed", None, note
    return "open", None, note


def _match(entries: dict[str, Entry], f: Finding) -> Entry | None:
    names = {f.id, *f.aliases}
    for e in entries.values():
        if names & {e.id, *e.aliases}:
            return e
    return None


def update(
    before: RegisterDoc | None,
    result: ScanResult,
    *,
    at: str,
    run: str | None,
    commit: str | None,
    dirty: bool,
    last_seen: dict[str, str] | None = None,
    fixes: dict[str, FixRecord] | None = None,
) -> tuple[list[Entry], Outcome]:
    """The entries after this run. `last_seen`: id -> the newest earlier run on main that found it. `fixes`: id ->
    the fix record whose branch exists (None: not known, each entry keeps its own)."""
    entries = {e.id: e.model_copy(deep=True) for e in (before.entries if before else [])}
    out = Outcome()
    by_entry: dict[str, list[Finding]] = {}
    for f in sorted(result.findings, key=lambda x: (x.id, x.package, x.version)):
        e = _match(entries, f)
        if e is None:
            e = Entry(id=f.id, packages=[], severity=f.severity.value, status="open", history=[])
            entries[e.id] = e
        by_entry.setdefault(e.id, []).append(f)
    for key, found in by_entry.items():
        e = entries[key]
        e.aliases = sorted({*e.aliases, *(a for f in found for a in (f.id, *f.aliases))} - {e.id})
        e.packages = sorted({*e.packages, *(f.package for f in found)})
        worst = max(found, key=lambda f: f.severity.rank)
        e.severity = worst.severity.value if worst.severity != Severity.UNKNOWN or not e.severity else e.severity
        e.kev = any(f.kev for f in found)
        e.malicious = any(f.malicious for f in found)
        e.summary = next((f.summary for f in found if f.summary), e.summary)
        places = sorted({(f.package, f.version, loc) for f in found for loc in (f.locations or ["(unknown)"])})
        e.open_in = [Place(package=p, version=v, place=w) for p, v, w in places]
        e.fixed_by = sorted({v for f in found for v in f.fixed_versions})
        if fixes is not None:
            e.fix = next((fixes[n] for n in (e.id, *e.aliases) if n in fixes), None)
        status, accepted, note = _status_now(found, e)
        e.accepted = accepted
        if not e.history:
            out.opened.append(e.id)
            e.status = status
            e.history.append(Event(status=status, at=at, run=run, commit=commit, note=note))
        elif status != e.status:
            if e.status == "fixed":
                out.reopened.append(e.id)
                note = "found again after it was fixed" + (f"; {note}" if note else "")
            if status == "accepted risk":
                out.accepted.append(e.id)
            if status == "being fixed":
                out.being_fixed.append(e.id)
            e.status = status
            e.history.append(Event(status=status, at=at, run=run, commit=commit, note=note))
    for key, e in entries.items():
        if key in by_entry or e.status == "fixed":
            continue
        if dirty:
            out.not_confirmed.append(e.id)
            continue
        out.fixed.append(e.id)
        e.status = "fixed"
        e.open_in = []
        e.accepted = None
        before_run = (last_seen or {}).get(e.id)
        e.history.append(Event(status="fixed", at=at, run=run, commit=commit, before_run=before_run))
    ordered = sorted(entries.values(), key=lambda e: (STATUS_ORDER.index(e.status), *_rank(e), e.id))
    return ordered, out


def _rank(e: Entry) -> tuple[int, int]:
    return (0 if e.kev else 1, -Severity.parse(e.severity).rank)


def summary(entries: list[Entry]) -> Summary:
    s = Summary()
    for e in entries:
        field = e.status.replace(" ", "_")
        setattr(s, field, getattr(s, field) + 1)
    return s


def same(before: RegisterDoc | None, entries: list[Entry]) -> bool:
    if before is None:
        return False
    dump = [e.model_dump(mode="json") for e in entries]
    return dump == [e.model_dump(mode="json") for e in before.entries]


def last_seen(runs_folder: str, main_branch: str, ids: set[str], skip: str | None = None) -> dict[str, str]:
    """id -> the newest run on main (clean or not) whose run.json lists it: the evidence before a fix."""
    out: dict[str, str] = {}
    try:
        names = sorted(os.listdir(runs_folder), reverse=True)
    except OSError:
        return out
    for name in names:
        if name == skip or not ids - out.keys():
            continue
        try:
            with open(os.path.join(runs_folder, name, "run.json"), encoding="utf-8") as fh:
                rec = json.load(fh)
        except (OSError, ValueError):
            continue
        if not isinstance(rec, dict) or (rec.get("git") or {}).get("branch") != main_branch:
            continue
        for f in rec.get("findings") or []:
            for i in {f.get("id"), *(f.get("aliases") or [])} & ids:
                out.setdefault(i, name)
    return out


def write(folder: str, doc: RegisterDoc) -> None:
    os.makedirs(folder, exist_ok=True)
    with open(os.path.join(folder, JSON_FILE), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(doc.model_dump_json(by_alias=True, indent=1) + "\n")
    with open(os.path.join(folder, MD_FILE), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(markdown(doc))


def now() -> str:
    return dt.datetime.now(dt.UTC).strftime("%Y-%m-%d %H:%M UTC")


def _places(e: Entry) -> str:
    return "<br>".join(f"{p.package} {p.version} in `{p.place}`" for p in e.open_in) or "—"


def _since(e: Entry) -> str:
    last = e.history[-1]
    return f"{last.at[:10]}" + (f" (`{last.run}`)" if last.run else "")


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def markdown(doc: RegisterDoc) -> str:
    u = doc.updated
    where = f"`{u.branch}` @ `{(u.commit or '')[:7]}`" if u.branch else "not a git work tree"
    s = doc.summary
    lines = [
        f"# Vulnerability register: {doc.project}",
        "",
        "| | |",
        "| --- | --- |",
        f"| Last changed by | {u.by} (git user) |",
        f"| Run | `{u.run}` |" if u.run else "| Run | — |",
        f"| Branch / commit | {where} |",
        f"| Date | {u.at} |",
        f"| vulniproof | {u.tool_version} |",
        f"| Status | {s.open} open, {s.being_fixed} being fixed, {s.accepted_risk} accepted risk, {s.fixed} fixed |",
        "",
        "Every vulnerability id found on the main branch, one status at a time. **Open**: no fix and no accepted"
        " risk yet. **Being fixed**: a fix record (VR-###) works on it. **Accepted risk**: an exception in the"
        " settings (owner, reason, end date) covers it everywhere it is open. **Fixed**: gone from a run of a clean"
        " tree on main; the runs before and after are the evidence (folders in `vulniproof/runs/`). Full history"
        " per id: `register.json`.",
        "",
    ]
    by = {st: [e for e in doc.entries if e.status == st] for st in STATUS_ORDER}
    lines += ["## 1. Open", ""]
    if by["open"]:
        lines += ["| Id | Severity | KEV | Where | Fixed in | Open since |", "| --- | --- | --- | --- | --- | --- |"]
        for e in by["open"]:
            note = f" ({_cell(e.history[-1].note)})" if e.history[-1].note else ""
            sev = "MALICIOUS" if e.malicious else e.severity
            lines.append(
                f"| {e.id}{note} | {sev} | {'yes' if e.kev else ''} | {_places(e)} | "
                f"{', '.join(e.fixed_by[:3]) or 'no fix known'} | {_since(e)} |"
            )
    else:
        lines.append("Nothing open.")
    lines += ["", "## 2. Being fixed", ""]
    if by["being fixed"]:
        lines += ["| Id | Severity | Fix record | Branch | Where | Since |", "| --- | --- | --- | --- | --- | --- |"]
        for e in by["being fixed"]:
            fx = e.fix or FixRecord(vr="?")
            lines.append(f"| {e.id} | {e.severity} | {fx.vr} | `{fx.branch}` | {_places(e)} | {_since(e)} |")
    else:
        lines.append("Nothing being fixed.")
    lines += ["", "## 3. Accepted risk", ""]
    if by["accepted risk"]:
        lines += ["| Id | Severity | Where | Accepted (owner: reason, until) | Since |", "| --- " * 5 + "|"]
        for e in by["accepted risk"]:
            lines.append(f"| {e.id} | {e.severity} | {_places(e)} | {_cell(e.accepted or '')} | {_since(e)} |")
    else:
        lines.append("No accepted risk.")
    lines += ["", "## 4. Fixed", ""]
    if by["fixed"]:
        lines += [
            "| Id | Severity | Packages | Fixed on | Evidence before | Evidence after (commit) |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
        for e in by["fixed"]:
            ev = e.history[-1]
            after = f"`{ev.run}`" if ev.run else "—"
            after += f" (`{(ev.commit or '')[:7]}`)" if ev.commit else ""
            lines.append(
                f"| {e.id} | {e.severity} | {', '.join(e.packages)} | {ev.at[:10]} | "
                f"{f'`{ev.before_run}`' if ev.before_run else '—'} | {after} |"
            )
    else:
        lines.append("Nothing fixed yet.")
    return "\n".join(lines) + "\n"
