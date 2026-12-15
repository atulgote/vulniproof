"""Fix verify and restore (BRD BR-42, BR-21; owner design of 2026-12-15), VP-111.

`vulniproof fix apply` also writes `vulniproof/fixes/VR-###/rollback.md` (committed with the fix, so it is in the
pull request before anyone merges): the commit the fix started from, the pins before and after, the restore points
and the commands to undo it. vulniproof creates no git tags: the file names the commits.

`vulniproof fix verify VR-###`, on the main branch after the fix's pull request is merged:

1. on main, nothing changed outside vulniproof/, and the fix commit (the one that added apply.json) is in main's
   history;
2. a normal full scan (it also updates the matrix and the register: the record's ids become fixed, with evidence);
3. KEEP when none of the record's ids is found any more in the packages it moved and no id appeared there that was
   not open before; else ROLLBACK recommended, naming each id. An id left only in an environment the fix did not
   move (apply without --install) is named but does not count against the fix;
4. `vulniproof/fixes/VR-###/verify.json` + `verify.md`. Nothing is committed.

`vulniproof fix restore VR-###`, on main: the branch `revert/vuln-VR-###` with a `git revert` of the fix (of its
merge commit when it was merged, else of the fix commit), the record folder kept as evidence, `restore.json`, one
commit. The user pushes it and merges it as any pull request: vulniproof never pushes or merges (D6). `--install`
also puts each environment the fix moved back from its restore point (the pip freeze kept outside the project).
"""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Callable
from typing import Any, Literal

from pydantic import BaseModel, Field

from vulniproof import fix, fixrun, register
from vulniproof.names import normalize

VERIFY_JSON = "verify.json"
VERIFY_MD = "verify.md"
RESTORE_JSON = "restore.json"
ROLLBACK_MD = "rollback.md"
VERIFY_SCHEMA: Literal["vulniproof-fix-verify/v1"] = "vulniproof-fix-verify/v1"
RESTORE_SCHEMA: Literal["vulniproof-fix-restore/v1"] = "vulniproof-fix-restore/v1"
REVERT_PREFIX = "revert/vuln-"


class Verified(BaseModel):
    """vulniproof/fixes/VR-###/verify.json."""

    schema_: Literal["vulniproof-fix-verify/v1"] = Field(VERIFY_SCHEMA, alias="schema")
    vr: str
    by: str
    at: str
    tool_version: str
    branch: str = Field(description="the main branch")
    commit: str = Field(description="the main commit the scan ran on")
    fix_commit: str = Field(description="the commit that added apply.json (the fix)")
    run: str = Field(description="the scan run folder (vulniproof/runs/<name>)")
    verdict: Literal["KEEP", "ROLLBACK"]
    closed: list[str] = Field(default_factory=list, description="the record's ids no longer found")
    still_open: list[str] = Field(default_factory=list, description="'ID (package version in place)'")
    left_in_environments: list[str] = Field(
        default_factory=list, description="still found only in environments the fix did not move (not counted)"
    )
    new_in_moved: list[str] = Field(default_factory=list, description="ids new in the packages the fix moved")
    new_elsewhere: list[str] = Field(default_factory=list, description="ids new in other packages (not counted)")
    reasons: list[str] = Field(default_factory=list)


class Restored(BaseModel):
    """vulniproof/fixes/VR-###/restore.json."""

    schema_: Literal["vulniproof-fix-restore/v1"] = Field(RESTORE_SCHEMA, alias="schema")
    vr: str
    by: str
    at: str
    tool_version: str
    branch: str = Field(description="the revert branch (revert/vuln-VR-###)")
    from_commit: str = Field(description="the main commit it starts from")
    reverted: str = Field(description="the commit reverted: the merge of the fix, or the fix commit")
    merge: bool = Field(description="the reverted commit is a merge (git revert -m 1)")
    files: list[str] = Field(default_factory=list, description="files the revert puts back")
    environments: list[str] = Field(default_factory=list, description="environments put back (--install)")
    not_restored: list[str] = Field(default_factory=list, description="environments left as they are, and why")


# ---------------------------------------------------------------- rollback.md (written by apply)


def rollback_text(vr: str, started: fix.Started, applied: fixrun.Applied) -> str:
    rows = [
        "| | |",
        "| --- | --- |",
        f"| Fix branch | `{applied.branch}` |",
        f"| Started from | `{started.base_branch}` @ `{started.base_commit[:7]}` |",
        f"| Dry run GO on | `{applied.dry_run_commit[:7]}` |",
        f"| Applied by | {applied.by}, {applied.at} UTC |",
    ]
    out = [f"# {vr}: how to roll it back", "",
           "Written by `vulniproof fix apply` and committed with the fix, so it is in the pull request before anyone "
           "merges it. vulniproof creates no git tags: this file names the commits.", "", *rows, "",
           "## What the fix changes", ""]  # fmt: skip
    out += [f"- {line}" for line in applied.lines] or ["- no requirement file"]
    out += ["", "## Environments", ""]
    for env in applied.environments:
        out.append(f"- `{env}`: moved; its state before is the restore point `{applied.restore_points[env]}`, kept "
                   "outside the project (the vulniproof cache folder, or --env-dir)")  # fmt: skip
    out += [f"- {x}" for x in applied.not_moved]
    if not applied.environments and not applied.not_moved:
        out.append("- none")
    out += [
        "",
        "## After the merge",
        "",
        f"1. On `{started.base_branch}`: `vulniproof fix verify {vr}` scans and says KEEP or ROLLBACK recommended "
        f"(`vulniproof/{fix.FOLDER}/{vr}/{VERIFY_MD}`).",
        f"2. To roll back: `vulniproof fix restore {vr}` on `{started.base_branch}` makes the branch "
        f"`{REVERT_PREFIX}{vr}` with a `git revert` of the fix (this folder stays as evidence). Push it and merge it "
        "like any pull request. Add `--install` to also put a moved environment back from its restore point.",
        "",
        "By hand: `git revert -m 1 <merge commit>` when the fix was merged with a merge commit, else "
        "`git revert <fix commit>`; an environment: `pip install --no-deps -r <restore point>` in it.",
        "",
    ]
    return "\n".join(out)


# ---------------------------------------------------------------- shared checks


def _git(root: str, *args: str) -> str:
    done = fix._run_git(root, *args)
    if done.returncode != 0:
        raise fix.FixError(f"git {args[0]}: {(done.stderr or done.stdout).strip()[-300:]}")
    return done.stdout.strip()


def _is_ancestor(root: str, a: str, b: str) -> bool:
    return fix._run_git(root, "merge-base", "--is-ancestor", a, b).returncode == 0


def _on_main(root: str, vr: str, main_branch: str) -> tuple[str, str, fix.Started, fixrun.Applied, str]:
    """(folder, head commit, fix.json, apply.json, fix commit): on main, nothing changed outside vulniproof/, merged."""
    if not fix._VR.match(vr):
        raise fix.FixError(f"{vr}: give a fix record id as VR-###")
    head = fix._run_git(root, "rev-parse", "--abbrev-ref", "HEAD")
    if head.returncode != 0:
        raise fix.FixError("not a git work tree: a fix needs git")
    if head.stdout.strip() != main_branch:
        raise fix.FixError(f"on branch {head.stdout.strip()}: switch to the main branch {main_branch} first "
                           "(after the fix's pull request is merged)")  # fmt: skip
    changed = _git(root, "status", "--porcelain", "--untracked-files=normal", "--", ".", ":(exclude)vulniproof")
    if changed:
        raise fix.FixError(f"uncommitted changes outside vulniproof/: {', '.join(changed.splitlines()[:5])}")
    folder = os.path.join(root, "vulniproof", fix.FOLDER, vr)
    try:
        with open(os.path.join(folder, fix.RECORD), encoding="utf-8") as fh:
            started = fix.Started.model_validate_json(fh.read())
        with open(os.path.join(folder, fixrun.APPLY_JSON), encoding="utf-8") as fh:
            applied = fixrun.Applied.model_validate_json(fh.read())
    except (OSError, ValueError) as exc:
        raise fix.FixError(
            f"no readable vulniproof/{fix.FOLDER}/{vr}/{fixrun.APPLY_JSON} on {main_branch}: merge the fix's pull "
            "request first"
        ) from exc
    rel = f"vulniproof/{fix.FOLDER}/{vr}/{fixrun.APPLY_JSON}"
    commit = _git(root, "log", "-n1", "--format=%H", "--diff-filter=A", "HEAD", "--", rel)
    if not commit:
        raise fix.FixError(f"{rel} is not committed on {main_branch}: merge the fix's pull request first")
    return folder, _git(root, "rev-parse", "HEAD"), started, applied, commit


def fix_target(root: str, fix_commit: str) -> tuple[str, bool]:
    """(the commit to revert, whether it is a merge): the merge on main's first-parent line that brought the fix
    in, else the fix commit itself (fast-forward, rebase or squash)."""
    for m in _git(root, "rev-list", "--first-parent", "--merges", "HEAD").split():
        if _is_ancestor(root, fix_commit, m) and not _is_ancestor(root, fix_commit, f"{m}^1"):
            return m, True
    return fix_commit, False


# ---------------------------------------------------------------- verify


def _names(entry: dict[str, Any]) -> set[str]:
    return {entry.get("id") or "", *(entry.get("aliases") or [])} - {""}


def judge(
    started: fix.Started, applied: fixrun.Applied, before: set[str], findings: list[dict[str, Any]]
) -> tuple[Literal["KEEP", "ROLLBACK"], dict[str, list[str]]]:
    """The verdict from the scan's findings (run.json) and the names open in the register before the scan."""
    rec = started.record
    by_place, _ = fixrun.changes_by_place(rec)
    moved = {normalize(p) for changes in by_place.values() for p in changes} | {normalize(p) for p in rec.packages}
    left_alone = {x.split(":", 1)[0] for x in applied.not_moved}
    out: dict[str, list[str]] = {k: [] for k in ("closed", "still_open", "left_in_environments", "new_in_moved",
                                                 "new_elsewhere")}  # fmt: skip
    seen: set[str] = set()
    for rid in rec.ids:
        hits = [f for f in findings if rid in _names(f) and normalize(f.get("package") or "") in moved]
        if not hits:
            out["closed"].append(rid)
            continue
        seen |= {n for f in hits for n in _names(f)}
        for f in hits:
            where = [w for w in f.get("locations") or [] if w not in left_alone]
            shown = f"{rid} ({f.get('package')} {f.get('version')} in {', '.join(f.get('locations') or ['?'])})"
            out["still_open" if where else "left_in_environments"].append(shown)
    for f in findings:
        names = _names(f)
        if names & seen or names & before or names & set(rec.ids):
            continue
        shown = f"{f.get('id')} ({f.get('package')} {f.get('version')} in {', '.join(f.get('locations') or ['?'])})"
        out["new_in_moved" if normalize(f.get("package") or "") in moved else "new_elsewhere"].append(shown)
    out = {k: sorted(set(v)) for k, v in out.items()}
    return ("ROLLBACK" if out["still_open"] or out["new_in_moved"] else "KEEP"), out


def _newest_scan(root: str, commit: str) -> tuple[str, dict[str, Any]]:
    runs = os.path.join(root, "vulniproof", "runs")
    for name in sorted(os.listdir(runs) if os.path.isdir(runs) else [], reverse=True):
        if "_scan_" not in name:
            continue
        try:
            with open(os.path.join(runs, name, "run.json"), encoding="utf-8") as fh:
                rec = json.load(fh)
        except (OSError, ValueError):
            continue
        if isinstance(rec, dict) and (rec.get("git") or {}).get("commit") == commit:
            return name, rec
    raise fix.FixError(f"no saved scan run on {commit[:7]}: the scan did not save its run (is --no-store set?)")


def verify(root: str, vr: str, main_branch: str, *, by: str, tool_version: str, scan: Callable[[], int]) -> Verified:
    folder, head, started, applied, commit = _on_main(root, vr, main_branch)
    if not _is_ancestor(root, commit, head):
        raise fix.FixError(f"the fix commit {commit[:7]} is not in {main_branch}'s history")
    doc = register.read(os.path.join(root, "vulniproof"))
    before = {n for e in (doc.entries if doc else []) if e.status != "fixed" for n in {e.id, *e.aliases}}
    code = scan()
    name, run = _newest_scan(root, head)
    if code not in (0, 1) or run.get("exit_code") not in (0, 1):
        raise fix.FixError(f"the scan did not complete (exit {code}): nothing decided; see vulniproof/runs/{name}")
    verdict, parts = judge(started, applied, before, run.get("findings") or [])
    reasons = [f"still found: {x}" for x in parts["still_open"]]
    reasons += [f"new in a package the fix moved: {x}" for x in parts["new_in_moved"]]
    out = Verified(vr=vr, by=by, at=register.now(), tool_version=tool_version, branch=main_branch, commit=head,
                   fix_commit=commit, run=name, verdict=verdict, reasons=reasons, **parts)  # fmt: skip
    with open(os.path.join(folder, VERIFY_JSON), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(out.model_dump_json(by_alias=True, indent=1) + "\n")
    with open(os.path.join(folder, VERIFY_MD), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(verify_markdown(out, started))
    return out


def verify_markdown(v: Verified, started: fix.Started) -> str:
    word = "KEEP" if v.verdict == "KEEP" else "ROLLBACK recommended"
    out = [f"# {v.vr}: verify — **{word}**", "",
           f"Scan `vulniproof/runs/{v.run}` on `{v.branch}` @ `{v.commit[:7]}` (fix commit `{v.fix_commit[:7]}`), "
           f"{v.at} UTC, by {v.by}, vulniproof {v.tool_version}.", "",
           f"- Closed ({len(v.closed)}): {', '.join(v.closed) or '-'}"]  # fmt: skip
    for title, items in (("Still found", v.still_open), ("New in a package the fix moved", v.new_in_moved),
                         ("Left in an environment the fix did not move (not counted)", v.left_in_environments),
                         ("New in other packages (not counted)", v.new_elsewhere)):  # fmt: skip
        out.append(f"- {title} ({len(items)}): {', '.join(items) or '-'}")
    out.append("")
    if v.verdict == "KEEP":
        out.append(f"Keep the fix. The register now shows its ids as fixed. Delete the fix branch "
                   f"(`git branch -d {started.record.branch}`, and on the remote): the register shows *being fixed* "
                   "while it exists.")  # fmt: skip
    else:
        out.append(
            f"Read each id above. To roll back: `vulniproof fix restore {v.vr}` on `{v.branch}` (see "
            f"`{ROLLBACK_MD}`), push the branch `{REVERT_PREFIX}{v.vr}` and merge it. A new id may also be a "
            "fresh advisory on the new version: then a newer version, not a rollback, may be the answer."
        )
    out += ["", "Proves which known vulnerabilities the scan still finds; it cannot prove the application behaves "
            "the same: run the project's own tests too.", ""]  # fmt: skip
    return "\n".join(out)


# ---------------------------------------------------------------- restore


def _restore_env(root: str, place: str, point: str, run: fixrun.Runner) -> str | None:
    """Puts one environment back from its pip freeze; None when done, else why not."""
    py = fixrun._venv_exe(os.path.join(root, place))
    code, words = run([sys.executable, "-m", "pip", "--python", py, "install", "--no-deps",
                       "--disable-pip-version-check", "--no-input", "-r", point], None, None, 3600)  # fmt: skip
    if code != 0:
        return f"{place}: pip install of the restore point failed: {words.strip()[-300:]}"
    with open(point, encoding="utf-8") as fh:
        keep = {
            normalize(ln.split("==")[0].split(" @ ")[0]) for ln in fh if ln.strip() and not ln.startswith(("#", "-"))
        }
    code, now = run([sys.executable, "-m", "pip", "--python", py, "freeze", "--all"], None, None, 600)
    if code != 0:
        return f"{place}: pip freeze failed after the install: {now.strip()[-300:]}"
    extra = sorted({normalize(ln.split("==")[0].split(" @ ")[0]) for ln in now.splitlines()
                    if ln.strip() and not ln.startswith(("#", "-"))} - keep)  # fmt: skip
    if extra:
        code, words = run([sys.executable, "-m", "pip", "--python", py, "uninstall", "-y", *extra], None, None, 600)
        if code != 0:
            return f"{place}: put back, but removing {', '.join(extra)} failed: {words.strip()[-300:]}"
    return None


def restore(
    root: str,
    vr: str,
    main_branch: str,
    *,
    by: str,
    tool_version: str,
    install: bool = False,
    env_dir: str | None = None,
    run: fixrun.Runner | None = None,
) -> tuple[Restored, str]:
    """Returns (the record, the new commit on the revert branch)."""
    run = run or fixrun._run
    folder, head, _, applied, commit = _on_main(root, vr, main_branch)
    if fix._run_git(root, "diff", "--cached", "--quiet").returncode != 0:
        raise fix.FixError("staged changes: commit or unstage them first")
    branch = f"{REVERT_PREFIX}{vr}"
    if fix._run_git(root, "rev-parse", "--verify", "-q", f"refs/heads/{branch}").returncode == 0:
        raise fix.FixError(f"the branch {branch} exists already")
    target, merge = fix_target(root, commit)
    _git(root, "switch", "-q", "-c", branch)
    rel = f"vulniproof/{fix.FOLDER}/{vr}"
    done = fix._run_git(root, "revert", "--no-commit", *(["-m", "1"] if merge else []), target)
    if done.returncode != 0:
        # a conflict only in the record folder (changed on main after the merge) does not matter: it is put back
        conflicts = [c for c in _git(root, "diff", "--name-only", "--diff-filter=U").splitlines() if c]
        if not conflicts or any(not c.startswith(f"{rel}/") for c in conflicts):
            fix._run_git(root, "revert", "--abort")
            fix._run_git(root, "switch", "-q", main_branch)
            fix._run_git(root, "branch", "-D", branch)
            raise fix.FixError(
                f"git revert of {target[:7]} does not apply cleanly (later commits changed the same lines in "
                f"{', '.join(conflicts[:5]) or 'the project'}): nothing changed; revert it by hand. "
                f"{(done.stderr or done.stdout).strip()[-300:]}"
            )
    _git(root, "checkout", "HEAD", "--", rel)  # the record folder stays: it is the evidence
    files = sorted(f for f in _git(root, "diff", "--cached", "--name-only").splitlines() if f)
    out = Restored(vr=vr, by=by, at=register.now(), tool_version=tool_version, branch=branch, from_commit=head,
                   reverted=target, merge=merge, files=files)  # fmt: skip
    home = fixrun.env_home(os.path.basename(root), env_dir)
    for env in applied.environments:
        point = os.path.join(home, vr, applied.restore_points.get(env, ""))
        if not install:
            out.not_restored.append(f"{env}: left as it is (put it back with --install, or rebuild it)")
        elif not os.path.isfile(point):
            out.not_restored.append(f"{env}: no restore point at {point}")
        elif why := _restore_env(root, env, point, run):
            out.not_restored.append(why)
        else:
            out.environments.append(env)
    with open(os.path.join(folder, RESTORE_JSON), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(out.model_dump_json(by_alias=True, indent=1) + "\n")
    _git(root, "add", "--", rel)
    how = f"the merge {target[:7]}" if merge else f"the fix commit {target[:7]}"
    msg = (f"Revert {vr}: back to the versions before the fix (vulniproof fix restore)\n\n"
           f"git revert of {how}; vulniproof/{fix.FOLDER}/{vr}/ kept as evidence.\n"
           + "".join(f"- {f}\n" for f in files))  # fmt: skip
    _git(root, "commit", "-q", "-m", msg)
    return out, _git(root, "rev-parse", "HEAD")
