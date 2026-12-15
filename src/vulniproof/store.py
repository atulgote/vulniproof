"""The project folder `vulniproof/` (architecture AD-22, AD-24).

Every project keeps its own vulnerability history in one folder at its root: the user's answers (settings.toml,
the ground truth for every run), the dependency matrix, the accepted risks, and one folder per run with its reports,
its log and run.json (what was scanned: tool version, branch, commit, the values used, the findings). The commit
choice is written as vulniproof/.gitignore, so the project's own .gitignore is never touched.

Git is asked read-only (rev-parse, status, symbolic-ref) with core.fsmonitor off."""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from vulniproof import __version__
from vulniproof.matrix import BranchCheck
from vulniproof.model import ScanResult, Severity
from vulniproof.targets import venv

FOLDER = "vulniproof"
SETTINGS = "settings.toml"
DECISIONS = "decisions.json"
MATRIX = "matrix.toml"
RUNS = "runs"
README = "README.md"
OLD_DECISIONS = "vulniproof-decisions.json"  # 0.1.0rc1 / rc2: in the scanned folder
OLD_MATRIX = "vulniproof-matrix.toml"
NO_STORE_ENV = "VULNIPROOF_NO_STORE"  # set (to anything but "" / "0"): same as --no-store
RUN_SCHEMA = "vulniproof-run/v1"
AUTO_MARK = "# Created automatically by the first run."

Commit = Literal["records", "all", "none"]
GITIGNORE: dict[str, str] = {
    "records": "# vulniproof commit choice 'records' (settings.toml [store] commit): the readable reports, run.json,\n"
    "# settings, matrix and decisions are committed; the raw JSON reports and the logs stay on this machine.\n"
    "runs/*/*.json\n!runs/*/run.json\nruns/*/*.log\n",
    "all": "# vulniproof commit choice 'all' (settings.toml [store] commit): everything in this folder is committed.\n",
    "none": "# vulniproof commit choice 'none' (settings.toml [store] commit): nothing in this folder is committed.\n"
    "*\n",
}


class StoreError(Exception):
    pass


def disabled_by_env() -> bool:
    return os.environ.get(NO_STORE_ENV, "").strip() not in ("", "0")


# ---------------------------------------------------------------- git (read-only)


def _git(cwd: str, *args: str) -> str | None:
    exe = shutil.which("git")
    if exe is None or not os.path.isdir(cwd):
        return None
    try:
        out = subprocess.run(  # noqa: S603 - fixed argument list, no shell
            [exe, "-c", "core.fsmonitor=false", "-C", cwd, *args],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30, check=False,
        )  # fmt: skip
    except (OSError, subprocess.SubprocessError):
        return None
    return out.stdout.strip() if out.returncode == 0 else None


def git_show(root: str, ref: str, path: str) -> tuple[str, str] | None:
    """(commit, text) of `path` at `ref`; None: no such ref or file."""
    commit = _git(root, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}")
    if not commit:
        return None
    text = _git(root, "show", f"{commit}:{path}")
    return (commit, text) if text is not None else None


def git_user(root: str) -> str | None:
    """The git user (user.name) of the project: who generated a matrix."""
    return _git(root, "config", "user.name") or None


def project_root(paths: list[str]) -> str:
    """The folder that holds `vulniproof/`: the git top level of the first path; without git the folder given
    (its parent when it is a virtual environment, the file's folder for a file)."""
    first = paths[0] if paths else "."
    base = os.path.abspath(first if os.path.isdir(first) else os.path.dirname(os.path.abspath(first)))
    top = _git(base, "rev-parse", "--show-toplevel")
    if top:
        return os.path.normpath(top)
    return os.path.dirname(base) if venv.is_venv(base) else base


def default_main_branch(root: str) -> str:
    head = _git(root, "symbolic-ref", "--quiet", "--short", "refs/remotes/origin/HEAD")
    return head.split("/", 1)[1] if head and "/" in head else "main"


class GitFacts(BaseModel):
    model_config = ConfigDict(extra="forbid")

    branch: str = Field(description="the checked-out branch; 'detached' for a detached HEAD")
    commit: str = Field(description="full commit id of HEAD")
    dirty: bool = Field(description="files changed or added outside vulniproof/: the run is not evidence of a fix")
    main_branch: str = Field(description="the baseline branch from settings.toml [project] main_branch")
    is_main: bool
    origin_main: str | None = Field(None, description="commit of origin/<main_branch>, if the remote branch is known")


def git_facts(root: str, main_branch: str) -> GitFacts | None:
    commit = _git(root, "rev-parse", "--verify", "--quiet", "HEAD")
    if not commit:
        return None
    branch = _git(root, "rev-parse", "--abbrev-ref", "HEAD") or "detached"
    branch = "detached" if branch == "HEAD" else branch
    status = _git(root, "status", "--porcelain", "--untracked-files=normal", "--", ".", f":(exclude){FOLDER}")
    origin = _git(root, "rev-parse", "--verify", "--quiet", f"refs/remotes/origin/{main_branch}")
    return GitFacts(
        branch=branch,
        commit=commit,
        dirty=bool(status),
        main_branch=main_branch,
        is_main=branch == main_branch,
        origin_main=origin or None,
    )


# ---------------------------------------------------------------- run.json


class GroundTruth(BaseModel):
    """The values this run used: from settings.toml, or a flag for this run (architecture §4g)."""

    model_config = ConfigDict(extra="forbid")

    main_branch: str
    python: str | None = None
    platform: str | None = None
    test_command: str | None = None


class RunFinding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    aliases: list[str] = Field(default_factory=list)
    package: str
    version: str
    severity: str
    kev: bool = False
    malicious: bool = False
    fix: str | None = Field(None, description="the next fixed version")
    locations: list[str] = Field(default_factory=list)


class RunRecord(BaseModel):
    """One run in the project folder (schema vulniproof-run/v1): enough for a person or a program to tell what was
    scanned, on which commit, with which values, and what was found, without the raw reports."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    schema_: Literal["vulniproof-run/v1"] = Field("vulniproof-run/v1", alias="schema")
    tool_version: str
    command: str
    arguments: list[str] = Field(description="the command line, paths inside the project relative to its root")
    project: str = Field(description="the project folder's name")
    started: str
    finished: str
    seconds: float
    git: GitFacts | None = Field(None, description="None: not a git work tree, or git not installed")
    ground_truth: GroundTruth
    exit_code: int = Field(description="0 nothing breaks the policy, 1 the policy breaks, 2 the run failed")
    counts: dict[str, int] = Field(description="findings by severity, plus kev, malicious, issues, unchecked")
    findings: list[RunFinding] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    reports: list[str] = Field(default_factory=list, description="files of this run, in its folder")
    matrix: str | None = Field(
        None, description="what this run did with vulniproof/matrix.json: written, unchanged, or not written and why"
    )
    branch_check: BranchCheck | None = Field(
        None, description="off the main branch: this branch's dependencies against the matrix on main (BR-16)"
    )
    register_: str | None = Field(
        None,
        alias="register",
        description="what this run did with vulniproof/register.json: written, unchanged, or why not (BR-21)",
    )


def counts(result: ScanResult) -> dict[str, int]:
    out = {s.value.lower(): 0 for s in Severity}
    for f in result.findings:
        out[f.severity.value.lower()] += 1
    out["kev"] = sum(f.kev for f in result.findings)
    out["malicious"] = sum(f.malicious for f in result.findings)
    out["issues"] = len(result.issues)
    out["unchecked"] = len(result.unchecked)
    return out


def _relative_args(argv: list[str], root: str) -> list[str]:
    out = []
    for arg in argv:
        head, sep, tail = arg.partition("=")
        value = tail if sep else arg
        if os.path.isabs(value):
            full = os.path.normcase(os.path.abspath(value))
            if full == os.path.normcase(root) or full.startswith(os.path.normcase(root) + os.sep):
                value = os.path.relpath(value, root).replace(os.sep, "/")
            else:  # outside the project: only its name, so a committed run.json holds no local folder names
                value = f"<outside the project>/{os.path.basename(value)}"
        out.append(f"{head}={value}" if sep else value)
    return out


# ---------------------------------------------------------------- the folder


def folder(root: str) -> str:
    return os.path.join(root, FOLDER)


def decisions_path(root: str, scanned: str | None = None) -> str:
    """vulniproof/decisions.json; the old vulniproof-decisions.json in the scanned folder (or the root) while the
    new one does not exist yet."""
    new = os.path.join(folder(root), DECISIONS)
    if not os.path.isfile(new):
        for base in dict.fromkeys(b for b in (scanned, root) if b):
            old = os.path.join(base, OLD_DECISIONS)
            if os.path.isfile(old):
                return old
    return new


def matrix_path(root: str, scanned: str | None = None) -> str | None:
    """vulniproof/matrix.toml, else the old vulniproof-matrix.toml in the scanned folder or the root; None: none."""
    new = os.path.join(folder(root), MATRIX)
    if os.path.isfile(new):
        return new
    for base in dict.fromkeys(b for b in (scanned, root) if b):
        old = os.path.join(base, OLD_MATRIX)
        if os.path.isfile(old):
            return old
    return None


def _toml(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)  # a TOML basic string uses the same escapes


def settings_text(
    *,
    main_branch: str,
    python: str = "",
    platform: str = "",
    test_command: str = "",
    download_limit_mb: int = 200,
    commit: str = "records",
    automatic: bool = False,
    environments: dict[str, list[str]] | None = None,
) -> str:
    today = dt.date.today().isoformat()
    made = (
        f"{AUTO_MARK} Run `vulniproof init` to answer the questions\n# (it replaces this file while this line is here)."
        if automatic
        else f"# Written by `vulniproof init` on {today}."
    )
    return f"""# vulniproof settings for this project. Your answers are the ground truth for every run:
# vulniproof uses them instead of guessing, and each run records the values it used (run.json).
# A command-line flag overrides a value for one run.
# Every key: https://github.com/atulgote/vulniproof/blob/main/docs/project-folder.md
{made}

[project]
# the branch that holds the baseline scan
main_branch = {_toml(main_branch)}
# the Python the project runs on, e.g. "3.11" ("": a virtual environment's, else vulniproof's own)
python = {_toml(python)}
# where it runs: linux-x86_64, linux-aarch64, windows-x86_64, macos-arm64 ... ("": this machine)
platform = {_toml(platform)}
# how the project's tests run: recorded for people and coding agents; vulniproof runs it only when
# you ask, in `vulniproof fix dry-run VR-### --run-tests` (inside the candidate environment)
test_command = {_toml(test_command)}
# most a fix dry run may download to build a candidate environment, in MB (0: never build one).
# Above it nothing is downloaded and a warning says how much is needed; --download-limit-mb for one run
download_limit_mb = {download_limit_mb}

[store]
# records: readable reports + run.json committed, raw JSON and logs not | all | none
commit = {_toml(commit)}

{_environments_text(environments or {})}
# [policy]
# fail_on = "deadline"    # none | deadline | malicious | kev | critical | high | medium | low | any
"""


def _environments_text(environments: dict[str, list[str]]) -> str:
    head = (
        "[environments]\n"
        "# which requirement files belong to which environment, for the dependency matrix: a package installed in\n"
        "# an environment but in none of its files is 'installed, not declared'. An environment not named here is\n"
        "# checked against every requirement file of the project.\n"
    )
    if not environments:
        return head + '# ".venv" = ["requirements.txt", "requirements-dev.txt"]\n'
    lines = [f"{_toml(env)} = [{', '.join(_toml(f) for f in files)}]" for env, files in sorted(environments.items())]
    return head + "\n".join(lines) + "\n"


README_TEXT = """# vulniproof folder

This folder holds this project's vulnerability history, written by
[vulniproof](https://github.com/atulgote/vulniproof). It belongs to this project only.

| File or folder | What it is |
| --- | --- |
| `settings.toml` | Your answers: main branch, Python, platform, test command, commit choice, environments |
| `matrix.json`, `matrix.md` | The dependency matrix, generated by every scan on main (commit it: the approval) |
| `register.json`, `register.md` | Every vulnerability id found on main and its status, with the runs that prove it |
| `fixes/` | Fix records: `plan.json` / `plan.md` (`vulniproof fix plan`), one folder per started fix `VR-###` |
| `matrix.toml` | Team rules for the matrix: groups the tool cannot see, version holds, resources (written by you) |
| `decisions.json` | Accepted risks and the install guard's records |
| `runs/` | One folder per run: `<UTC date-time>_<command>_<branch>_<commit>` |
| `runs/*/run.json` | What was scanned (version, branch, commit, clean or not, values used), what was found |
| `runs/*/scan.md`, `advise.md` | The readable reports (in VS Code: Ctrl+Shift+V) |
| `runs/*/*.json`, `vulniproof.log` | Raw reports and the detailed log (not committed by default) |
| `.gitignore` | From the commit choice in `settings.toml`; the project's own `.gitignore` is not changed |

The matrix draft: `vulniproof advise --write-matrix vulniproof/matrix.toml`; check it, then set `finalized`.

## How a fix is recorded

1. **Baseline on the main branch:** `vulniproof scan`, then `vulniproof advise` (the plan: versions to move to).
2. **Fix on a feature branch:** change the requirement or lock files, run the project's tests, then
   `vulniproof scan` again: this run is the evidence *after* the fix, and it goes into the pull request.
3. **After the merge, on the main branch:** `vulniproof scan` once more: the fix is verified on main.

A run from a working tree with uncommitted changes is marked `dirty` in its run.json: it is kept, but it is not
evidence of a fix. Guide: https://github.com/atulgote/vulniproof/blob/main/docs/project-folder.md
"""


def write_folder(root: str, commit: str, *, settings: str | None = None) -> list[str]:
    """Creates what is missing: the folder, README.md, .gitignore (from `commit`), settings.toml (`settings`).
    Returns the files it wrote (relative to the root). Never overwrites a file."""
    base = folder(root)
    os.makedirs(os.path.join(base, RUNS), exist_ok=True)
    wrote = []
    files = {README: README_TEXT, ".gitignore": GITIGNORE[commit]}
    if settings is not None:
        files[SETTINGS] = settings
    for name, text in files.items():
        path = os.path.join(base, name)
        if not os.path.exists(path):
            with open(path, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(text)
            wrote.append(f"{FOLDER}/{name}")
    return wrote


@dataclass
class Run:
    """One run being saved in the project folder."""

    root: str
    command: str
    argv: list[str]
    ground: GroundTruth
    git: GitFacts | None
    started: dt.datetime
    path: str = ""
    created: list[str] = field(default_factory=list)
    scanned: str = ""  # the scanned project's root (git top level); differs from root only with --store DIR
    matrix: str | None = None  # what the run did with the dependency matrix (run.json)
    branch_check: BranchCheck | None = None  # off main: the branch against the matrix on main
    register: str | None = None  # what the run did with the vulnerability register (run.json)

    @property
    def name(self) -> str:
        return os.path.basename(self.path)

    def file(self, name: str) -> str:
        return os.path.join(self.path, name)

    def finish(self, result: ScanResult, exit_code: int) -> str:
        """Writes run.json; returns its path."""
        end = dt.datetime.now(dt.UTC)
        record = RunRecord(
            tool_version=__version__,
            command=self.command,
            arguments=_relative_args(self.argv, self.scanned or self.root),
            project=os.path.basename(self.scanned or self.root),
            started=self.started.isoformat(timespec="seconds"),
            finished=end.isoformat(timespec="seconds"),
            seconds=round((end - self.started).total_seconds(), 1),
            git=self.git,
            ground_truth=self.ground,
            exit_code=exit_code,
            counts=counts(result),
            findings=[
                RunFinding(
                    id=f.id,
                    aliases=f.aliases,
                    package=f.package,
                    version=f.version,
                    severity=f.severity.value,
                    kev=f.kev,
                    malicious=f.malicious,
                    fix=f.next_fix,
                    locations=f.locations,
                )
                for f in result.findings
            ],
            errors=result.errors,
            reports=sorted([*(n for n in os.listdir(self.path) if n != "run.json"), "run.json"]),
            matrix=self.matrix,
            branch_check=self.branch_check,
            register_=self.register,
        )
        path = self.file("run.json")
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(record.model_dump_json(by_alias=True, indent=2) + "\n")
        return path


def _slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "-", text).strip("-.")[:40] or "x"


def start(
    root: str,
    command: str,
    argv: list[str],
    ground: GroundTruth,
    commit: str,
    settings: str | None,
    scanned: str | None = None,
) -> Run:
    """Creates the folder when needed and this run's folder: runs/<UTC yyyymmdd-HHMMSSZ>_<command>_<branch>_<commit>.
    Branch and commit are the scanned project's (`scanned`), also when the folder lives elsewhere (--store DIR)."""
    created = write_folder(root, commit, settings=settings)
    scanned = scanned or root
    git = git_facts(scanned, ground.main_branch)
    now = dt.datetime.now(dt.UTC)
    where = f"{_slug(git.branch)}_{git.commit[:7]}" if git else "no-git"
    name = f"{now:%Y%m%d-%H%M%SZ}_{command}_{where}"
    path = os.path.join(folder(root), RUNS, name)
    n = 2
    while os.path.exists(path):
        path = os.path.join(folder(root), RUNS, f"{name}-{n}")
        n += 1
    try:
        os.makedirs(path)
    except OSError as exc:
        raise StoreError(f"cannot create {path}: {exc}") from exc
    return Run(
        root=root,
        command=command,
        argv=argv,
        ground=ground,
        git=git,
        started=now,
        path=path,
        created=created,
        scanned=scanned,
    )
