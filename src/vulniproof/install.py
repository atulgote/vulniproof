"""`vulniproof install` (design §7.1, PK-18 / PK-19, AD-8): inform before, install, record after.

1. Names the user asked for are checked for malicious-package reports before pip is called.
2. `pip install --dry-run --report` (wheels only, so no package code runs) resolves the full set.
3. Every resolved package is checked; the findings are shown.
4. A package reported malicious is not installed (exit 3) unless named with --allow-malicious <name>.
   Anything else is installed: the guard never blocks for a vulnerability (owner rule).
5. The resolved set is checked against the dependency matrix on file (BR-12, VP-105): what it adds or moves in
   the environment, which installed packages need a moved one inside a range it leaves, which pins it moves away
   from, which move-together groups it splits. Advice only: the install goes ahead (BR-41).
6. The real install is pinned to exactly the checked versions (a constraints file from the report).
7. vulniproof/decisions.json records every finding installed, every refusal and every override; on the main
   branch the matrix is updated, with its change list (BR-11).
"""

from __future__ import annotations

import datetime as dt
import json
import os
import subprocess
import sys
import tempfile
from collections.abc import Callable, Sequence
from typing import Any

from vulniproof import decisions as records
from vulniproof import matrix as dep_matrix
from vulniproof import pipargs, store
from vulniproof.ai import a1
from vulniproof.ai.a1 import lookalike
from vulniproof.config import Ai, rel_path
from vulniproof.http import HttpClient, HttpError
from vulniproof.model import Component, Decision, Finding
from vulniproof.names import normalize
from vulniproof.output import markdown
from vulniproof.pipargs import requested
from vulniproof.scan import collect_specs, evaluate
from vulniproof.sources import osv

EXIT_OK, EXIT_ERROR, EXIT_MALICIOUS = 0, 2, 3
WHERE = "pip install (resolved)"
_OWN_OPTS = {"--dry-run", "--report", "--only-binary", "--no-binary"}

Runner = Callable[[list[str]], int]


def _save(path: str, decisions: list[Decision]) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)  # vulniproof/ in the project
    records.save(path, decisions)


def _run(cmd: list[str]) -> int:
    return subprocess.run(cmd, check=False).returncode  # noqa: S603 - argument list, no shell; the user's own pip arguments


def pip_command(pip_args: Sequence[str]) -> list[str]:
    """`python -m pip`, aimed at the activated virtual environment when vulniproof itself runs elsewhere (pipx,
    another venv). pip's own --python does that, so the target needs no pip of its own (uv venvs have none)."""
    cmd = pipargs.pip_command()
    venv = os.environ.get("VIRTUAL_ENV")
    if venv and "--python" not in pip_args:
        exe = os.path.join(venv, "Scripts", "python.exe") if os.name == "nt" else os.path.join(venv, "bin", "python")
        if os.path.isfile(exe) and os.path.normcase(os.path.realpath(exe)) != os.path.normcase(
            os.path.realpath(sys.executable)
        ):
            cmd += ["--python", exe]
    return cmd


def resolved(report: dict[str, Any]) -> tuple[list[Component], list[str]]:
    """Components from a pip installation report, and the constraint lines that pin them."""
    comps, pins = [], []
    for item in report.get("install") or []:
        meta = item.get("metadata") or {}
        name, version = normalize(str(meta.get("name", ""))), str(meta.get("version", ""))
        if not name or not version:
            continue
        comps.append(Component(name=name, version=version, location=WHERE))
        if not item.get("is_direct"):
            pins.append(f"{name}=={version}")
    return comps, sorted(set(pins))


def _replacement(f: Finding) -> str:
    """Design §3.2: the look-alike's real name, else a version not reported malicious, else no guess."""
    near = lookalike(f.package)
    if near:
        return f"did you mean {near[0]}? ({f.package} is {near[1]} '{near[0]}')"
    if f.next_fix:
        return f"version {f.next_fix} is not reported malicious"
    return "no clean version is known: do not install it, and check the spelling of the name you meant"


def _say(text: str) -> None:
    print(text, file=sys.stderr)


def target_environment(pip_args: Sequence[str], root: str) -> str | None:
    """The environment pip installs into, relative to the project root ('/' separators); None: outside it."""
    args, exe = list(pip_args), None
    for i, a in enumerate(args):
        if a == "--python" and i + 1 < len(args):
            exe = args[i + 1]
        elif a.startswith("--python="):
            exe = a.split("=", 1)[1]
    if exe:
        env = exe if os.path.isdir(exe) else os.path.dirname(os.path.dirname(os.path.abspath(exe)))
    elif os.environ.get("VIRTUAL_ENV"):
        env = os.environ["VIRTUAL_ENV"]
    elif sys.prefix != sys.base_prefix:
        env = sys.prefix
    else:
        return None
    try:
        rel = os.path.relpath(os.path.abspath(env), os.path.abspath(root))
    except ValueError:  # another drive (Windows)
        return None
    return None if rel == ".." or rel.startswith(".." + os.sep) else rel_path(rel)


def matrix_check(pip_args: Sequence[str], root: str, comps: list[Component]) -> dep_matrix.InstallCheck | None:
    """Step 5: the resolved set against vulniproof/matrix.json. None: no matrix on file. Shown, never blocks."""
    doc = dep_matrix.read(store.folder(root))
    if doc is None:
        _say(f"vulniproof: dependency matrix: none yet ({store.FOLDER}/matrix.json): nothing to check the install "
             "against; 'vulniproof scan .' on the main branch generates it")  # fmt: skip
        return None
    env = target_environment(pip_args, root)
    known = {i.environment for r in doc.rows for i in r.installed}
    check = dep_matrix.install_check(doc, env if env in known else None, {c.name: c.version for c in comps})
    place = (
        f"environment {env}"
        if env in known
        else f"environment {env or 'outside the project'} is not in the matrix: requirement-file pins only"
    )
    added = [c for c in check.changes if c.kind == "added"]
    moved = [c for c in check.changes if c.kind == "version changed"]
    _say(f"vulniproof: dependency matrix check ({store.FOLDER}/matrix.json, {place}):")
    if check.environment is not None:
        _say(f"  adds {len(added)}: " + (", ".join(f"{c.package} {c.after}" for c in added) or "nothing"))
        _say(
            f"  moves {len(moved)}: " + (", ".join(f"{c.package} {c.before} -> {c.after}" for c in moved) or "nothing")
        )
    for c in check.conflicts:
        _say(f"  CONFLICT ({c.kind}): {c.package} -> {c.to}: {c.detail}")
        _say(f"    advice: {c.advice}")
    if check.conflicts:
        _say(f"  {len(check.conflicts)} conflict(s) with the matrix: advice only, the install goes ahead (BR-41)")
    else:
        _say("  no conflict with the matrix")
    return check


def run(
    pip_args: Sequence[str],
    *,
    http: HttpClient,
    allow_malicious: Sequence[str] = (),
    root: str = ".",
    runner: Runner = _run,
    today: dt.date | None = None,
    ai: Ai | None = None,
    after: Callable[[], str] | None = None,
) -> int:
    """`after`: run once the install succeeded (the CLI updates the matrix on main); returns a note to show."""
    ai = ai or Ai()
    allowed = {normalize(n) for n in allow_malicious}
    bad = sorted(_OWN_OPTS.intersection(a.split("=", 1)[0] for a in pip_args))
    if bad:
        _say(f"vulniproof: error: {', '.join(bad)} is set by vulniproof install itself")
        return EXIT_ERROR
    path = store.decisions_path(root)
    try:
        known = records.load(path)
    except records.DecisionsError as exc:
        _say(f"vulniproof: error: {exc}")
        return EXIT_ERROR
    date = (today or dt.datetime.now(dt.UTC).date()).isoformat()
    by = records.who(root)
    new: list[Decision] = []

    def note(kind: str, f: Finding, text: str = "") -> None:
        new.append(
            Decision(
                kind=kind,
                package=f.package,
                version=f.version,
                id=f.id,
                severity=f.severity,
                date=date,
                by=by,
                note=text,
            )
        )

    # 1. requested names, before pip runs
    try:
        refused = []
        for req in requested(pip_args):
            name = normalize(req.name)
            for record in osv.malicious_everywhere(name, http):
                f = Finding(id=str(record.get("id")), package=name, version="*", malicious=True)
                if name in allowed:
                    continue
                refused.append(f)
                _say(
                    f"vulniproof: {name} is reported malicious ({f.id}): every version. "
                    f"Not installed: {_replacement(f)}."
                )
                note("malicious_not_installed", f, "refused before pip ran")
    except (HttpError, ValueError, KeyError) as exc:
        _say(f"vulniproof: error: OSV lookup failed, nothing was installed: {exc}")
        return EXIT_ERROR
    if refused:
        _save(path, known + new)
        return EXIT_MALICIOUS

    # 2. resolve without installing
    with tempfile.TemporaryDirectory(prefix="vulniproof-") as tmp:
        report_path = os.path.join(tmp, "report.json")
        dry = [*pip_command(pip_args), "install", "--dry-run", "--ignore-installed", "--only-binary", ":all:",
               "--report", report_path, *pip_args]  # fmt: skip
        if runner(dry) != 0 or not os.path.isfile(report_path):
            _say(
                "vulniproof: error: pip could not resolve this install with wheels only (see pip's output above; "
                "no package code is run to check it). Nothing was installed."
            )
            for req in requested(pip_args):
                near = lookalike(req.name, ai.allow_names)
                if near:
                    _say(f"vulniproof: did you mean {near[0]}? ('{req.name}' is {near[1]} '{near[0]}')")
            return EXIT_ERROR
        with open(report_path, encoding="utf-8") as fh:
            comps, pins = resolved(json.load(fh))

        # 3. check the resolved set
        result = collect_specs([])
        result.root = "pip install " + " ".join(pip_args)
        result.components = comps
        result.targets[0].components = len(comps)
        if comps:
            evaluate(result, http)
        if comps and ai.lookalike_check and not result.errors:
            a1.run(result, http, ai, today)
        if result.errors:
            for err in result.errors:
                _say(f"vulniproof: error: {err}")
            _say("vulniproof: nothing was installed")
            return EXIT_ERROR
        sys.stdout.write(markdown.render(result))

        # 4. malicious packages are not installed, unless named
        stop = [f for f in result.findings if f.malicious and f.package not in allowed]
        for f in stop:
            _say(
                f"vulniproof: {f.package} {f.version} is reported malicious ({f.id}). Not installed: {_replacement(f)}."
            )
            note("malicious_not_installed", f, _replacement(f))
        if stop:
            _say(f"vulniproof: to install it anyway: --allow-malicious {stop[0].package} (one name per flag)")
            _save(path, known + new)
            return EXIT_MALICIOUS
        for f in result.findings:
            if f.malicious:
                _say(f"vulniproof: WARNING: installing {f.package} {f.version}, reported malicious ({f.id}), "
                     "because you named it with --allow-malicious")  # fmt: skip

        # 5. the dependency matrix: advice, never blocks
        matrix_check(pip_args, root, comps)

        # 6. install exactly what was checked
        constraints = os.path.join(tmp, "constraints.txt")
        with open(constraints, "w", encoding="utf-8") as fh:
            fh.write("".join(f"{p}\n" for p in pins))
        real = [*pip_command(pip_args), "install", "--only-binary", ":all:", "-c", constraints, *pip_args]
        if runner(real) != 0:
            _say("vulniproof: error: pip install failed (see pip's output above); nothing was recorded")
            return EXIT_ERROR

    # 7. record
    for f in result.findings:
        if f.malicious:
            note("malicious_installed_by_override", f, "installed with --allow-malicious")
        else:
            note("installed_with_known_findings", f)
    if new:
        _save(path, known + new)
        _say(f"vulniproof: installed; {len(new)} finding(s) recorded in {path}: deadlines count from {date}")
    else:
        _say("vulniproof: installed; no known vulnerabilities in what was installed")
    if after is not None:
        try:
            done = after()
        except (OSError, ValueError, HttpError) as exc:  # the install is done; only the matrix update failed
            done = f"not updated: {exc}"
        _say(f"vulniproof: dependency matrix: {done}")
    return EXIT_OK
