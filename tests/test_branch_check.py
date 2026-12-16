"""A feature branch against the dependency matrix on main (VP-106; BRD BR-16): every run off main compares the
branch's dependencies with vulniproof/matrix.json as committed on main and says compatible / not compatible with
the reasons; the check is recorded in the branch's run."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from test_install_matrix import _doc, _result
from test_store import HAS_GIT, REQ, git, make_repo, record, runs, saving  # noqa: F401 - the fixture

from vulniproof import matrix
from vulniproof.cli import main
from vulniproof.http import HttpClient
from vulniproof.model import Component

PAIRS = {".venv": ["requirements.txt"]}


def _with(*extra: Component, pin: tuple[str, str] | None = None) -> matrix.Matrix:
    r = _result()
    if pin:
        name, version = pin
        r.components = [
            c.model_copy(update={"version": version}) if c.name == name and c.location == "requirements.txt" else c
            for c in r.components
        ]
    r.components += list(extra)
    for c in extra:
        if c.location == ".venv":
            r._graph[".venv"][c.name] = {"version": c.version, "requires": []}
    return matrix.build(r, PAIRS)


def test_a_pin_outside_a_tie_on_main_is_not_compatible() -> None:
    """VP-106 acceptance: a conflicting pin on a branch -> not compatible, with the reason."""
    check = matrix.branch_check(_doc(), _with(pin=("numpy", "2.2.0")), "origin/main @ abc1234")
    assert check.verdict == "not compatible"
    assert check.reasons == [
        "`.venv`: the branch moves numpy to 2.2.0, outside `<2.2,>=1.21` that scipy 1.11.0 needs (matrix on main)"
    ]
    assert ("version changed", "numpy", "requirements.txt") in {(c.kind, c.package, c.where) for c in check.changes}
    assert any("numpy: a pin differs from what is installed" in w for w in check.warnings)


def test_a_change_inside_every_range_is_compatible() -> None:
    assert matrix.branch_check(_doc(), _with(pin=("numpy", "2.1.3")), "x").verdict == "compatible"
    ok = matrix.branch_check(_doc(), _with(pin=("numpy", "2.1.4")), "x")
    assert ok.reasons == [] and ok.verdict == "compatible, with warnings"  # pin 2.1.4 vs installed 2.1.3


def test_an_outside_install_on_the_branch_is_a_warning() -> None:
    check = matrix.branch_check(_doc(), _with(Component(name="six", version="1.17.0", location=".venv")), "x")
    assert check.verdict == "compatible, with warnings"
    assert check.warnings == ["`.venv`: six 1.17.0 is installed on its own (in no requirement file)"]


def test_a_tie_that_breaks_in_the_environment_is_not_compatible() -> None:
    r = _result()
    r.components = [c.model_copy(update={"version": "2.3.0"}) if c.name == "numpy" else c for c in r.components]
    r._graph[".venv"]["numpy"]["version"] = "2.3.0"
    check = matrix.branch_check(_doc(), matrix.build(r, PAIRS), "x")
    assert check.verdict == "not compatible"
    assert any("numpy to 2.3.0, outside `<2.2,>=1.21` that scipy 1.11.0 needs" in x for x in check.reasons)


@pytest.mark.usefixtures("saving")
@pytest.mark.skipif(not HAS_GIT, reason="git not installed")
def test_every_run_off_main_records_the_check(http: HttpClient, tmp_path: Path) -> None:
    proj = make_repo(tmp_path / "repo", {"requirements.txt": REQ})
    git(proj, "switch", "-q", "-c", "feature/early")
    main(["scan", str(proj), "--no-ai", "--fail-on", "none", "-q"], http=http)
    [early] = runs(proj)
    assert record(early).matrix == (
        "not written: branch feature/early is not the main branch main (written on main only); "
        "branch check: no matrix on main yet (a scan on main generates it)"
    )
    git(proj, "switch", "-q", "main")
    main(["scan", str(proj), "--no-ai", "--fail-on", "none", "-q"], http=http)
    git(proj, "add", "vulniproof/matrix.json", "vulniproof/matrix.md")
    git(proj, "commit", "-q", "-m", "matrix")  # the maintainer's approval (BR-14)
    git(proj, "switch", "-q", "-c", "feature/urllib3")
    (proj / "requirements.txt").write_text(REQ + "urllib3==1.20\n", encoding="utf-8")
    args = ["scan", str(proj), "--no-ai", "--fail-on", "none", "-q"]
    assert main(args, http=http) == 0  # reported and recorded, not failing by default
    assert main([*args, "--fail-incompatible"], http=http) == 1  # a CI job / pre-commit hook fails
    run = [r for r in runs(proj) if "feature-urllib3" in r.name][-1]  # same second: names sort by branch
    rec = record(run)
    assert rec.matrix and rec.matrix.endswith("branch check: not compatible (1 reason(s), 0 warning(s))")
    check = rec.branch_check
    assert check is not None and check.verdict == "not compatible"
    assert check.against.startswith("main @ ") and "(matrix of " in check.against  # no origin: the local main
    assert check.reasons == [
        "`requirements.txt`: requests 2.19.0 needs urllib3 `<1.24,>=1.21.1`; the branch has urllib3 1.20"
    ]
    raw = json.loads((run / "run.json").read_text(encoding="utf-8"))
    assert raw["branch_check"]["verdict"] == "not compatible"
    # a pre-commit hook or a CI job runs with --no-store: checked and shown, nothing saved, the exit code gates
    saved = len(runs(proj))
    assert main([*args, "--no-store", "--fail-incompatible"], http=http) == 1
    assert len(runs(proj)) == saved
    # the file on main is untouched by the branch
    assert git(proj, "status", "--porcelain", "vulniproof/matrix.json") == ""
