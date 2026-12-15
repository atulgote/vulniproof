"""Install against the dependency matrix (VP-105; BRD BR-12, BR-41, BR-11): before installing, show what the
install changes in the matrix and which tied packages it conflicts with; never block; on main, update the matrix
after the install."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from test_install import FakePip, GuardTransport, guard
from test_store import HAS_GIT, REQ, git, make_repo, saving  # noqa: F401 - the fixture

from vulniproof import install, matrix
from vulniproof.cli import _matrix_after_install, main
from vulniproof.config import Config
from vulniproof.http import HttpClient
from vulniproof.model import Component, ScanResult, TargetInfo


def _result() -> ScanResult:
    """.venv: numpy 2.1.3 (pinned in requirements.txt), scipy 1.11.0 needing numpy <2.2, filelock, packaging 26.3
    needed by `tool` below 26.4."""
    r = ScanResult(tool_version="t", generated_at="t", root=".")
    r.targets = [TargetInfo(kind="venv", path=".venv"), TargetInfo(kind="requirements", path="requirements.txt")]
    installed = {"numpy": "2.1.3", "scipy": "1.11.0", "filelock": "3.16.1", "packaging": "26.3", "tool": "1.0"}
    r.components = [Component(name=n, version=v, location=".venv") for n, v in installed.items()]
    r.components += [
        Component(name="numpy", version="2.1.3", location="requirements.txt", line=1),
        Component(name="scipy", version="1.11.0", location="requirements.txt", line=2),
        Component(name="tool", version="1.0", location="requirements.txt", line=3),
    ]
    needs = {"scipy": ["numpy>=1.21,<2.2"], "tool": ["packaging<26.4"]}
    r._graph[".venv"] = {n: {"version": v, "requires": needs.get(n, [])} for n, v in installed.items()}
    return r


def _doc(moves: list[matrix.Move] | None = None) -> matrix.MatrixDoc:
    gen = matrix.Generated(by="t", at="2026-12-14 09:00 UTC", tool_version="t", main_branch="main")
    m = matrix.build(_result(), {".venv": ["requirements.txt"]}, before=moves)
    return matrix.document(m, project="p", generated=gen)


def test_a_tied_version_out_of_range_is_named_with_both_packages() -> None:
    """VP-105 acceptance: the incompatible tied version, named with both packages; the pin it moves from."""
    check = matrix.install_check(_doc(), ".venv", {"numpy": "2.2.0", "six": "1.17.0", "filelock": "3.16.1"})
    assert [(c.kind, c.package, c.before, c.after) for c in check.changes] == [
        ("version changed", "numpy", "2.1.3", "2.2.0"),
        ("added", "six", "not installed", "1.17.0"),
    ]  # filelock: same version, no change
    tie, pin = check.conflicts
    assert (tie.kind, tie.package, tie.to, tie.other) == ("tie", "numpy", "2.2.0", "scipy")
    assert tie.detail == "scipy 1.11.0 (installed) needs numpy `<2.2,>=1.21`"
    assert 'add "numpy<2.2,>=1.21" to the install' in tie.advice and "move scipy" in tie.advice
    assert (pin.kind, pin.other, pin.detail) == ("pin", "requirements.txt:1", "requirements.txt pins numpy==2.1.3")


def test_inside_the_range_and_moving_the_needing_package_too_is_no_conflict() -> None:
    doc = _doc()
    assert matrix.install_check(doc, ".venv", {"numpy": "2.1.3", "six": "1.17.0"}).conflicts == []
    both = matrix.install_check(doc, ".venv", {"numpy": "2.2.0", "scipy": "1.15.0"})
    assert {c.kind for c in both.conflicts} == {"pin"}  # scipy moves too: its old tie does not count


def test_a_group_split_by_the_install_is_named() -> None:
    moves = [matrix.Move(place=".venv", package="filelock", other="six", reason="advise: filelock moves six")]
    r = _result()
    r.components.append(Component(name="six", version="1.16.0", location=".venv"))
    r._graph[".venv"]["six"] = {"version": "1.16.0", "requires": []}
    gen = matrix.Generated(by="t", at="t", tool_version="t", main_branch="main")
    doc = matrix.document(matrix.build(r, {".venv": ["requirements.txt"]}, before=moves), project="p", generated=gen)
    [g] = matrix.install_check(doc, ".venv", {"filelock": "3.17.0"}).conflicts
    assert (g.kind, g.package, g.other) == ("group", "filelock", "tied-filelock")
    assert "leaves six as they are" in g.detail and "move six in the same step" in g.advice


def test_an_environment_not_in_the_matrix_checks_pins_only() -> None:
    check = matrix.install_check(_doc(), None, {"numpy": "2.2.0"})
    assert [c.kind for c in check.conflicts] == ["pin"]


def test_target_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    exe = tmp_path / ".venv" / "Scripts" / "python.exe"
    assert install.target_environment(["--python", str(exe), "x"], str(tmp_path)) == ".venv"
    (tmp_path / "envs" / "a").mkdir(parents=True)  # pip's --python also takes an environment folder
    assert install.target_environment([f"--python={tmp_path / 'envs' / 'a'}", "x"], str(tmp_path)) == "envs/a"
    monkeypatch.setenv("VIRTUAL_ENV", str(tmp_path / ".venv-hybrid"))
    assert install.target_environment(["x"], str(tmp_path)) == ".venv-hybrid"
    monkeypatch.setenv("VIRTUAL_ENV", str(tmp_path.parent / "elsewhere"))
    assert install.target_environment(["x"], str(tmp_path)) is None


def _matrix_on_file(root: Path) -> None:
    os.makedirs(root / "vulniproof", exist_ok=True)
    matrix.write(str(root / "vulniproof"), _doc())


def test_install_shows_the_conflict_and_still_installs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """BR-41: advice only. packaging 26.4 leaves the range `tool` needs: named, then installed all the same."""
    _matrix_on_file(tmp_path)
    monkeypatch.setenv("VIRTUAL_ENV", str(tmp_path / ".venv"))
    pip = FakePip([("packaging", "26.4")])
    notes: list[str] = []

    def after() -> str:
        notes.append("x")
        return "updated"

    assert guard(tmp_path, ["packaging==26.4"], pip, after=after) == 0
    assert len(pip.calls) == 2 and notes == ["x"]  # the real install ran, then the matrix update
    err = capsys.readouterr().err
    assert "dependency matrix check (vulniproof/matrix.json, environment .venv):" in err
    assert "moves 1: packaging 26.3 -> 26.4" in err
    assert "CONFLICT (tie): packaging -> 26.4: tool 1.0 (installed) needs packaging `<26.4`" in err
    assert "advice only, the install goes ahead (BR-41)" in err
    assert "vulniproof: dependency matrix: updated" in err


def test_install_without_a_matrix_says_so_and_installs(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    pip = FakePip([("packaging", "26.4")])
    assert guard(tmp_path, ["packaging==26.4"], pip, transport=GuardTransport()) == 0
    assert len(pip.calls) == 2
    assert "dependency matrix: none yet (vulniproof/matrix.json)" in capsys.readouterr().err


@pytest.mark.usefixtures("saving")
@pytest.mark.skipif(not HAS_GIT, reason="git not installed")
def test_an_install_on_main_updates_the_matrix_a_feature_branch_does_not(http: HttpClient, tmp_path: Path) -> None:
    """BR-11: the matrix is updated at every installation (here: the files the install changed), on main only."""
    proj = make_repo(tmp_path / "repo", {"requirements.txt": REQ})
    assert _matrix_after_install(str(proj), Config(), http).startswith("no matrix yet")
    main(["scan", str(proj), "--no-ai", "--fail-on", "none", "-q"], http=http)
    saved = (proj / "vulniproof" / "matrix.json").read_bytes()
    git(proj, "switch", "-q", "-c", "feature/x")
    (proj / "requirements.txt").write_text(REQ + "flask>=2.0\n", encoding="utf-8")
    note = _matrix_after_install(str(proj), Config(), http)
    assert note == "not written: branch feature/x is not the main branch main (written on main only)"
    assert (proj / "vulniproof" / "matrix.json").read_bytes() == saved
    git(proj, "switch", "-q", "main")
    (proj / "requirements.txt").write_text(REQ + "flask>=2.0\n", encoding="utf-8")
    note = _matrix_after_install(str(proj), Config(), http)
    assert note.startswith("written (") and ": 1 added, 2 vulnerability added)" in note
    doc = matrix.read(str(proj / "vulniproof"))
    assert doc is not None and doc.changes is not None and doc.changes.items[0].package == "flask"
