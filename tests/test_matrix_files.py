"""The matrix files on main (VP-103; BRD BR-10, BR-14; architecture AD-27): written by a scan of the whole project
on the main branch only, never changed by a feature branch, not rewritten when the content is the same."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from test_store import HAS_GIT, REQ, git, make_repo, record, runs, saving  # noqa: F401 - the fixture

from vulniproof import matrix
from vulniproof.cli import main
from vulniproof.http import HttpClient
from vulniproof.model import Component, ScanResult, TargetInfo

SCHEMA = Path(__file__).parents[1] / "src" / "vulniproof" / "schemas" / "matrix-v1.schema.json"
pytestmark = pytest.mark.usefixtures("saving")


def scan(proj: Path, http: HttpClient, *extra: str) -> Path:
    before = set(runs(proj)) if (proj / "vulniproof" / "runs").is_dir() else set()
    main(["scan", str(proj), "--no-ai", "--fail-on", "none", "-q", *extra], http=http)
    [new] = set(runs(proj)) - before
    return new


@pytest.mark.skipif(not HAS_GIT, reason="git not installed")
def test_written_on_main_only_and_a_feature_branch_never_changes_it(http: HttpClient, tmp_path: Path) -> None:
    proj = make_repo(tmp_path / "repo", {"requirements.txt": REQ})
    first = record(scan(proj, http))
    assert first.matrix and first.matrix.startswith("written")
    doc = json.loads((proj / "vulniproof" / "matrix.json").read_text(encoding="utf-8"))
    assert doc["schema"] == "vulniproof-matrix/v1" and doc["project"] == "repo"
    assert doc["generated"]["branch"] == "main" and doc["generated"]["commit"] == git(proj, "rev-parse", "HEAD")
    first_at = doc["generated"]["at"]
    assert doc["changes"] == {"since": None, "since_commit": None, "items": []}
    assert [p["package"] for p in doc["packages"]] == ["requests"]
    md = (proj / "vulniproof" / "matrix.md").read_text(encoding="utf-8")
    assert md.startswith("# Dependency matrix: repo") and "## 2. Needs a look" in md and "SAMPLE" not in md
    # the same content again: unchanged, not rewritten (the date alone is no change)
    saved = (proj / "vulniproof" / "matrix.json").read_bytes()
    assert record(scan(proj, http)).matrix.startswith("unchanged")  # type: ignore[union-attr]
    assert (proj / "vulniproof" / "matrix.json").read_bytes() == saved
    # a feature branch with a new package: the file on main stays as it is
    git(proj, "switch", "-q", "-c", "feature/flask")
    (proj / "requirements.txt").write_text(REQ + "flask>=2.0\n", encoding="utf-8")
    note = record(scan(proj, http)).matrix
    assert note and note.startswith(
        "not written: branch feature/flask is not the main branch main (written on main only); branch check: "
    )  # the matrix is not committed on main in this test: "no matrix on main yet"
    assert (proj / "vulniproof" / "matrix.json").read_bytes() == saved
    # back on main with the change: written again
    git(proj, "switch", "-q", "main")
    (proj / "requirements.txt").write_text(REQ + "flask>=2.0\n", encoding="utf-8")
    note = record(scan(proj, http)).matrix
    assert note and note.startswith("written") and f"since {first_at}: 1 added" in note
    doc = json.loads((proj / "vulniproof" / "matrix.json").read_text(encoding="utf-8"))
    assert [p["package"] for p in doc["packages"]] == ["flask", "requests"]
    assert doc["changes"]["since"] == first_at
    assert doc["changes"]["items"][0] == {
        "kind": "added", "package": "flask", "where": "requirements.txt", "before": "not declared", "after": ">=2.0"
    }  # fmt: skip


@pytest.mark.skipif(not HAS_GIT, reason="git not installed")
def test_a_scan_of_part_of_the_project_does_not_write_it(http: HttpClient, tmp_path: Path) -> None:
    proj = make_repo(tmp_path / "repo", {"services/requirements.txt": REQ})
    main(["scan", str(proj / "services"), "--no-ai", "--fail-on", "none", "-q"], http=http)
    [run] = runs(proj)
    assert record(run).matrix == "not written: the scan does not cover the whole project (scan its root)"
    assert not (proj / "vulniproof" / "matrix.json").exists()


def test_the_schema_file_is_the_model() -> None:
    assert json.loads(SCHEMA.read_text(encoding="utf-8")) == matrix.MatrixDoc.model_json_schema(by_alias=True)


def test_a_written_matrix_validates_against_the_schema(http: HttpClient, tmp_path: Path) -> None:
    jsonschema = pytest.importorskip("jsonschema")
    (tmp_path / "requirements.txt").write_text(REQ, encoding="utf-8")
    scan(tmp_path, http)
    doc = json.loads((tmp_path / "vulniproof" / "matrix.json").read_text(encoding="utf-8"))
    jsonschema.validate(doc, json.loads(SCHEMA.read_text(encoding="utf-8")))


def _venv_result() -> ScanResult:
    r = ScanResult(tool_version="t", generated_at="t", root=".")
    r.targets = [TargetInfo(kind="venv", path=".venv"), TargetInfo(kind="requirements", path="requirements.txt")]
    r.components = [
        Component(name="pip", version="26.2.1", location=".venv"),
        Component(name="numpy", version="2.1.3", location=".venv"),
        Component(name="filelock", version="3.16.1", location=".venv"),
        Component(name="numpy", version="2.1.3", location="requirements.txt", line=1),
    ]
    r._graph[".venv"] = {
        "pip": {"version": "26.2.1", "requires": []},
        "numpy": {"version": "2.1.3", "requires": []},
        "filelock": {"version": "3.16.1", "requires": []},
    }
    return r


def test_pip_setuptools_wheel_are_environment_tooling() -> None:
    """Owner 2026-12-13: pip and setuptools are listed as tooling, not as installed on their own."""
    rows = {r.package: r for r in matrix.inventory(_venv_result())}
    assert rows["pip"].status == matrix.ENVIRONMENT_TOOLING and rows["pip"].installed[0].flag == "environment tooling"
    assert rows["filelock"].status == matrix.INSTALLED_NOT_DECLARED
    doc = matrix.document(
        matrix.build(_venv_result()), project="p", generated=matrix.Generated(by="t", at="t", tool_version="t",
                                                                             main_branch="main"),
    )  # fmt: skip
    assert doc.summary.environments[".venv"].model_dump() == {
        "packages": 3, "declared": 1, "pulled_in": 0, "tooling": 1, "on_its_own": 1
    }  # fmt: skip
    md = matrix.markdown(doc)
    assert "| `.venv` | filelock | 3.16.1 |" in md and "| `.venv` | pip |" not in md  # 2.1 lists filelock only


def test_advise_moves_are_kept_by_a_later_scan_while_both_packages_are_there() -> None:
    before = [matrix.Move(place=".venv", package="numpy", other="filelock", reason="advise: numpy 2.2.0 moves ...")]
    m = matrix.build(_venv_result(), before=before)
    assert m.moves == before and [g.packages for g in m.groups] == [["filelock", "numpy"]]
    gone = _venv_result()
    gone.components = [c for c in gone.components if c.name != "filelock"]
    del gone._graph[".venv"]["filelock"]
    assert matrix.build(gone, before=before).moves == []


def test_the_content_hash_ignores_who_and_when() -> None:
    m = matrix.build(_venv_result())
    a = matrix.document(m, project="p", generated=matrix.Generated(by="a", at="1", tool_version="t", main_branch="m"))
    b = matrix.document(m, project="p", generated=matrix.Generated(by="b", at="2", tool_version="t", main_branch="m"))
    assert a.content_sha256 == b.content_sha256
    m.rows[0].installed[0].version = "9.9"
    assert matrix.document(m, project="p", generated=a.generated).content_sha256 != a.content_sha256


def _doc(
    m: matrix.Matrix, at: str = "2026-12-13 10:00 UTC", before: matrix.MatrixDoc | None = None
) -> matrix.MatrixDoc:
    gen = matrix.Generated(by="t", at=at, tool_version="t", main_branch="main", commit="abcdef1234")
    return matrix.document(m, project="p", generated=gen, changes=matrix.changes(before, m))


def test_the_first_matrix_has_nothing_to_compare_with() -> None:
    doc = _doc(matrix.build(_venv_result()))
    assert doc.changes == matrix.Changes(since=None)
    assert "This is the first matrix of the project: nothing to compare with." in matrix.markdown(doc)


def test_a_pin_change_and_an_outside_install_are_listed(tmp_path: Path) -> None:
    """VP-104 / BR-11: change a pin, scan again: the change list names it, dated, next to the other changes."""
    old = _doc(matrix.build(_venv_result()))
    r = _venv_result()
    r.components = [c for c in r.components if c.name != "filelock"]  # removed from the environment
    del r._graph[".venv"]["filelock"]
    r.components = [c.model_copy(update={"version": "2.2.0"}) if c.name == "numpy" else c for c in r.components]
    # the pin and the environment both move
    r.components.append(Component(name="six", version="1.17.0", location=".venv"))  # installed from outside
    r._graph[".venv"]["numpy"]["version"] = "2.2.0"
    r._graph[".venv"]["six"] = {"version": "1.17.0", "requires": []}
    new = _doc(matrix.build(r), at="2026-12-14 09:00 UTC", before=old)
    got = [(c.kind, c.package, c.where, c.before, c.after) for c in new.changes.items]  # type: ignore[union-attr]
    assert got == [
        ("removed", "filelock", ".venv", "3.16.1", "not installed"),
        ("version changed", "numpy", ".venv", "2.1.3", "2.2.0"),
        ("version changed", "numpy", "requirements.txt", "==2.1.3", "==2.2.0"),
        ("newly on its own", "six", ".venv", "not installed", "1.17.0"),
    ]
    assert new.changes.since == "2026-12-13 10:00 UTC" and new.changes.since_commit == "abcdef1234"  # type: ignore[union-attr]
    assert matrix.change_counts(new.changes) == "1 removed, 2 version changed, 1 newly on its own"  # type: ignore[arg-type]
    md = matrix.markdown(new)
    assert "Since the matrix of 2026-12-13 10:00 UTC (`abcdef1`): 1 removed, 2 version changed" in md
    assert "| version changed | numpy | `requirements.txt` | ==2.1.3 | ==2.2.0 |" in md
    assert md.index("## Changes since the last matrix") < md.index("## 1. Summary")
    # kept in matrix.json, read back the same; the change list is not part of the content hash
    matrix.write(str(tmp_path), new)
    assert matrix.read(str(tmp_path)) == new
    assert new.content_sha256 == matrix.content_hash(matrix.build(r))


def test_flag_tie_and_group_changes_are_listed() -> None:
    old = _doc(matrix.build(_venv_result()))
    r = _venv_result()
    r._graph[".venv"]["numpy"]["requires"] = ["filelock==3.16.1"]  # numpy now needs filelock exactly
    moved = matrix.build(r)
    got = {(c.kind, c.package) for c in matrix.changes(old, moved).items}
    assert ("flag changed", "filelock") in got  # on its own -> pulled in
    assert ("tie added", "numpy -> filelock") in got
    assert ("group added", "tied-filelock") in got
    r._graph[".venv"]["filelock"]["version"] = "3.17.0"
    r.components = [c.model_copy(update={"version": "3.17.0"}) if c.name == "filelock" else c for c in r.components]
    broken = _doc(matrix.build(r), before=_doc(moved))
    kinds = [c.kind for c in broken.changes.items]  # type: ignore[union-attr]
    assert "tie no longer holds" in kinds and "version changed" in kinds
