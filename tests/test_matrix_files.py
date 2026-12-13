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
    assert note == "not written: branch feature/flask is not the main branch main (written on main only)"
    assert (proj / "vulniproof" / "matrix.json").read_bytes() == saved
    # back on main with the change: written again
    git(proj, "switch", "-q", "main")
    (proj / "requirements.txt").write_text(REQ + "flask>=2.0\n", encoding="utf-8")
    assert record(scan(proj, http)).matrix.startswith("written")  # type: ignore[union-attr]
    doc = json.loads((proj / "vulniproof" / "matrix.json").read_text(encoding="utf-8"))
    assert [p["package"] for p in doc["packages"]] == ["flask", "requests"]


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
