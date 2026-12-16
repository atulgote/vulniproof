"""The vulnerability register (VP-108; BRD BR-21; architecture AD-28): every id found on main, one status at a
time (open / being fixed / accepted risk / fixed), with the runs that prove each change; written with the matrix,
on main only, rewritten only when an entry changes."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from test_store import HAS_GIT, REQ, git, make_repo, record, runs, saving  # noqa: F401 - the fixture

from vulniproof import register
from vulniproof.cli import main
from vulniproof.http import HttpClient
from vulniproof.model import Finding, ScanResult, Severity

SCHEMA = Path(__file__).parents[1] / "src" / "vulniproof" / "schemas" / "register-v1.schema.json"
AT = "2026-12-14 12:00 UTC"


def _f(id_: str = "CVE-2026-0001", package: str = "numpy", version: str = "2.1.3", **kw: object) -> Finding:
    return Finding(id=id_, package=package, version=version, locations=kw.pop("locations", [".venv"]), **kw)


def _result(*findings: Finding) -> ScanResult:
    return ScanResult(tool_version="t", generated_at="", root=".", findings=list(findings))


def _doc(entries: list[register.Entry]) -> register.RegisterDoc:
    u = register.Updated(by="Test", at=AT, run="r1", branch="main", commit="c1", tool_version="t")
    return register.RegisterDoc(project="p", updated=u, summary=register.summary(entries), entries=entries)


def _run(before: register.RegisterDoc | None, *findings: Finding, run: str = "r2", dirty: bool = False,
         seen: dict[str, str] | None = None) -> tuple[list[register.Entry], register.Outcome]:  # fmt: skip
    return register.update(before, _result(*findings), at=AT, run=run, commit="c2", dirty=dirty, last_seen=seen)


def test_a_new_id_is_open_with_where_and_the_run_that_found_it() -> None:
    entries, out = _run(
        None,
        _f(severity=Severity.HIGH, fixed_versions=["2.2.0"], aliases=["GHSA-aaaa"]),
        _f(locations=["requirements.txt"]),
        _f("CVE-2026-0002", "pillow", "9.0", severity=Severity.CRITICAL, kev=True),
    )
    assert out.opened == ["CVE-2026-0001", "CVE-2026-0002"]
    assert [e.id for e in entries] == ["CVE-2026-0002", "CVE-2026-0001"]  # KEV first, then severity
    e = entries[1]
    assert (e.status, e.severity, e.aliases, e.fixed_by) == ("open", "HIGH", ["GHSA-aaaa"], ["2.2.0"])
    assert [(p.package, p.version, p.place) for p in e.open_in] == [
        ("numpy", "2.1.3", ".venv"), ("numpy", "2.1.3", "requirements.txt")
    ]  # fmt: skip
    assert [(h.status, h.run, h.commit) for h in e.history] == [("open", "r2", "c2")]


def test_gone_from_a_clean_run_on_main_is_fixed_with_the_runs_before_and_after() -> None:
    first, _ = _run(None, _f(), _f("CVE-2026-0002"), run="r1")
    entries, out = _run(_doc(first), _f("CVE-2026-0002"), run="r3", seen={"CVE-2026-0001": "r2"})
    assert out.fixed == ["CVE-2026-0001"] and not out.opened
    fixed = next(e for e in entries if e.id == "CVE-2026-0001")
    assert (fixed.status, fixed.open_in) == ("fixed", [])
    last = fixed.history[-1]
    assert (last.status, last.run, last.before_run, last.commit) == ("fixed", "r3", "r2", "c2")
    assert entries[-1].id == "CVE-2026-0001"  # fixed ones last
    # fixed stays fixed: no new event on the next run
    again, out = _run(_doc(entries), _f("CVE-2026-0002"), run="r4")
    assert not out.fixed and len(next(e for e in again if e.id == "CVE-2026-0001").history) == 2


def test_a_run_with_uncommitted_changes_never_marks_an_id_fixed() -> None:
    first, _ = _run(None, _f(), run="r1")
    entries, out = _run(_doc(first), dirty=True)
    assert out.not_confirmed == ["CVE-2026-0001"] and not out.fixed
    assert entries[0].status == "open" and register.same(_doc(first), entries)


def test_an_exception_everywhere_is_accepted_risk_and_an_expired_one_is_open_again() -> None:
    exc = "Ann: not reachable (until 2027-01-31)"
    first, out = _run(None, _f(policy="excepted", exception=exc))
    assert first[0].status == "accepted risk" and first[0].accepted == exc and out.opened == ["CVE-2026-0001"]
    # excepted in one place only: still open
    part, _ = _run(_doc(first), _f(policy="excepted", exception=exc), _f(locations=["requirements.txt"]))
    assert part[0].status == "open" and part[0].accepted is None
    expired, _ = _run(_doc(first), _f(policy="exception-expired", exception=exc))
    assert expired[0].status == "open"
    assert expired[0].history[-1].note == f"acceptance expired: {exc}"


def test_found_again_after_a_fix_is_reopened() -> None:
    first, _ = _run(None, _f(), run="r1")
    fixed, _ = _run(_doc(first), run="r2")
    again, out = _run(_doc(fixed), _f(version="2.0.0"), run="r3")
    assert out.reopened == ["CVE-2026-0001"]
    assert [h.status for h in again[0].history] == ["open", "fixed", "open"]
    assert again[0].history[-1].note == "found again after it was fixed"


def test_the_same_id_under_another_name_stays_one_entry() -> None:
    first, _ = _run(None, _f("GHSA-xxxx-yyyy-zzzz"), run="r1")
    entries, out = _run(_doc(first), _f("CVE-2026-0009", aliases=["GHSA-xxxx-yyyy-zzzz"]))
    assert [e.id for e in entries] == ["GHSA-xxxx-yyyy-zzzz"] and entries[0].aliases == ["CVE-2026-0009"]
    assert not out.opened and not out.fixed


def test_a_fix_record_makes_it_being_fixed_and_is_kept_once_fixed() -> None:
    first, _ = _run(None, _f(), run="r1")
    first[0].fix = register.FixRecord(vr="VR-001", branch="fix/vuln-VR-001-numpy")
    working, _ = _run(_doc(first), _f(), run="r2")
    assert working[0].status == "being fixed"
    done, _ = _run(_doc(working), run="r3")
    assert done[0].status == "fixed" and done[0].fix is not None and done[0].fix.vr == "VR-001"


def test_the_same_findings_again_are_no_change() -> None:
    first, _ = _run(None, _f(), run="r1")
    entries, _ = _run(_doc(first), _f(), run="r9")
    assert register.same(_doc(first), entries)
    assert not register.same(None, entries)


def test_last_seen_takes_the_newest_run_on_main_that_found_it(tmp_path: Path) -> None:
    def put(name: str, branch: str, ids: list[str]) -> None:
        (tmp_path / name).mkdir()
        rec = {"git": {"branch": branch}, "findings": [{"id": i, "aliases": ["GHSA-" + i]} for i in ids]}
        (tmp_path / name / "run.json").write_text(json.dumps(rec), encoding="utf-8")

    put("20261201T0000Z_scan_main_a", "main", ["A", "B"])
    put("20261202T0000Z_scan_main_b", "main", ["A"])
    put("20261203T0000Z_scan_feature_c", "feature/x", ["A", "B"])
    put("20261204T0000Z_scan_main_d", "main", [])
    (tmp_path / "broken").mkdir()
    got = register.last_seen(str(tmp_path), "main", {"A", "B", "GHSA-C"}, skip="20261204T0000Z_scan_main_d")
    assert got == {"A": "20261202T0000Z_scan_main_b", "B": "20261201T0000Z_scan_main_a"}


def test_markdown_has_one_section_per_status() -> None:
    first, _ = _run(None, _f(), _f("CVE-2026-0002", "pillow", "9.0"), _f("CVE-2026-0003", policy="excepted",
                    exception="Ann: | reason (until 2027-01-31)"), run="r1")  # fmt: skip
    entries, _ = _run(_doc(first), _f(), _f("CVE-2026-0003", policy="excepted", exception="Ann: x (until 2027-01-31)"),
                      seen={"CVE-2026-0002": "r1"})  # fmt: skip
    md = register.markdown(_doc(entries))
    assert md.startswith("# Vulnerability register: p")
    assert "| Status | 1 open, 0 being fixed, 1 accepted risk, 1 fixed |" in md
    for head in ("## 1. Open", "## 2. Being fixed", "## 3. Accepted risk", "## 4. Fixed"):
        assert head in md
    assert "| CVE-2026-0002 | UNKNOWN | pillow | 2026-12-14 | `r1` | `r2` (`c2`) |" in md
    assert "Nothing being fixed." in md and "Ann: x (until 2027-01-31)" in md


def test_the_schema_file_is_the_model() -> None:
    shipped = json.loads(SCHEMA.read_text(encoding="utf-8"))
    assert shipped == register.RegisterDoc.model_json_schema(by_alias=True)


# ---------------------------------------------------------------- through the command line, in a git repository


def scan(proj: Path, http: HttpClient, *paths: str) -> Path:
    before = set(runs(proj)) if (proj / "vulniproof" / "runs").is_dir() else set()
    main(["scan", *(paths or [str(proj)]), "--no-ai", "--fail-on", "none", "-q"], http=http)
    [new] = set(runs(proj)) - before
    return new


@pytest.mark.usefixtures("saving")
@pytest.mark.skipif(not HAS_GIT, reason="git not installed")
def test_open_on_main_then_fixed_by_a_clean_run_with_the_evidence(http: HttpClient, tmp_path: Path) -> None:
    proj = make_repo(tmp_path / "repo", {"requirements.txt": REQ, "app/requirements.txt": "\n"})
    first = scan(proj, http)
    note = record(first).register_
    assert note and note.startswith("written (") and "new" in note
    path = proj / "vulniproof" / "register.json"
    doc = register.RegisterDoc.model_validate_json(path.read_text(encoding="utf-8"))
    assert doc.updated.run == first.name and doc.updated.branch == "main" and doc.entries
    assert {e.status for e in doc.entries} == {"open"} and all(e.packages == ["requests"] for e in doc.entries)
    jsonschema = pytest.importorskip("jsonschema")
    jsonschema.validate(json.loads(path.read_text(encoding="utf-8")), json.loads(SCHEMA.read_text(encoding="utf-8")))
    md = (proj / "vulniproof" / "register.md").read_text(encoding="utf-8")
    assert md.startswith("# Vulnerability register: repo") and "requests 2.19.0 in `requirements.txt`" in md
    saved = path.read_bytes()
    # the same again: unchanged, not rewritten
    second = scan(proj, http)
    assert (record(second).register_ or "").startswith("unchanged (") and path.read_bytes() == saved
    # a scan of part of the project, a feature branch: never written
    assert record(scan(proj, http, str(proj / "app"))).register_ == (
        "not written: the scan does not cover the whole project (scan its root)"
    )
    git(proj, "switch", "-q", "-c", "feature/fix")
    (proj / "requirements.txt").write_text("\n", encoding="utf-8")
    git(proj, "commit", "-qam", "drop requests")
    assert (record(scan(proj, http)).register_ or "").startswith("not written: branch feature/fix is not the main")
    assert path.read_bytes() == saved
    # merged into main, but scanned with uncommitted changes: not evidence, nothing marked fixed
    git(proj, "switch", "-q", "main")
    git(proj, "merge", "-q", "feature/fix")
    (proj / "notes.txt").write_text("x", encoding="utf-8")
    dirty = record(scan(proj, http)).register_ or ""
    assert "not marked fixed (uncommitted changes: not evidence)" in dirty and path.read_bytes() == saved
    (proj / "notes.txt").unlink()
    # a clean run on main: fixed, the last run that found it before, this run after
    after = scan(proj, http)
    assert "fixed" in (record(after).register_ or "")
    doc = register.RegisterDoc.model_validate_json(path.read_text(encoding="utf-8"))
    assert {e.status for e in doc.entries} == {"fixed"}
    ev = doc.entries[0].history[-1]
    assert (ev.run, ev.before_run, ev.commit) == (after.name, second.name, git(proj, "rev-parse", "HEAD"))
