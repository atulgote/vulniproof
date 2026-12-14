"""Fix records and fix branches, first part (VP-109; BRD BR-42; architecture AD-29; plan D6): `fix plan` groups
the open vulnerabilities of the matrix into VR-### records (one per set of packages that move together, in order,
numbers kept), written on main only; `fix start VR-###` creates the branch and the folder, commits nothing."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from test_store import HAS_GIT, REQ, git, make_repo, runs, saving  # noqa: F401 - the fixture

from vulniproof import fix, register
from vulniproof import matrix as m
from vulniproof.cli import main
from vulniproof.http import HttpClient
from vulniproof.model import AlsoMove

READY = "not proved: run vulniproof advise"


def _imp(package: str, place: str, ids: list[str], severity: str = "HIGH", kev: bool = False,
         moves: list[AlsoMove] | None = None) -> m.Impact:  # fmt: skip
    return m.Impact(package=package, version="1.0", place=place, ids=ids, severity=severity, kev=kev,
                    target="2.0", target_from="osv", moves=moves or [], readiness=READY)  # fmt: skip


def _matrix(impacts: list[m.Impact], groups: list[m.Group] | None = None, ties: list[m.Tie] | None = None,
            sha: str = "abc") -> m.MatrixDoc:  # fmt: skip
    g = m.Generated(by="Test", at="2026-12-14 12:00 UTC", tool_version="t", main_branch="main")
    s = m.Summary(environments={}, requirement_files={}, ties=0, ties_not_holding=0, groups=0, version_differs=0)
    return m.MatrixDoc(rows=[], ties=ties or [], groups=groups or [], pairs={}, impacts=impacts, project="p",
                       generated=g, content_sha256=sha, summary=s)  # fmt: skip


def _plan(
    doc: m.MatrixDoc, tmp: Path, old: fix.Plan | None = None, reg: register.RegisterDoc | None = None
) -> fix.Plan:
    return fix.make_plan(doc, reg, old, str(tmp), project="p", by="Test", tool_version="t", branch="main", commit="c")


GROUP = m.Group(name="numpy-scipy", packages=["numpy", "scipy"], places=[".venv"], reasons=["tight tie"])
TIE = m.Tie(package="scipy", version="1.0", requires="numpy", limit="<2", where=".venv", source="installed",
            holds=True, tight=True)  # fmt: skip


def test_packages_that_move_together_are_one_fix_record_in_order(tmp_path: Path) -> None:
    doc = _matrix(
        [
            _imp("scipy", ".venv", ["CVE-B"], "CRITICAL"),
            _imp("numpy", ".venv", ["CVE-A"]),
            _imp("numpy", "requirements.txt", ["CVE-A"]),
            _imp("pillow", "requirements.txt", ["CVE-C"], kev=True),
        ],
        [GROUP],
        [TIE],
    )
    plan = _plan(doc, tmp_path)
    assert [(r.vr, r.packages, r.ids) for r in plan.fixes] == [
        ("VR-001", ["pillow"], ["CVE-C"]),  # KEV first
        ("VR-002", ["numpy", "scipy"], ["CVE-A", "CVE-B"]),  # numpy first: scipy needs it
    ]
    two = plan.fixes[1]
    assert two.branch == "fix/vuln-VR-002-numpy-scipy" and two.severity == "CRITICAL"
    assert [(x.package, x.place) for x in two.parts] == [
        ("numpy", ".venv"), ("numpy", "requirements.txt"), ("scipy", ".venv")
    ]  # fmt: skip
    assert any("matrix group numpy-scipy" in w for w in two.why_together)
    assert any("the same package moves everywhere" in w for w in two.why_together)
    md = fix.plan_markdown(plan)
    assert md.startswith("# Fix plan: p") and "## VR-002: numpy, scipy" in md and "`fix/vuln-VR-001-pillow`" in md


def test_a_group_in_another_place_does_not_join_and_an_also_move_pair_does() -> None:
    doc = _matrix([_imp("numpy", "other/.venv", ["CVE-A"]), _imp("scipy", "other/.venv", ["CVE-B"])], [GROUP])
    assert len(fix.make_plan(doc, None, None, "", project="p", by="T", tool_version="t", branch=None,
                             commit=None).fixes) == 2  # fmt: skip
    move = AlsoMove(package="scipy", version="1.0", to="1.1", reason="r")
    doc = _matrix([_imp("numpy", ".venv", ["CVE-A"], moves=[move]), _imp("scipy", ".venv", ["CVE-B"])])
    [one] = fix.make_plan(doc, None, None, "", project="p", by="T", tool_version="t", branch=None, commit=None).fixes
    assert one.packages == ["numpy", "scipy"] and one.parts[0].moves == ["scipy 1.0 -> 1.1"]


def test_numbers_stay_with_their_packages_and_new_ones_follow_the_highest_used(tmp_path: Path) -> None:
    first = _plan(_matrix([_imp("numpy", ".venv", ["CVE-A"])]), tmp_path)
    assert [r.vr for r in first.fixes] == ["VR-001"]
    (tmp_path / "VR-007").mkdir()  # a record folder from an earlier plan
    again = _plan(_matrix([_imp("pillow", ".venv", ["CVE-C"], kev=True), _imp("numpy", ".venv", ["CVE-A"])]),
                  tmp_path, old=first)  # fmt: skip
    assert [(r.vr, r.packages) for r in again.fixes] == [("VR-008", ["pillow"]), ("VR-001", ["numpy"])]


def test_accepted_risk_is_not_planned_and_the_same_plan_is_no_change(tmp_path: Path) -> None:
    entry = register.Entry(id="CVE-C", packages=["pillow"], severity="HIGH", status="accepted risk",
                           history=[register.Event(status="accepted risk", at="x")])  # fmt: skip
    u = register.Updated(by="T", at="x", tool_version="t")
    reg = register.RegisterDoc(project="p", updated=u, summary=register.summary([entry]), entries=[entry])
    doc = _matrix([_imp("pillow", ".venv", ["CVE-C"]), _imp("numpy", ".venv", ["CVE-A"])])
    plan = _plan(doc, tmp_path, reg=reg)
    assert [r.packages for r in plan.fixes] == [["numpy"]]
    assert plan.left_out == ["pillow 1.0 in .venv: CVE-C accepted risk"]
    assert fix.same_plan(plan, _plan(doc, tmp_path, old=plan, reg=reg))
    assert not fix.same_plan(plan, _plan(_matrix(doc.impacts, sha="other"), tmp_path, old=plan, reg=reg))


def test_the_schema_files_are_the_models() -> None:
    schemas = Path(__file__).parents[1] / "src" / "vulniproof" / "schemas"
    for name, model in (("fix-plan-v1", fix.Plan), ("fix-v1", fix.Started)):
        shipped = json.loads((schemas / f"{name}.schema.json").read_text(encoding="utf-8"))
        assert shipped == model.model_json_schema(by_alias=True)


# ---------------------------------------------------------------- through the command line, in a git repository


@pytest.mark.usefixtures("saving")
@pytest.mark.skipif(not HAS_GIT, reason="git not installed")
def test_plan_on_main_start_makes_the_branch_and_the_register_says_being_fixed(
    http: HttpClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    proj = make_repo(tmp_path / "repo", {"requirements.txt": REQ})
    monkeypatch.chdir(proj)
    assert main(["fix", "plan"]) == 2 and "no vulniproof/matrix.json" in capsys.readouterr().err
    main(["scan", ".", "--no-ai", "--fail-on", "none", "-q"], http=http)
    assert main(["fix", "plan"]) == 0
    out = capsys.readouterr().out
    assert "VR-001" in out and "plan written (1 fix record(s))" in out
    plan = fix.read_plan(str(proj / "vulniproof" / "fixes" / "plan.json"))
    assert plan is not None and [r.packages for r in plan.fixes] == [["requests"]]
    [record] = plan.fixes
    assert record.branch == "fix/vuln-VR-001-requests" and record.ids
    assert main(["fix", "plan"]) == 0 and "plan unchanged" in capsys.readouterr().out
    # start needs the plan committed on main, a clean tree, and main itself
    assert main(["fix", "start", "VR-001"]) == 2
    assert "uncommitted changes" in capsys.readouterr().err
    git(proj, "add", "-A")
    git(proj, "commit", "-qm", "matrix, register, plan")
    assert main(["fix", "start", "VR-9"]) == 2 and "give a fix record id as VR-###" in capsys.readouterr().err
    assert main(["fix", "start", "VR-002"]) == 2 and "VR-002 is not in the committed plan" in capsys.readouterr().err
    head = git(proj, "rev-parse", "HEAD")
    assert main(["fix", "start", "VR-001"]) == 0
    assert "on the new branch fix/vuln-VR-001-requests" in capsys.readouterr().out
    assert git(proj, "rev-parse", "--abbrev-ref", "HEAD") == "fix/vuln-VR-001-requests"
    assert git(proj, "rev-parse", "HEAD") == head  # nothing committed
    assert git(proj, "status", "--porcelain") == "?? vulniproof/fixes/VR-001/"
    started = json.loads((proj / "vulniproof" / "fixes" / "VR-001" / "fix.json").read_text(encoding="utf-8"))
    assert started["schema"] == "vulniproof-fix/v1" and started["base_commit"] == head
    assert started["record"]["vr"] == "VR-001" and started["stage"] == "started"
    assert (
        (proj / "vulniproof" / "fixes" / "VR-001" / "dependencies.md")
        .read_text(encoding="utf-8")
        .startswith("# VR-001: dependency record")
    )
    assert main(["fix", "plan"]) == 2 and "the plan is made on the main branch" in capsys.readouterr().err
    assert main(["fix", "start", "VR-001"]) == 2 and "start a fix from the main branch" in capsys.readouterr().err
    # back on main: the register shows the ids as being fixed while the branch exists
    git(proj, "switch", "-q", "main")
    main(["scan", ".", "--no-ai", "--fail-on", "none", "-q"], http=http)
    reg = register.read(str(proj / "vulniproof"))
    assert reg is not None and {e.status for e in reg.entries} == {"being fixed"}
    assert "now being fixed" in (sorted(runs(proj))[-1] / "run.json").read_text(encoding="utf-8")
    assert reg.entries[0].fix == register.FixRecord(vr="VR-001", branch="fix/vuln-VR-001-requests")
    git(proj, "stash", "-q", "-u")  # the scan's own files: keep the tree clean for the next start
    assert main(["fix", "start", "VR-001"]) == 2 and "VR-001 is already started" in capsys.readouterr().err
    # the branch is gone (abandoned): open again
    git(proj, "branch", "-q", "-D", "fix/vuln-VR-001-requests")
    git(proj, "stash", "pop", "-q")
    main(["scan", ".", "--no-ai", "--fail-on", "none", "-q"], http=http)
    reg = register.read(str(proj / "vulniproof"))
    assert reg is not None and {e.status for e in reg.entries} == {"open"} and reg.entries[0].fix is None
