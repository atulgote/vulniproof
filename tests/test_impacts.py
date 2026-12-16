"""Impact per open vulnerability (VP-107; BRD BR-13): for every vulnerable package in every place, the matrix
lays down its ids, the group it moves with, the safe target, what moves with it, the proof, and what the fix
touches, before any fix starts."""

from __future__ import annotations

from test_install_matrix import _result

from vulniproof import matrix
from vulniproof.model import Advice, AlsoMove, Finding, ScanResult, Severity

PAIRS = {".venv": ["requirements.txt"]}


def _vulnerable(next_fix: str | None = "2.2.0", advice: Advice | None = None) -> ScanResult:
    r = _result()
    r.findings = [
        Finding(id="CVE-2026-0001", package="numpy", version="2.1.3", severity=Severity.HIGH, next_fix=next_fix,
                locations=[".venv"]),
        Finding(id="CVE-2026-0002", package="numpy", version="2.1.3", severity=Severity.CRITICAL, kev=True,
                next_fix="2.1.4", locations=[".venv"]),
    ]  # fmt: skip
    if advice:
        r.advice = [advice]
    return r


def _advice(recommended: str = "2.1.4", proof: str = "yes") -> Advice:
    move = AlsoMove(package="filelock", version="3.16.1", to="3.17.0", reason="r")
    return Advice(location=".venv", package="numpy", version="2.1.3", status="RECOMMENDED", recommended=recommended,
                  proof=proof, also_move=[move])  # fmt: skip


def test_osv_target_that_leaves_a_tie_is_named() -> None:
    [imp] = matrix.build(_vulnerable(), PAIRS).impacts
    assert (imp.package, imp.version, imp.place) == ("numpy", "2.1.3", ".venv")
    assert imp.ids == ["CVE-2026-0001", "CVE-2026-0002"] and imp.severity == "CRITICAL" and imp.kev
    assert (imp.target, imp.target_from, imp.proof) == ("2.2.0", "osv", "not run")  # fixes both ids
    assert imp.impact == [
        "tie: scipy 1.11.0 (installed) needs numpy `<2.2,>=1.21`",
        "pin: requirements.txt pins numpy==2.1.3",
    ]
    assert imp.readiness == "breaks a tie: move the other package too"


def test_advise_target_with_proof_is_ready() -> None:
    [imp] = matrix.build(_vulnerable(advice=_advice()), PAIRS).impacts
    assert (imp.target, imp.target_from, imp.advice_status, imp.proof) == ("2.1.4", "advise", "RECOMMENDED", "yes")
    assert [(x.package, x.to) for x in imp.moves] == [("filelock", "3.17.0")]
    assert imp.impact == ["pin: requirements.txt pins numpy==2.1.3"]  # 2.1.4 stays inside scipy's range
    assert imp.readiness == "ready: pip proved the set installs"


def test_a_scan_keeps_the_last_advise_result_while_the_version_is_the_same() -> None:
    before = matrix.build(_vulnerable(advice=_advice()), PAIRS).impacts
    [kept] = matrix.build(_vulnerable(), PAIRS, impacts_before=before).impacts
    assert (kept.target, kept.target_from, kept.proof) == ("2.1.4", "advise", "yes")
    moved = _vulnerable()
    moved.findings = [f.model_copy(update={"version": "2.1.2"}) for f in moved.findings]
    [fresh] = matrix.build(moved, PAIRS, impacts_before=before).impacts
    assert fresh.target_from == "osv"  # another version: the old advice does not count


def test_no_fix_for_one_id_means_no_target() -> None:
    [imp] = matrix.build(_vulnerable(next_fix=None), PAIRS).impacts
    assert (imp.target, imp.target_from, imp.readiness, imp.impact) == (None, "none", "no fix known", [])


def test_ids_added_and_closed_are_in_the_change_list_and_the_markdown() -> None:
    gen = matrix.Generated(by="t", at="2026-12-14 09:00 UTC", tool_version="t", main_branch="main")
    old = matrix.document(matrix.build(_vulnerable(), PAIRS), project="p", generated=gen)
    r = _vulnerable()
    r.findings = [r.findings[0], r.findings[0].model_copy(update={"id": "CVE-2026-0003"})]
    new = matrix.build(r, PAIRS)
    got = [(c.kind, c.package, c.where, c.before, c.after) for c in matrix.changes(old, new).items]
    assert ("vulnerability added", "numpy", ".venv", "", "CVE-2026-0003") in got
    assert ("vulnerability closed", "numpy", ".venv", "CVE-2026-0002", "") in got
    md = matrix.markdown(old)
    assert "## 5. Open vulnerabilities: what a fix moves" in md and "## 6. Everything else" in md
    assert "| numpy 2.1.3 | `.venv` | CVE-2026-0001, CVE-2026-0002 | CRITICAL | yes |" in md
    assert "Open vulnerability ids: 2, in 1 package / place pair(s) (section 5)." in md


def test_a_proof_pip_could_not_decide_says_so() -> None:
    advice = _advice(proof="not known").model_copy(update={"proof_note": "pip found no wheel for x"})
    [imp] = matrix.build(_vulnerable(advice=advice), PAIRS).impacts
    assert imp.readiness == "not proved: pip could not decide (see the proof note)"
    assert imp.proof_note == "pip found no wheel for x"


def test_a_blocked_advice_is_kept_by_a_later_scan() -> None:
    blocked = _advice().model_copy(update={"status": "BLOCKED", "recommended": None, "also_move": []})
    before = matrix.build(_vulnerable(advice=blocked), PAIRS).impacts
    assert (before[0].target, before[0].target_from, before[0].readiness) == (None, "advise", "blocked: see advise")
    assert matrix.build(_vulnerable(), PAIRS, impacts_before=before).impacts == before  # a scan: the same content


def test_a_new_advise_result_is_an_impact_change() -> None:
    gen = matrix.Generated(by="t", at="t", tool_version="t", main_branch="main")
    old = matrix.document(matrix.build(_vulnerable(), PAIRS), project="p", generated=gen)
    items = matrix.changes(old, matrix.build(_vulnerable(advice=_advice()), PAIRS)).items
    assert [x.kind for x in items] == ["group added", "impact changed"]  # advise's also-move pair makes a group
    c = items[1]
    assert (c.kind, c.package, c.where) == ("impact changed", "numpy", ".venv")
    assert c.before == "target 2.2.0 (osv), breaks a tie: move the other package too"
    assert c.after == "target 2.1.4 (advise), ready: pip proved the set installs"
