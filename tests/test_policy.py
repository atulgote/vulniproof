"""Policy: deadlines, clock start, exceptions and the gate (owner decisions 2026-12-08)."""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

import pytest

from vulniproof import decisions as records
from vulniproof.cli import main
from vulniproof.config import Config, ConfigError, load
from vulniproof.http import HttpClient
from vulniproof.model import Decision, Finding, PolicyResult, ScanResult, Severity
from vulniproof.policy import apply

TODAY = dt.date(2026, 12, 8)


def finding(**kw: object) -> Finding:
    base: dict[str, object] = {"id": "CVE-2026-0001", "package": "pkg", "version": "1.0", "severity": Severity.HIGH}
    base.update(kw)
    return Finding.model_validate(base)


def gate(
    *found: Finding, cfg: Config | None = None, fail_on: str = "deadline", decisions: list[Decision] | None = None
) -> tuple[list[Finding], bool, PolicyResult]:
    res = ScanResult(tool_version="0", generated_at="t", root="r", findings=list(found))
    pol = apply(res, cfg or Config(), fail_on=fail_on, decisions=decisions, today=TODAY)
    return res.findings, pol.breaks, pol


@pytest.mark.parametrize(
    ("severity", "published", "deadline", "status"),
    [
        (Severity.CRITICAL, "2026-11-30", "2026-12-15", "due"),
        (Severity.HIGH, "2026-11-01", "2026-12-01", "overdue"),
        (Severity.HIGH, "2026-11-08", "2026-12-08", "due"),  # the deadline day itself is still on time
        (Severity.MEDIUM, "2026-10-01", "2026-12-30", "due"),
        (Severity.LOW, "2020-01-01", None, "no-deadline"),
        (Severity.UNKNOWN, "2020-01-01", None, "no-deadline"),
    ],
)
def test_default_deadlines_cisa_basis(severity: Severity, published: str, deadline: str | None, status: str) -> None:
    (f,), breaks, _ = gate(finding(severity=severity, published=published))
    assert (f.deadline, f.policy, f.clock_source) == (deadline, status, "published")
    assert breaks is (status == "overdue")


def test_kev_counts_from_the_date_cisa_added_it() -> None:
    (f,), breaks, _ = gate(
        finding(severity=Severity.LOW, published="2024-01-01", kev=True, kev_date_added="2026-12-01")
    )
    assert f.deadline == "2026-12-15" and f.policy == "due" and not breaks
    (g,), _, _ = gate(
        finding(severity=Severity.CRITICAL, published="2026-12-01", kev=True, kev_date_added="2026-12-02")
    )
    assert g.deadline == "2026-12-16"  # critical 15 days is earlier than KEV 14 days from 12-02


def test_record_starts_the_clock_and_survives_a_version_change() -> None:
    rec = Decision(
        kind="installed_with_known_findings", package="pkg", version="0.9", id="CVE-2026-0001", date="2026-12-01"
    )
    (f,), breaks, _ = gate(finding(published="2018-01-01"), decisions=[rec])
    assert (f.clock_start, f.clock_source, f.deadline, f.policy) == ("2026-12-01", "record", "2026-12-31", "due")
    assert not breaks


def test_record_matches_an_alias() -> None:
    rec = Decision(kind="first_seen", package="pkg", version="1.0", id="GHSA-aaaa-bbbb-cccc", date="2026-12-01")
    (f,), _, _ = gate(finding(published="2018-01-01", aliases=["GHSA-aaaa-bbbb-cccc"]), decisions=[rec])
    assert f.clock_source == "record"


def test_malicious_is_due_now_and_cannot_be_excepted() -> None:
    cfg = Config.model_validate(
        {"exceptions": [{"id": "MAL-2023-1", "owner": "me", "reason": "test", "expires": "2099-01-01"}]}
    )
    found, breaks, pol = gate(finding(id="MAL-2023-1", malicious=True, severity=Severity.CRITICAL), cfg=cfg)
    assert found[0].policy == "remove-now" and breaks
    assert "malicious" in pol.notes[0]


def test_exception_active_expired_and_unused() -> None:
    cfg = Config.model_validate(
        {
            "exceptions": [
                {
                    "id": "GHSA-x",
                    "package": "Pkg_A",
                    "owner": "lead",
                    "reason": "not reachable",
                    "expires": "2027-01-01",
                },
                {"id": "CVE-2026-0002", "owner": "lead", "reason": "old", "expires": "2026-12-07"},
                {"id": "CVE-2000-0000", "owner": "lead", "reason": "gone", "expires": "2027-01-01"},
            ]
        }
    )
    a = finding(package="pkg-a", published="2018-01-01", aliases=["GHSA-x"])
    b = finding(id="CVE-2026-0002", published="2026-12-07")
    _, breaks, pol = gate(a, b, cfg=cfg)
    assert a.policy == "excepted" and a.exception and "lead" in a.exception
    assert b.policy == "exception-expired" and breaks
    assert pol.reasons == ["pkg 1.0 CVE-2026-0002: exception expired (lead: old (until 2026-12-07))"]
    assert any("CVE-2000-0000" in n for n in pol.notes)


def test_exception_for_another_package_does_not_match() -> None:
    cfg = Config.model_validate(
        {
            "exceptions": [
                {"id": "CVE-2026-0001", "package": "other", "owner": "o", "reason": "r", "expires": "2099-01-01"}
            ]
        }
    )
    (f,), breaks, _ = gate(finding(published="2018-01-01"), cfg=cfg)
    assert f.policy == "overdue" and breaks


@pytest.mark.parametrize(
    ("fail_on", "breaks"),
    [("none", False), ("deadline", False), ("medium", True), ("high", False), ("kev", False), ("any", True)],
)
def test_fail_on_modes(fail_on: str, breaks: bool) -> None:
    assert gate(finding(severity=Severity.MEDIUM, published="2026-12-01"), fail_on=fail_on)[1] is breaks


def test_fail_on_none_never_breaks_even_malicious() -> None:
    assert gate(finding(malicious=True), fail_on="none")[1] is False


def test_no_date_known() -> None:
    (f,), breaks, _ = gate(finding())
    assert f.policy == "no-date" and f.deadline is None and not breaks


def test_deadline_config_values(tmp_path: Path) -> None:
    (tmp_path / "vulniproof.toml").write_text('[policy]\ndeadlines = { kev = "7d", high = 10, low = "none" }\n')
    cfg, _ = load(str(tmp_path))
    d = cfg.policy.deadlines
    assert (d.kev, d.critical, d.high, d.medium, d.low) == (7, 15, 10, 90, None)


@pytest.mark.parametrize(
    "toml",
    [
        '[policy]\ndeadlines = { high = "2w" }\n',
        '[policy]\ndeadlines = { urgent = "1d" }\n',
        '[[exceptions]]\nid = "CVE-1"\nowner = "o"\nreason = "r"\n',  # no expiry
        '[[exceptions]]\nid = "CVE-1"\nowner = " "\nreason = "r"\nexpires = 2027-01-01\n',
    ],
)
def test_bad_policy_config_is_an_error(tmp_path: Path, toml: str) -> None:
    (tmp_path / "vulniproof.toml").write_text(toml)
    with pytest.raises(ConfigError):
        load(str(tmp_path))


def test_decisions_file_round_trip_is_sorted(tmp_path: Path) -> None:
    path = str(tmp_path / "vulniproof-decisions.json")
    later = Decision(kind="first_seen", package="b", version="1", id="CVE-2", date="2026-12-02", by="x")
    first = Decision(kind="first_seen", package="a", version="1", id="CVE-1", date="2026-12-01", by="x")
    records.save(path, [later, first, later])
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    assert doc["schema"] == "decisions/v1" and [d["id"] for d in doc["decisions"]] == ["CVE-1", "CVE-2"]
    assert records.load(path) == [first, later]


def test_bad_decisions_file_exits_2(tmp_path: Path, http: HttpClient) -> None:
    (tmp_path / "requirements.txt").write_text("packaging==26.4\n")
    (tmp_path / "vulniproof-decisions.json").write_text('{"schema": "decisions/v9", "decisions": []}')
    assert main(["scan", str(tmp_path)], http=http) == 2


def test_who_is_never_an_email() -> None:
    assert "@" not in records.who()


def test_exceptions_end_to_end(tmp_path: Path, http: HttpClient) -> None:
    (tmp_path / "requirements.txt").write_text("requests==2.19.0\n")
    out = tmp_path / "r.json"
    assert main(["scan", str(tmp_path), "--format", "json", "-o", str(out)], http=http) == 1
    res = ScanResult.model_validate_json(out.read_text(encoding="utf-8"))
    assert res.policy and res.policy.breaks and any(f.policy == "overdue" for f in res.findings)
    rows = "".join(
        f'[[exceptions]]\nid = "{f.id}"\npackage = "requests"\nowner = "lead"\nreason = "test"\nexpires = 2099-01-01\n'
        for f in res.findings
    )
    (tmp_path / "vulniproof.toml").write_text(rows)
    assert main(["scan", str(tmp_path), "--format", "json", "-o", str(out)], http=http) == 0
    (tmp_path / "vulniproof.toml").write_text(rows.replace("2099-01-01", "2026-01-01"))
    assert main(["scan", str(tmp_path), "--format", "json", "-o", str(out)], http=http) == 1


def test_markdown_shows_policy_and_deadlines(
    tmp_path: Path, http: HttpClient, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "requirements.txt").write_text("requests==2.19.0\n")
    main(["scan", str(tmp_path)], http=http)
    text = capsys.readouterr().out
    assert "## Policy: **breaks the policy**" in text and "(overdue)" in text and "past its deadline" in text


def test_the_earliest_of_severity_and_kev_deadlines_applies() -> None:
    (f,), _, _ = gate(finding(severity=Severity.HIGH, published="2026-12-01", kev=True, kev_date_added="2026-12-01"))
    assert f.deadline == "2026-12-15"  # KEV 14 days, not High 30 days (planted bug: max instead of min)


def test_an_exception_holds_on_its_expiry_day() -> None:
    cfg = Config.model_validate(
        {"exceptions": [{"id": "CVE-2026-0001", "owner": "lead", "reason": "r", "expires": TODAY.isoformat()}]}
    )
    (f,), breaks, _ = gate(finding(published="2020-01-01"), cfg=cfg)
    assert f.policy == "excepted" and not breaks


def test_who_is_user_name_not_user_email(tmp_path: Path) -> None:
    import shutil
    import subprocess

    git = shutil.which("git")
    if git is None:
        pytest.skip("git not installed")
    subprocess.run([git, "init", "-q", str(tmp_path)], check=True)
    subprocess.run([git, "-C", str(tmp_path), "config", "user.name", "Pat Tester"], check=True)
    subprocess.run([git, "-C", str(tmp_path), "config", "user.email", "pat-tester"], check=True)  # no '@' on purpose
    assert records.who(str(tmp_path)) == "Pat Tester"
