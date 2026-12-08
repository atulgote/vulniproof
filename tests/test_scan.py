"""Must-find / must-not-find sets (SOP §14.3) and the command line, all on recorded responses."""

from __future__ import annotations

import json
import urllib.parse
from pathlib import Path

import pytest
from recorded import MUST_FIND, MUST_NOT_FIND, RecordedTransport

from vulniproof.cli import main
from vulniproof.http import HttpClient
from vulniproof.model import ScanResult, Severity


def run(args: list[str], http: HttpClient, tmp_path: Path) -> tuple[int, ScanResult]:
    out = tmp_path / "result.json"
    code = main([*args, "--format", "json", "--output", str(out)], http=http)
    return code, ScanResult.model_validate_json(out.read_text(encoding="utf-8"))


def test_must_find_set(http: HttpClient, tmp_path: Path) -> None:
    code, res = run(["check", *MUST_FIND], http, tmp_path)
    assert code == 1  # default policy 'deadline': a malicious package and old advisories past their deadline
    by = {(f.package, f.id): f for f in res.findings}
    mal = by[("aioohttp", "MAL-2023-1580")]
    assert mal.malicious and mal.severity is Severity.CRITICAL
    req = by[("requests", "CVE-2018-18074")]
    assert req.severity is Severity.HIGH and req.next_fix == "2.20.0" and req.epss is not None
    kev = by[("langflow", "CVE-2025-3248")]
    assert kev.kev and kev.kev_date_added == "2025-05-05" and kev.severity is Severity.CRITICAL
    assert ("jinja2", "CVE-2019-10906") in by
    flask = [f for f in res.findings if f.package == "flask"]
    assert flask and not any(f.pinned for f in flask)
    assert {s.name: s.status for s in res.sources} == {"osv": "ok", "kev": "ok", "epss": "ok", "pypi": "ok"}
    issues = {(i.code, i.package) for i in res.issues}
    assert ("lookalike", "reqeusts") in issues and ("lookalike", "aioohttp") in issues
    assert ("not-on-pypi", "langchain-hallucinated-toolkit") in issues
    assert ("old-pin", "requests") in issues


def test_must_not_find_set(http: HttpClient, tmp_path: Path) -> None:
    code, res = run(["check", *MUST_NOT_FIND, "--fail-on", "any"], http, tmp_path)
    assert code == 0
    assert res.findings == [] and len(res.components) == 2 and not res.errors


@pytest.mark.parametrize(
    ("fail_on", "expected"),
    [("none", 0), ("malicious", 1), ("kev", 1), ("critical", 1), ("any", 1)],
)
def test_fail_on_exit_codes(http: HttpClient, tmp_path: Path, fail_on: str, expected: int) -> None:
    code, _ = run(["check", *MUST_FIND, "--fail-on", fail_on], http, tmp_path)
    assert code == expected


def test_fail_on_severity_without_malicious_or_kev(http: HttpClient, tmp_path: Path) -> None:
    code, res = run(["check", "requests==2.19.0", "jinja2==2.10", "--fail-on", "critical"], http, tmp_path)
    worst = max(f.severity.rank for f in res.findings)
    assert code == (1 if worst >= Severity.CRITICAL.rank else 0)
    assert run(["check", "requests==2.19.0", "jinja2==2.10", "--fail-on", "high"], http, tmp_path)[0] == 1


def test_scan_project_finds_every_target(http: HttpClient, project: Path, tmp_path: Path) -> None:
    code, res = run(["scan", str(project)], http, tmp_path)
    assert code == 1 and not res.errors  # the malicious package breaks the default policy
    assert {t.kind for t in res.targets} == {"venv", "lockfile", "pyproject", "requirements"}
    where = {loc for f in res.findings if f.package == "requests" for loc in f.locations}
    assert where == {"requirements.txt", "pylock.toml", "env1"}
    assert any(f.malicious for f in res.findings)
    assert {u.name for u in res.unchecked} == {"numpy", "hatchling"}


def test_osv_down_is_an_error_never_no_findings(tmp_path: Path) -> None:
    http = HttpClient(RecordedTransport(fail={"api.osv.dev"}), sleep=lambda s: None)
    code, res = run(["check", *MUST_FIND], http, tmp_path)
    assert code == 2
    assert res.findings == [] and "nothing was decided" in res.errors[0]


def test_osv_down_markdown_and_sarif_never_read_as_clean(tmp_path: Path) -> None:
    http = HttpClient(RecordedTransport(fail={"api.osv.dev"}), sleep=lambda s: None)
    md, sar = tmp_path / "r.md", tmp_path / "r.sarif"
    assert main(["check", "requests==2.19.0", "--output", str(md)], http=http) == 2
    text = md.read_text(encoding="utf-8")
    assert "**not decided**" in text and "not** a clean result" in text
    assert "nothing breaks the policy" not in text and "No known vulnerabilities" not in text
    assert main(["check", "requests==2.19.0", "--format", "sarif", "--output", str(sar)], http=http) == 2
    inv = json.loads(sar.read_text(encoding="utf-8"))["runs"][0]["invocations"][0]
    assert inv["executionSuccessful"] is False
    assert "nothing was decided" in inv["toolExecutionNotifications"][0]["message"]["text"]


def test_clean_run_says_so_in_markdown_and_sarif(http: HttpClient, tmp_path: Path) -> None:
    md, sar = tmp_path / "r.md", tmp_path / "r.sarif"
    assert main(["check", *MUST_NOT_FIND, "--output", str(md)], http=http) == 0
    assert "nothing breaks the policy" in md.read_text(encoding="utf-8")
    main(["check", *MUST_NOT_FIND, "--format", "sarif", "--output", str(sar)], http=http)
    inv = json.loads(sar.read_text(encoding="utf-8"))["runs"][0]["invocations"][0]
    assert inv == {"executionSuccessful": True, "toolExecutionNotifications": []}


def test_markdown_credits_the_sources_it_used(http: HttpClient, tmp_path: Path) -> None:
    md = tmp_path / "r.md"
    main(["check", *MUST_FIND, "--output", str(md)], http=http)
    last = md.read_text(encoding="utf-8").strip().splitlines()[-1]
    assert last.startswith("Data: OSV (https://osv.dev)")
    assert "CISA Known Exploited Vulnerabilities Catalog" in last and "EPSS scores by FIRST" in last
    assert "PyPI JSON API" in last
    main(["check", *MUST_FIND, "--no-enrich", "--no-ai", "--output", str(md)], http=http)
    last = md.read_text(encoding="utf-8").strip().splitlines()[-1]
    assert last.startswith("Data: OSV") and "FIRST" not in last and "PyPI" not in last


def test_check_bare_name_hints_at_a_version(http: HttpClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    code, res = run(["check", "requests"], http, tmp_path)
    assert code == 2 and res.errors == ["requests: does not exist (to check a package, give a version: name==1.2.3)"]
    code, res = run(["check", "requirements.txt"], http, tmp_path)
    assert code == 2 and res.errors == ["requirements.txt: does not exist"]


def test_kev_down_is_reported_not_hidden(tmp_path: Path) -> None:
    http = HttpClient(RecordedTransport(fail={"cisa.gov"}), sleep=lambda s: None)
    code, res = run(["check", *MUST_FIND], http, tmp_path)
    assert code == 1 and res.findings  # still decided on OSV: the malicious package breaks the policy
    assert {s.name: s.status for s in res.sources}["kev"] == "failed"


def test_missing_path_and_empty_folder_are_errors(http: HttpClient, tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    assert run(["scan", str(tmp_path / "nope")], http, tmp_path)[0] == 2
    assert run(["scan", str(empty)], http, tmp_path)[0] == 2


def test_no_enrich_skips_kev_and_epss(http: HttpClient, transport: RecordedTransport, tmp_path: Path) -> None:
    run(["check", "requests==2.19.0", "--no-enrich"], http, tmp_path)
    hosts = {urllib.parse.urlsplit(c).hostname for c in transport.calls}
    assert not hosts & {"www.cisa.gov", "api.first.org"}


def test_sarif_output(http: HttpClient, tmp_path: Path) -> None:
    out = tmp_path / "r.sarif"
    main(["check", *MUST_FIND, "--format", "sarif", "--output", str(out)], http=http)
    doc = json.loads(out.read_text(encoding="utf-8"))
    run0 = doc["runs"][0]
    assert doc["version"] == "2.1.0" and run0["tool"]["driver"]["name"] == "vulniproof"
    levels = {r["ruleId"].split("/")[0]: r["level"] for r in run0["results"]}
    assert levels["MAL-2023-1580"] == "error" and levels["CVE-2018-18074"] == "error"
    rule_ids = {r["id"] for r in run0["tool"]["driver"]["rules"]}
    assert all(r["ruleId"] in rule_ids for r in run0["results"])


def test_markdown_escapes_advisory_text(http: HttpClient, tmp_path: Path) -> None:
    from vulniproof.model import Finding
    from vulniproof.output import markdown

    res = ScanResult(tool_version="0", generated_at="t", root="r")
    res.findings = [Finding(id="X-1", package="p|<script>", version="1", locations=["a|b"])]
    text = markdown.render(res)
    assert "<script>" not in text and r"p\|&lt;script&gt;" in text


def test_shipped_schema_matches_the_model() -> None:
    path = Path(__file__).parents[1] / "src" / "vulniproof" / "schemas" / "findings-v1.schema.json"
    shipped = json.loads(path.read_text(encoding="utf-8"))
    current = ScanResult.model_json_schema()
    shipped.pop("$id"), shipped.pop("title")
    current.pop("title", None)
    assert shipped == current, "model changed: regenerate the schema (a breaking change needs findings/v2)"
