"""The NVD add-on (design PK-12): gaps only, off unless asked for, NVD's rate limits, never fails a scan, every
value marked and shown with the NVD notice. NVD answers are made up here; nothing calls the real API."""

from __future__ import annotations

import json
import urllib.parse
from pathlib import Path
from typing import Any

import pytest
from recorded import MUST_FIND, RecordedTransport
from test_cyclonedx_schema import assert_valid

from vulniproof import scan
from vulniproof.cli import main
from vulniproof.http import HttpClient
from vulniproof.model import Finding, ScanResult, Severity, SourceInfo
from vulniproof.output import cyclonedx, markdown, sarif
from vulniproof.sources import nvd

KEY = "planted-nvd-key-0123456789"


def metric(version: str, severity: str, kind: str = "Primary") -> dict[str, Any]:
    if version == "cvssMetricV2":
        return {"type": kind, "baseSeverity": severity, "cvssData": {"baseScore": 5.0}}
    return {"type": kind, "cvssData": {"baseSeverity": severity, "baseScore": 5.0}}


def answer(*metrics: tuple[str, dict[str, Any]]) -> dict[str, Any]:
    by: dict[str, list[dict[str, Any]]] = {}
    for name, m in metrics:
        by.setdefault(name, []).append(m)
    return {"vulnerabilities": [{"cve": {"id": "CVE-X", "metrics": by}}]}


class FakeNvd:
    """NVD by CVE id; every other host goes to the recorded responses."""

    def __init__(self, answers: dict[str, Any], status: dict[str, int] | None = None) -> None:
        self.answers, self.status = answers, status or {}
        self.calls: list[tuple[str, dict[str, str] | None]] = []
        self.recorded = RecordedTransport()

    def __call__(
        self, method: str, url: str, body: bytes | None, timeout: float, headers: dict[str, str] | None = None
    ) -> tuple[int, bytes]:
        parts = urllib.parse.urlsplit(url)
        if parts.hostname != "services.nvd.nist.gov":
            return self.recorded(method, url, body, timeout)
        cve = urllib.parse.parse_qs(parts.query)["cveId"][0]
        self.calls.append((cve, headers))
        if cve in self.status:
            return self.status[cve], b"{}"
        return 200, json.dumps(self.answers.get(cve, {"vulnerabilities": []})).encode()


def client(fake: FakeNvd, pauses: list[float]) -> HttpClient:
    return HttpClient(fake, sleep=pauses.append)


def finding(fid: str, severity: Severity = Severity.UNKNOWN, aliases: list[str] | None = None, **kw: Any) -> Finding:
    return Finding(id=fid, aliases=aliases or [], package="pkg", version="1.0", severity=severity, **kw)


def result(*findings: Finding) -> ScanResult:
    return ScanResult(tool_version="t", generated_at="2026-12-08T00:00:00+00:00", root=".", findings=list(findings))


def test_severity_newest_cvss_first_and_nvd_primary_first() -> None:
    assert nvd.severity(answer(("cvssMetricV31", metric("cvssMetricV31", "HIGH")))) is Severity.HIGH
    both = answer(("cvssMetricV31", metric("", "LOW")), ("cvssMetricV40", metric("", "CRITICAL")))
    assert nvd.severity(both) is Severity.CRITICAL
    cna_first = answer(
        ("cvssMetricV31", metric("", "LOW", "Secondary")), ("cvssMetricV31", metric("", "MEDIUM", "Primary"))
    )
    assert nvd.severity(cna_first) is Severity.MEDIUM
    assert nvd.severity(answer(("cvssMetricV2", metric("cvssMetricV2", "HIGH")))) is Severity.HIGH
    assert nvd.severity(answer(("cvssMetricV31", metric("", "NONE")))) is Severity.UNKNOWN  # never guessed
    junks: list[Any] = [{}, {"vulnerabilities": []}, {"vulnerabilities": ["x"]}, [], "x", None]
    for junk in junks:
        assert nvd.severity(junk) is Severity.UNKNOWN


def test_only_gaps_are_looked_up_and_marked_nvd() -> None:
    fake = FakeNvd({"CVE-2026-1": answer(("cvssMetricV31", metric("", "HIGH")))})
    pauses: list[float] = []
    res = result(
        finding("GHSA-aaaa", aliases=["CVE-2026-1"]),  # gap: looked up by its CVE alias
        finding("CVE-2026-2", Severity.LOW, severity_source="ghsa"),  # has a severity: not looked up
        finding("MAL-2026-3", malicious=True),  # malicious: never looked up
        finding("PYSEC-2026-4"),  # no CVE id: nothing to ask
    )
    scan._nvd(res, client(fake, pauses), None)
    assert [c for c, _ in fake.calls] == ["CVE-2026-1"]
    assert (res.findings[0].severity, res.findings[0].severity_source) == (Severity.HIGH, "nvd")
    assert (res.findings[1].severity, res.findings[1].severity_source) == (Severity.LOW, "ghsa")
    assert res.findings[3].severity is Severity.UNKNOWN
    assert res.sources[-1].status == "ok" and nvd.NOTICE in (res.sources[-1].detail or "")


def test_rate_limits_without_and_with_a_key_and_the_key_only_in_a_header() -> None:
    cves = [f"CVE-2026-{i}" for i in range(1, 4)]
    for key, gap in ((None, 6.5), (KEY, 0.7)):
        fake, pauses = FakeNvd({}), list[float]()
        scan._nvd(result(*(finding(c) for c in cves)), client(fake, pauses), key)
        assert pauses == [gap, gap]
        assert all(h == ({"apiKey": KEY} if key else None) for _, h in fake.calls)
        assert all(KEY not in c for c, _ in fake.calls)


def test_a_refusal_stops_the_lookups_and_never_fails_the_scan() -> None:
    fake = FakeNvd({"CVE-2026-1": answer(("cvssMetricV31", metric("", "HIGH")))}, status={"CVE-2026-2": 403})
    res = result(*(finding(f"CVE-2026-{i}") for i in (1, 2, 3)))
    scan._nvd(res, client(fake, []), KEY)
    assert [c for c, _ in fake.calls] == ["CVE-2026-1", "CVE-2026-2"]  # 403 is not retried; CVE-2026-3 not asked
    assert [f.severity for f in res.findings] == [Severity.HIGH, Severity.UNKNOWN, Severity.UNKNOWN]
    src = res.sources[-1]
    assert src.status == "ok" and "stopped after 1 of 3" in (src.detail or "") and KEY not in (src.detail or "")
    assert not res.errors


def test_down_nvd_is_a_failed_source_only() -> None:
    fake = FakeNvd({}, status={"CVE-2026-1": 503})
    res = result(finding("CVE-2026-1"))
    scan._nvd(res, client(fake, []), None)
    assert len(fake.calls) == 4  # the client's retries, then it stops
    assert res.sources[-1].status == "failed" and not res.errors
    assert res.findings[0].severity is Severity.UNKNOWN


def test_at_most_max_lookups(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(nvd, "MAX_LOOKUPS", 2)
    fake = FakeNvd({})
    res = result(*(finding(f"CVE-2026-{i}") for i in range(1, 6)))
    scan._nvd(res, client(fake, []), KEY)
    assert len(fake.calls) == 2 and "3 CVE(s) not looked up" in (res.sources[-1].detail or "")


def test_reports_mark_nvd_values_and_show_the_notice() -> None:
    res = result(
        finding("CVE-2026-1", Severity.HIGH, severity_source="nvd"),
        finding("CVE-2026-2", Severity.LOW, severity_source="ghsa"),
    )
    res.sources.append(SourceInfo(name="nvd", status="ok", detail=nvd.ATTRIBUTION))
    md = markdown.render(res)
    assert "| HIGH (NVD) |" in md and "| LOW |" in md and nvd.NOTICE in md.strip().splitlines()[-1]
    assert json.loads(sarif.render(res))["runs"][0]["properties"]["nvdNotice"] == nvd.NOTICE
    bom = assert_valid(cyclonedx.render(res))
    assert {"name": "vulniproof:nvd-notice", "value": nvd.NOTICE} in bom["metadata"]["properties"]
    rating = {v["id"]: v["ratings"][0]["source"] for v in bom["vulnerabilities"]}
    assert rating["CVE-2026-1"] == {"name": "NVD", "url": "https://nvd.nist.gov/vuln/detail/CVE-2026-1"}
    assert rating["CVE-2026-2"] == {"name": "ghsa"}


def test_no_nvd_value_no_notice() -> None:
    res = result(finding("CVE-2026-2", Severity.LOW, severity_source="ghsa"))
    assert nvd.NOTICE not in markdown.render(res)
    assert "properties" not in json.loads(sarif.render(res))["runs"][0]
    assert "properties" not in json.loads(cyclonedx.render(res))["metadata"]


def names(r: ScanResult) -> dict[str, str]:
    return {s.name: s.status for s in r.sources}


def run(args: list[str], fake: FakeNvd, tmp_path: Path) -> ScanResult:
    out = tmp_path / "r.json"
    main([*args, "--format", "json", "--output", str(out)], http=HttpClient(fake, sleep=lambda s: None))
    return ScanResult.model_validate_json(out.read_text(encoding="utf-8"))


def test_off_by_default_on_with_flag_key_or_setting(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv(nvd.KEY_ENV, raising=False)
    assert "nvd" not in names(run(["check", *MUST_FIND, "--no-ai"], FakeNvd({}), tmp_path))
    # every recorded finding has a severity from OSV, so NVD is on but has nothing to ask
    fake = FakeNvd({})
    assert names(run(["check", *MUST_FIND, "--no-ai", "--nvd"], fake, tmp_path))["nvd"] == "skipped"
    assert fake.calls == []
    monkeypatch.setenv(nvd.KEY_ENV, KEY)
    assert names(run(["check", *MUST_FIND, "--no-ai"], FakeNvd({}), tmp_path))["nvd"] == "skipped"
    (tmp_path / "vulniproof.toml").write_text("nvd = false\n", encoding="utf-8")
    assert "nvd" not in names(run(["check", *MUST_FIND, "--no-ai"], FakeNvd({}), tmp_path))
