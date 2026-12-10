"""Dependency context of findings and the fix order (architecture §4b). Offline: findings are built by hand."""

from __future__ import annotations

import json
from pathlib import Path

from vulniproof import deps
from vulniproof.model import Finding, ScanResult, Severity
from vulniproof.output import jsonout, markdown
from vulniproof.scan import collect

SITE = ".venv/Lib/site-packages"


def write_venv(root: Path, dists: dict[str, tuple[str, list[str]]]) -> None:
    (root / ".venv").mkdir()
    (root / ".venv" / "pyvenv.cfg").write_text("home = x\n", encoding="utf-8")
    for name, (version, requires) in dists.items():
        meta = root / SITE / f"{name}-{version}.dist-info" / "METADATA"
        meta.parent.mkdir(parents=True)
        lines = ["Metadata-Version: 2.1", f"Name: {name}", f"Version: {version}"]
        lines += [f"Requires-Dist: {r}" for r in requires]
        meta.write_text("\n".join(lines) + "\n", encoding="utf-8")


def finding(pkg: str, version: str, fix: str | None, sev: Severity, where: str = ".venv", **kw: object) -> Finding:
    return Finding(
        id=f"CVE-{pkg}",
        package=pkg,
        version=version,
        severity=sev,
        next_fix=fix,
        fixed_versions=[fix] if fix else [],
        locations=[where],
        **kw,
    )


# The real case behind this feature (CIP VR-001, 2026-12-10): opentelemetry-api in a FastAPI environment.
OTEL = {
    "opentelemetry-api": ("1.45.1", ["typing-extensions>=4.5.0"]),
    "typing-extensions": ("4.15.0", []),
    "fastapi": ("0.161.1", ["starlette>=1.0", "opentelemetry-api>=1.44.0"]),
    "mcp": ("2.3.0", ["opentelemetry-api>=1.28.0"]),
    "starlette": ("1.9.0", ['opentelemetry-api; extra == "full"']),
}


def scanned(tmp_path: Path, dists: dict[str, tuple[str, list[str]]], findings: list[Finding]) -> ScanResult:
    write_venv(tmp_path, dists)
    result = collect([str(tmp_path)])
    assert not result.errors, result.errors
    result.findings = findings
    deps.analyze(result)
    return result


def test_required_by_with_limits_and_optional_extra(tmp_path: Path) -> None:
    r = scanned(tmp_path, OTEL, [finding("opentelemetry-api", "1.45.1", "1.45.2", Severity.MEDIUM)])
    d = r.findings[0].dependencies
    assert d is not None and d.known
    by = {x.package: x for x in d.required_by}
    assert by["fastapi"].limit == ">=1.44.0" and by["fastapi"].applies and by["fastapi"].fix_fits is True
    assert by["mcp"].fix_fits is True
    assert by["starlette"].applies is False  # only with the `full` extra
    assert d.verdict == ["STANDALONE"]


def test_a_fix_that_breaks_a_limit_is_blocked(tmp_path: Path) -> None:
    dists = {**OTEL, "fastapi": ("0.161.1", ["opentelemetry-api<1.46"])}
    r = scanned(tmp_path, dists, [finding("opentelemetry-api", "1.45.1", "1.46.0", Severity.HIGH)])
    d = r.findings[0].dependencies
    assert d is not None
    assert d.verdict[0].startswith("BLOCKED BY fastapi 0.161.1 (<1.46): the fix 1.46.0 breaks it")
    assert r.fix_order[0].why == ["opentelemetry-api fix blocked by fastapi <1.46"]
    assert "- `opentelemetry-api` 1.45.1: blocked, fastapi 0.161.1 needs &lt;1.46 (fix 1.46.0)" in markdown.render(r)


def test_findings_that_need_each_other_are_one_step_required_first(tmp_path: Path) -> None:
    fs = [
        finding("fastapi", "0.161.1", "0.162.0", Severity.LOW),
        finding("opentelemetry-api", "1.45.1", "1.45.2", Severity.MEDIUM),
        finding("mcp", "2.3.0", "2.4.0", Severity.CRITICAL),
    ]
    r = scanned(tmp_path, OTEL, fs)
    assert len(r.fix_order) == 1
    step = r.fix_order[0]
    assert step.packages[0] == "opentelemetry-api", "what the others need comes first"
    assert set(step.packages) == {"opentelemetry-api", "fastapi", "mcp"}
    assert step.severity is Severity.CRITICAL
    otel = next(f for f in r.findings if f.package == "opentelemetry-api").dependencies
    assert otel is not None and otel.required_by_vulnerable == ["fastapi", "mcp"]
    assert any(v.startswith("TIED TO fastapi, mcp") for v in otel.verdict)
    assert "| 1 | .venv | opentelemetry-api, then " in markdown.render(r)


def test_order_kev_then_severity_and_tooling_never_ties(tmp_path: Path) -> None:
    dists = {
        "a": ("1", ["setuptools"]),
        "b": ("1", []),
        "setuptools": ("65.5.0", []),
    }
    fs = [
        finding("a", "1", "2", Severity.CRITICAL),
        finding("b", "1", "2", Severity.LOW, kev=True),
        finding("setuptools", "65.5.0", "78.1.1", Severity.HIGH),
    ]
    r = scanned(tmp_path, dists, fs)
    assert [s.packages for s in r.fix_order] == [["b"], ["a"], ["setuptools"]]
    assert [s.order for s in r.fix_order] == [1, 2, 3]


def test_same_package_at_another_version_elsewhere(tmp_path: Path) -> None:
    write_venv(tmp_path, OTEL)
    (tmp_path / "requirements.txt").write_text("opentelemetry-api==1.45.0\n", encoding="utf-8")
    result = collect([str(tmp_path)])
    result.findings = [finding("opentelemetry-api", "1.45.1", "1.45.2", Severity.MEDIUM)]
    deps.analyze(result)
    d = result.findings[0].dependencies
    assert d is not None and d.also_at == ["requirements.txt 1.45.0"]
    assert "ALSO AT requirements.txt 1.45.0" in d.verdict


def test_a_requirement_file_has_no_known_ties(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("opentelemetry-api==1.45.1\n", encoding="utf-8")
    result = collect([str(tmp_path)])
    result.findings = [finding("opentelemetry-api", "1.45.1", "1.45.2", Severity.MEDIUM, where="requirements.txt")]
    deps.analyze(result)
    d = result.findings[0].dependencies
    assert d is not None and not d.known
    assert d.verdict[0].startswith("NOT KNOWN")
    assert result.fix_order[0].known is False


def test_reports_carry_it_and_the_graph_stays_private(tmp_path: Path) -> None:
    r = scanned(tmp_path, OTEL, [finding("opentelemetry-api", "1.45.1", "1.46.0", Severity.HIGH)])
    data = json.loads(jsonout.render(r))
    assert data["fix_order"][0]["packages"] == ["opentelemetry-api"]
    assert data["findings"][0]["dependencies"]["required_by"][0]["package"] == "fastapi"
    assert "_graph" not in data and "graph" not in data
    text = markdown.render(r)
    assert "## Fix order" in text
    assert "| 1 | .venv | opentelemetry-api | HIGH |" in text


def test_no_findings_no_order(tmp_path: Path) -> None:
    r = scanned(tmp_path, OTEL, [])
    assert r.fix_order == []
    assert "## Fix order" not in markdown.render(r)
