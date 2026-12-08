"""CycloneDX output is valid against the official CycloneDX 1.6 JSON schema (files from
github.com/CycloneDX/specification, tag 1.6.2, Apache-2.0, in tests/data/cyclonedx; validated offline)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from jsonschema import Draft7Validator, FormatChecker
from recorded import MUST_FIND
from referencing import Registry, Resource

from vulniproof.cli import main
from vulniproof.http import HttpClient
from vulniproof.model import Component, Finding, Issue, ScanResult, Severity
from vulniproof.output import cyclonedx

SCHEMAS = Path(__file__).parent / "data" / "cyclonedx"


def _validator() -> Draft7Validator:
    docs = {p.name: json.loads(p.read_text(encoding="utf-8")) for p in SCHEMAS.glob("*.schema.json")}
    registry: Registry[Any] = Registry().with_resources(
        (f"http://cyclonedx.org/schema/{name}", Resource.from_contents(doc)) for name, doc in docs.items()
    )
    return Draft7Validator(docs["bom-1.6.schema.json"], registry=registry, format_checker=FormatChecker())


VALIDATOR = _validator()


def assert_valid(text: str) -> dict[str, Any]:
    doc: dict[str, Any] = json.loads(text)
    errors = sorted(VALIDATOR.iter_errors(doc), key=lambda e: list(e.absolute_path))
    assert not errors, "\n".join(f"{list(e.absolute_path)}: {e.message}" for e in errors[:10])
    return doc


def test_sbom_of_a_project_is_valid(project: Path, tmp_path: Path) -> None:
    out = tmp_path / "bom.json"
    assert main(["sbom", str(project), "-o", str(out)]) == 0
    doc = assert_valid(out.read_text(encoding="utf-8"))
    assert len(doc["components"]) >= 5


def test_bom_with_vulnerabilities_is_valid(http: HttpClient, tmp_path: Path) -> None:
    out = tmp_path / "bom.json"
    main(["check", *MUST_FIND, "--format", "cyclonedx", "-o", str(out)], http=http)
    doc = assert_valid(out.read_text(encoding="utf-8"))
    assert {"MAL-2023-1580", "CVE-2025-3248"} <= {v["id"] for v in doc["vulnerabilities"]}


def test_empty_bom_is_valid() -> None:
    assert_valid(cyclonedx.render(ScanResult(tool_version="0.1.0", generated_at="2026-12-08T00:00:00+00:00", root=".")))


text = st.text(st.characters(codec="utf-8"), max_size=40)
names = st.from_regex(r"[a-z][a-z0-9]{0,10}(?:[-_.][a-z0-9]{1,8}){0,2}", fullmatch=True)
ids = st.from_regex(r"(CVE-20[0-9]{2}-[0-9]{4,7}|GHSA-[a-z0-9]{4}|MAL-2026-[0-9]{1,5})", fullmatch=True)
versions = st.from_regex(r"[0-9]{1,3}(?:\.[0-9]{1,3}){0,3}(?:(?:a|b|rc)[0-9])?", fullmatch=True)


@st.composite
def results(draw: st.DrawFn) -> ScanResult:
    comps = [
        Component(name=draw(names), version=draw(versions), location=draw(text) or "requirements.txt",
                  line=draw(st.none() | st.integers(1, 10**6)), pinned=draw(st.booleans()))
        for _ in range(draw(st.integers(0, 4)))
    ]  # fmt: skip
    findings = [
        Finding(id=draw(ids),
                package=c.name, version=c.version, severity=draw(st.sampled_from(list(Severity))),
                summary=draw(text), malicious=draw(st.booleans()), kev=draw(st.booleans()),
                epss=draw(st.none() | st.floats(0, 1)), epss_percentile=draw(st.none() | st.floats(0, 1)),
                fixed_versions=draw(st.lists(versions, max_size=3)), locations=[c.location],
                deadline=draw(st.none() | st.dates().map(lambda d: d.isoformat())))
        for c in comps
        if draw(st.booleans())
    ]  # fmt: skip
    issues = [
        Issue(check="A3", code="pickle-runs-code", level="error", package=draw(text) or "x", locations=[draw(text)],
              message=draw(text))
        for _ in range(draw(st.integers(0, 2)))
    ]  # fmt: skip
    return ScanResult(tool_version="0.1.0", generated_at="2026-12-08T00:00:00+00:00", root=draw(text),
                      components=comps, findings=findings, issues=issues)  # fmt: skip


@settings(max_examples=60, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(results())
def test_any_result_renders_a_valid_bom(result: ScanResult) -> None:
    assert_valid(cyclonedx.render(result))


@pytest.mark.parametrize("bad", [{"bomFormat": "CycloneDX"}, {"bomFormat": "x", "specVersion": "1.6"}])
def test_the_validator_rejects_invalid_documents(bad: dict[str, Any]) -> None:
    assert list(VALIDATOR.iter_errors({**bad, "specVersion": bad.get("specVersion", 1.6)}))
