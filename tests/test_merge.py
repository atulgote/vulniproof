from __future__ import annotations

from vulniproof.merge import canonical, merge, severity_of
from vulniproof.model import Component, Severity
from vulniproof.names import next_fix, normalize


def test_normalize() -> None:
    assert normalize("Zope.Interface") == "zope-interface"
    assert normalize("typing__extensions") == "typing-extensions"


def test_canonical_prefers_cve_then_ghsa() -> None:
    assert canonical("PYSEC-2018-28", ["GHSA-x84v-xcm2-53pg", "CVE-2018-18074"]) == "CVE-2018-18074"
    assert canonical("PYSEC-2020-1", ["GHSA-aaaa-bbbb-cccc"]) == "GHSA-aaaa-bbbb-cccc"
    assert canonical("MAL-2023-1580", []) == "MAL-2023-1580"


def test_severity_from_source_only() -> None:
    assert severity_of({"id": "GHSA-1", "database_specific": {"severity": "MODERATE"}}) == (Severity.MEDIUM, "ghsa")
    assert severity_of({"id": "PYSEC-1"}) == (Severity.UNKNOWN, None)
    assert severity_of({"id": "MAL-2023-1"}) == (Severity.CRITICAL, "osv-malicious")


def test_next_fix_stays_in_the_lowest_release_line() -> None:
    # sources disagree on the fix (3.11.5 vs 3.11.6): the highest in that line closes both
    assert next_fix("3.11.4", ["3.11.5", "3.11.6"]) == "3.11.6"
    # a later major line's fix never turns a small bump into a major upgrade
    assert next_fix("2.12.0", ["2.12.1", "3.1.0"]) == "2.12.1"
    assert next_fix("4.0", ["3.0"]) is None
    assert next_fix("not-a-version", ["1.0"]) is None


def test_merge_joins_records_of_one_cve_and_keeps_highest_severity() -> None:
    comp = Component(name="demo", version="1.0", location="requirements.txt", line=3)
    details = {
        "PYSEC-1": {"id": "PYSEC-1", "aliases": ["CVE-2020-1"], "affected": [
            {"package": {"name": "demo"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "1.1"}]}]}]},
        "GHSA-1": {"id": "GHSA-1", "aliases": ["CVE-2020-1"], "database_specific": {"severity": "HIGH"},
                   "summary": "bad\x00thing", "affected": [
            {"package": {"name": "Demo"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "1.2"}]}]}]},
    }  # fmt: skip
    findings = merge([comp], {("PyPI", "demo", "1.0"): ["GHSA-1", "PYSEC-1"]}, details)
    assert len(findings) == 1
    f = findings[0]
    assert (f.id, f.severity, f.severity_source) == ("CVE-2020-1", Severity.HIGH, "ghsa")
    assert f.aliases == ["GHSA-1", "PYSEC-1"]
    assert f.fixed_versions == ["1.1", "1.2"]
    assert f.next_fix == "1.1"  # 1.1 and 1.2 are different release lines
    assert f.summary == "bad thing"


def test_merge_keeps_the_earliest_publication_date() -> None:
    comp = Component(name="demo", version="1.0", location="requirements.txt")
    details = {
        "GHSA-2": {"id": "GHSA-2", "aliases": ["CVE-2021-2"], "published": "2021-06-01T00:00:00Z"},
        "PYSEC-2": {"id": "PYSEC-2", "aliases": ["CVE-2021-2"], "published": "2021-03-01T00:00:00Z"},
        "OSV-2": {"id": "OSV-2", "aliases": ["CVE-2021-2"], "published": "2021-09-01T00:00:00Z"},
    }
    (f,) = merge([comp], {("PyPI", "demo", "1.0"): ["GHSA-2", "PYSEC-2", "OSV-2"]}, details)
    assert f.published == "2021-03-01"
