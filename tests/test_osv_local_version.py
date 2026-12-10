"""OSV and PEP 440 local versions: torch 2.6.0+cpu is a build of 2.6.0, so advisories that list the exact
public version must still be found (first seen in the CIP scan of 2026-12-10)."""

from __future__ import annotations

import json

from vulniproof.http import HttpClient
from vulniproof.model import Component
from vulniproof.sources import osv

# OSV's answers: a range advisory matches the local string, an exact-version advisory only the public one
ANSWERS = {
    ("torch", "2.6.0+cpu"): ["GHSA-range"],
    ("torch", "2.6.0"): ["GHSA-range", "GHSA-exact"],
    ("requests", "2.31.0"): ["GHSA-req"],
}


class FakeOsv:
    def __init__(self) -> None:
        self.asked: list[tuple[str, str]] = []

    def __call__(self, method: str, url: str, body: bytes | None, timeout: float) -> tuple[int, bytes]:
        if url == osv.QUERYBATCH:
            queries = json.loads(body or b"{}")["queries"]
            results = []
            for q in queries:
                ask = (q["package"]["name"], q["version"])
                self.asked.append(ask)
                results.append({"vulns": [{"id": i} for i in ANSWERS.get(ask, [])]})
            return 200, json.dumps({"results": results}).encode()
        return 200, json.dumps({"id": url.rsplit("/", 1)[-1]}).encode()


def comp(name: str, version: str, ecosystem: str = "PyPI") -> Component:
    return Component(ecosystem=ecosystem, name=name, version=version, location="requirements.txt")


def test_local_version_also_asks_the_public_version() -> None:
    fake = FakeOsv()
    hits, details = osv.lookup([comp("torch", "2.6.0+cpu"), comp("requests", "2.31.0")], HttpClient(fake))
    assert hits[("PyPI", "torch", "2.6.0+cpu")] == ["GHSA-exact", "GHSA-range"]
    assert hits[("PyPI", "requests", "2.31.0")] == ["GHSA-req"]
    assert ("PyPI", "torch", "2.6.0") not in hits  # the public version is asked, never reported as installed
    assert sorted(fake.asked) == [("requests", "2.31.0"), ("torch", "2.6.0"), ("torch", "2.6.0+cpu")]
    assert set(details) == {"GHSA-exact", "GHSA-range", "GHSA-req"}


def test_query_versions() -> None:
    assert osv.query_versions(("PyPI", "torch", "2.6.0+cpu")) == ["2.6.0+cpu", "2.6.0"]
    assert osv.query_versions(("PyPI", "torch", "2.6.0")) == ["2.6.0"]
    assert osv.query_versions(("npm", "x", "1.0.0+build.1")) == ["1.0.0+build.1"]  # not PEP 440
