"""CycloneDX 1.6 output: `sbom` (no network) and `--format cyclonedx` (with vulnerabilities)."""

from __future__ import annotations

import json
from pathlib import Path

from recorded import MUST_FIND, RecordedTransport

from vulniproof.cli import main
from vulniproof.http import HttpClient


def test_sbom_needs_no_network(project: Path, tmp_path: Path) -> None:
    transport = RecordedTransport()
    out = tmp_path / "bom.json"
    assert main(["sbom", str(project), "-o", str(out)], http=HttpClient(transport)) == 0
    assert transport.calls == []
    doc = json.loads(out.read_text(encoding="utf-8"))
    assert (doc["bomFormat"], doc["specVersion"], doc["version"]) == ("CycloneDX", "1.6", 1)
    assert doc["serialNumber"].startswith("urn:uuid:") and "vulnerabilities" not in doc
    refs = [c["bom-ref"] for c in doc["components"]]
    assert refs == sorted(set(refs)) and "pkg:pypi/requests@2.19.0" in refs
    req = next(c for c in doc["components"] if c["bom-ref"] == "pkg:pypi/requests@2.19.0")
    assert {p["value"] for p in req["properties"]} >= {"env1", "pylock.toml"}
    assert doc["metadata"]["tools"]["components"][0]["name"] == "vulniproof"


def test_sbom_is_reproducible(project: Path, tmp_path: Path) -> None:
    a, b = tmp_path / "a.json", tmp_path / "b.json"
    main(["sbom", str(project), "-o", str(a)])
    main(["sbom", str(project), "-o", str(b)])
    da, db = (json.loads(p.read_text(encoding="utf-8")) for p in (a, b))
    da["metadata"].pop("timestamp"), db["metadata"].pop("timestamp")
    assert da == db


def test_unpinned_component_is_marked(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("flask>=2.0\n")
    out = tmp_path / "bom.json"
    main(["sbom", str(tmp_path), "-o", str(out)])
    (flask,) = json.loads(out.read_text(encoding="utf-8"))["components"]
    assert {"name": "vulniproof:version", "value": "lowest version the requirement allows"} in flask["properties"]


def test_sbom_missing_path_exits_2(tmp_path: Path) -> None:
    assert main(["sbom", str(tmp_path / "nope"), "-o", str(tmp_path / "b.json")]) == 2


def test_cyclonedx_with_vulnerabilities(http: HttpClient, tmp_path: Path) -> None:
    out = tmp_path / "bom.json"
    main(["check", *MUST_FIND, "--format", "cyclonedx", "-o", str(out)], http=http)
    doc = json.loads(out.read_text(encoding="utf-8"))
    refs = {c["bom-ref"] for c in doc["components"]}
    vulns = {v["id"]: v for v in doc["vulnerabilities"]}
    assert all(a["ref"] in refs for v in doc["vulnerabilities"] for a in v["affects"])
    mal = vulns["MAL-2023-1580"]
    assert {"name": "vulniproof:malicious", "value": "true"} in mal["properties"]
    assert mal["ratings"][0]["severity"] == "critical" and mal["source"]["name"] == "OSV"
    kev = vulns["CVE-2025-3248"]
    assert {"name": "vulniproof:cisa-kev", "value": "2025-05-05"} in kev["properties"]
    req = vulns["CVE-2018-18074"]
    assert req["recommendation"] == "Upgrade to 2.20.0" and req["source"]["name"] == "NVD"
    assert len({v["bom-ref"] for v in doc["vulnerabilities"]}) == len(doc["vulnerabilities"])
