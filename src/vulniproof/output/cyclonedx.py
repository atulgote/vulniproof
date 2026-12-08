"""CycloneDX 1.6 JSON: an SBOM of the components found, with their vulnerabilities when there are findings.
Reproducible: the serial number is derived from the content, so the same inputs give the same file."""

from __future__ import annotations

import json
import uuid
from typing import Any

from vulniproof.model import Finding, ScanResult, Severity
from vulniproof.sources import nvd

_SEVERITY = {
    Severity.CRITICAL: "critical",
    Severity.HIGH: "high",
    Severity.MEDIUM: "medium",
    Severity.LOW: "low",
    Severity.UNKNOWN: "unknown",
}


def _cve(f: Finding) -> str:
    return next((c for c in (f.id, *f.aliases) if c.startswith("CVE-")), f.id)


def _source(vid: str) -> dict[str, str]:
    if vid.startswith("CVE-"):
        return {"name": "NVD", "url": f"https://nvd.nist.gov/vuln/detail/{vid}"}
    if vid.startswith("GHSA-"):
        return {"name": "GitHub", "url": f"https://github.com/advisories/{vid}"}
    return {"name": "OSV", "url": f"https://osv.dev/vulnerability/{vid}"}


def bom(result: ScanResult) -> dict[str, Any]:
    comps: dict[str, dict[str, Any]] = {}
    for c in result.components:
        entry = comps.setdefault(
            c.purl,
            {
                "type": "library",
                "bom-ref": c.purl,
                "name": c.name,
                "version": c.version,
                "purl": c.purl,
                "_where": set(),
                "_pinned": True,
            },
        )
        entry["_where"].add(f"{c.location}:{c.line}" if c.line else c.location)
        entry["_pinned"] = entry["_pinned"] and c.pinned
    components = []
    for ref in sorted(comps):
        entry = comps[ref]
        props = [{"name": "vulniproof:location", "value": w} for w in sorted(entry.pop("_where"))]
        if not entry.pop("_pinned"):
            props.append({"name": "vulniproof:version", "value": "lowest version the requirement allows"})
        components.append({**entry, "properties": props})
    vulns = []
    for f in result.findings:
        ref = f"pkg:pypi/{f.package}@{f.version}"
        v: dict[str, Any] = {
            "bom-ref": f"{f.id}/{ref}",
            "id": f.id,
            "source": _source(f.id),
            "ratings": [
                {
                    "severity": _SEVERITY[f.severity],
                    "method": "other",
                    "source": (
                        {"name": "NVD", "url": f"https://nvd.nist.gov/vuln/detail/{_cve(f)}"}
                        if f.severity_source == "nvd"
                        else {"name": f.severity_source or "none"}
                    ),
                }
            ],
            "description": f.summary,
            "affects": [{"ref": ref}],
        }
        if f.aliases:
            v["references"] = [{"id": a, "source": _source(a)} for a in f.aliases]
        if f.fixed_versions:
            v["recommendation"] = f"Upgrade to {f.next_fix or f.fixed_versions[-1]}"
        if f.published:
            v["published"] = f"{f.published}T00:00:00Z"
        props = [{"name": "vulniproof:malicious", "value": "true"}] if f.malicious else []
        if f.kev:
            props.append({"name": "vulniproof:cisa-kev", "value": f.kev_date_added or "true"})
        if f.epss is not None:
            props.append({"name": "vulniproof:epss", "value": f"{f.epss:.5f}"})
        if f.deadline:
            props.append({"name": "vulniproof:deadline", "value": f.deadline})
        if props:
            v["properties"] = props
        vulns.append(v)
    doc: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "timestamp": result.generated_at.replace("+00:00", "Z"),
            "tools": {"components": [{"type": "application", "name": result.tool, "version": result.tool_version}]},
            **(
                {"properties": [{"name": "vulniproof:nvd-notice", "value": nvd.NOTICE}]}
                if any(f.severity_source == "nvd" for f in result.findings)
                else {}
            ),
        },
        "components": components,
    }
    if vulns:
        doc["vulnerabilities"] = sorted(vulns, key=lambda v: v["bom-ref"])
    content = json.dumps({"c": components, "v": doc.get("vulnerabilities", [])}, sort_keys=True)
    doc = {"serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, content)}", **doc}
    return {"bomFormat": doc.pop("bomFormat"), "specVersion": doc.pop("specVersion"), **doc}


def render(result: ScanResult) -> str:
    return json.dumps(bom(result), indent=2, ensure_ascii=False) + "\n"
