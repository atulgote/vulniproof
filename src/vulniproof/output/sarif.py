"""SARIF 2.1.0 for GitHub code scanning and other viewers."""

from __future__ import annotations

import json
from typing import Any

from vulniproof import __version__
from vulniproof.model import Finding, ScanResult, Severity
from vulniproof.sources import nvd

LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.UNKNOWN: "note",
}
# GitHub shows a severity only from a number; these are the midpoints of the CVSS bands of the
# severity the advisory states (not a computed score).
SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "2.0",
    Severity.UNKNOWN: "0.0",
}


def _osv_id(f: Finding) -> str:
    """osv.dev pages are keyed by the source record (GHSA / PYSEC), not by the CVE."""
    if f.id.startswith("CVE-") and f.aliases:
        return f.aliases[0]
    return f.id


def _rule_id(f: Finding) -> str:
    return f"{f.id}/{f.package}"


def _message(f: Finding) -> str:
    parts = [f"{f.package} {f.version}: {f.id} ({f.severity.value})"]
    if f.malicious:
        parts.append("reported as a MALICIOUS package; remove it")
    elif f.next_fix:
        parts.append(f"fixed in {f.next_fix}")
    else:
        parts.append("no fixed version known")
    if f.kev:
        parts.append("in CISA KEV (exploited)")
    if not f.pinned:
        parts.append("version is the lowest one the range allows")
    return "; ".join(parts) + (f". {f.summary}" if f.summary else "")


def render(result: ScanResult) -> str:
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for f in result.findings:
        rid = _rule_id(f)
        rules.setdefault(
            rid,
            {
                "id": rid,
                "name": f.id,
                "shortDescription": {"text": f"{f.id} in {f.package}"},
                "fullDescription": {"text": f.summary or f.id},
                "helpUri": f"https://osv.dev/vulnerability/{_osv_id(f)}",
                "properties": {"security-severity": SECURITY_SEVERITY[f.severity], "tags": ["security"]},
            },
        )
        for loc in f.locations or ["."]:
            adv = next((a for a in result.advice if a.location == loc and a.package == f.package), None)
            text = _message(f)
            if adv is not None and adv.recommended:
                text += f" Recommended: {adv.recommended} (smallest safe step; pip proof: {adv.proof})."
            elif adv is not None:
                text += f" Recommended: none ({adv.status})."
            region = {}
            line = next((c.line for c in result.components if c.location == loc and c.name == f.package), None)
            if line:
                region = {"region": {"startLine": line}}
            results.append(
                {
                    "ruleId": rid,
                    "level": LEVEL[f.severity],
                    "message": {"text": text},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": loc}, **region}}],
                    "partialFingerprints": {"vulniproof/v1": f.key},
                }
            )
    for i in result.issues:
        rid = f"vulniproof/{i.check}/{i.code}"
        rules.setdefault(
            rid,
            {
                "id": rid,
                "name": f"{i.check}-{i.code}",
                "shortDescription": {"text": f"{i.check}: {i.code}"},
                "fullDescription": {"text": f"vulniproof check {i.check}, result {i.code}"},
                "helpUri": "https://github.com/atulgote/vulniproof#checks",
                "properties": {"tags": ["security", "supply-chain"]},
            },
        )
        text = f"{i.package}{' ' + i.version if i.version else ''}: {i.message}" + (
            f"; {i.suggestion}" if i.suggestion else ""
        )
        for where in i.locations or ["."]:
            path, _, lineno = where.rpartition(":") if where.rpartition(":")[2].isdigit() else (where, "", "")
            region = {"region": {"startLine": int(lineno)}} if lineno else {}
            results.append(
                {
                    "ruleId": rid,
                    "level": i.level if i.level in ("error", "warning", "note") else "warning",
                    "message": {"text": text},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": path}, **region}}],
                    "partialFingerprints": {
                        "vulniproof/v1": f"{rid}:{i.package}:{i.version or ''}"
                        + ("" if i.check == "A1" else f":{where}")
                    },
                }
            )
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "vulniproof",
                        "version": __version__,
                        "informationUri": "https://github.com/atulgote/vulniproof",
                        "rules": list(rules.values()),
                    }
                },
                # A failed lookup is a failed run, never an empty one: code scanning must not read "no
                # results" as "everything fixed".
                "invocations": [
                    {
                        "executionSuccessful": not result.errors,
                        "toolExecutionNotifications": [
                            {"level": "error", "message": {"text": e}} for e in result.errors
                        ],
                    }
                ],
                "results": results,
                **(
                    {"properties": {"nvdNotice": nvd.NOTICE}}
                    if any(f.severity_source == "nvd" for f in result.findings)
                    else {}
                ),
            }
        ],
    }
    return json.dumps(doc, indent=2) + "\n"
