"""NIST NVD, CVE API 2.0 (https://nvd.nist.gov/developers): a severity for a finding still UNKNOWN after OSV,
and nothing else (design PK-12). Off unless the user turns it on (`--nvd`, `nvd = true`) or sets their own
NVD_API_KEY. The core never needs it: a failure leaves the finding UNKNOWN and the scan goes on.

Rules kept here: NVD's public rate limits (one call every 6.5 s without a key, 0.7 s with one), at most
MAX_LOOKUPS calls per run, a 403 / 429 / 5xx after the client's retries stops the lookups, nothing from NVD is
stored or shipped, and every value it gave is marked `severity_source = "nvd"` and shown with NOTICE."""

from __future__ import annotations

import urllib.parse
from typing import Any

from vulniproof.http import HttpClient, HttpError
from vulniproof.model import Severity

NAME = "nvd"
URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={}"
NOTICE = "This product uses the NVD API but is not endorsed or certified by the NVD."
ATTRIBUTION = f"NVD by NIST (https://nvd.nist.gov), severity for findings without one. {NOTICE}"
KEY_ENV = "NVD_API_KEY"
MAX_LOOKUPS = 50
GAP_NO_KEY, GAP_KEY = 6.5, 0.7
# Newest CVSS version first; within one version NVD's own ("Primary") score before a CNA's ("Secondary").
METRICS = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")


def severity(doc: Any) -> Severity:
    """The severity NVD states for the CVE (the score's band, as NVD names it); UNKNOWN when it states none."""
    vulns = doc.get("vulnerabilities") if isinstance(doc, dict) else None
    if not vulns or not isinstance(vulns[0], dict):
        return Severity.UNKNOWN
    metrics = (vulns[0].get("cve") or {}).get("metrics") or {}
    for name in METRICS:
        entries = [m for m in metrics.get(name) or [] if isinstance(m, dict)]
        for m in sorted(entries, key=lambda m: m.get("type") != "Primary"):
            # v3 / v4 put baseSeverity in cvssData; v2 puts it beside cvssData
            stated = (m.get("cvssData") or {}).get("baseSeverity") or m.get("baseSeverity")
            sev = Severity.parse(stated if isinstance(stated, str) else None)
            if sev is not Severity.UNKNOWN:
                return sev
    return Severity.UNKNOWN


def fetch(cves: list[str], http: HttpClient, key: str | None) -> tuple[dict[str, Severity], str]:
    """CVE id -> severity for the CVEs NVD answered, and a problem ('' when every CVE was looked up)."""
    out: dict[str, Severity] = {}
    headers = {"apiKey": key} if key else None
    gap = GAP_KEY if key else GAP_NO_KEY
    for i, cve in enumerate(cves[:MAX_LOOKUPS]):
        if i:
            http.pause(gap)
        try:
            doc = http.get_json(URL.format(urllib.parse.quote(cve, safe="")), headers=headers)
        except (HttpError, ValueError) as exc:
            return out, f"stopped after {i} of {len(cves)} look-ups: {exc}"
        out[cve] = severity(doc)
    if len(cves) > MAX_LOOKUPS:
        return out, f"{len(cves) - MAX_LOOKUPS} CVE(s) not looked up (at most {MAX_LOOKUPS} per run)"
    return out, ""
