"""FIRST EPSS: probability of exploitation in the next 30 days (https://www.first.org/epss/)."""

from __future__ import annotations

import urllib.parse

from vulniproof.http import HttpClient

NAME = "epss"
URL = "https://api.first.org/data/v1/epss?cve={}"
CHUNK = 80
ATTRIBUTION = "EPSS scores by FIRST (https://www.first.org/epss)"


def fetch(cves: list[str], http: HttpClient) -> dict[str, tuple[float, float, str]]:
    """Returns CVE id -> (score, percentile, date)."""
    out: dict[str, tuple[float, float, str]] = {}
    ids = sorted(set(cves))
    for start in range(0, len(ids), CHUNK):
        query = urllib.parse.quote(",".join(ids[start : start + CHUNK]), safe=",")
        for row in http.get_json(URL.format(query)).get("data", []):
            out[str(row["cve"])] = (float(row["epss"]), float(row["percentile"]), str(row.get("date", "")))
    return out
