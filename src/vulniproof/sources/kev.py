"""CISA Known Exploited Vulnerabilities catalog (official JSON feed)."""

from __future__ import annotations

from vulniproof.http import HttpClient

NAME = "kev"
URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
ATTRIBUTION = (
    "CISA Known Exploited Vulnerabilities Catalog (https://www.cisa.gov/known-exploited-vulnerabilities-catalog)"
)


def fetch(http: HttpClient) -> tuple[dict[str, str], str]:
    """Returns (CVE id -> date added, catalog release date)."""
    feed = http.get_json(URL)
    entries = {str(v["cveID"]): str(v.get("dateAdded", "")) for v in feed.get("vulnerabilities", [])}
    if not entries:
        raise ValueError("KEV feed has no entries")
    return entries, str(feed.get("dateReleased", ""))
