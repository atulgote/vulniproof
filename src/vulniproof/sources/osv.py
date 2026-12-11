"""OSV (https://osv.dev): advisories for PyPI, including GitHub, PyPA and malicious-package (MAL-) records."""

from __future__ import annotations

import concurrent.futures
from typing import Any

from vulniproof.http import HttpClient
from vulniproof.model import Component

NAME = "osv"
QUERYBATCH = "https://api.osv.dev/v1/querybatch"
QUERY = "https://api.osv.dev/v1/query"
VULN = "https://api.osv.dev/v1/vulns/{}"
BATCH = 500
ATTRIBUTION = "OSV (https://osv.dev); each record keeps the licence of its upstream database"

Key = tuple[str, str, str]


def lookup(components: list[Component], http: HttpClient) -> tuple[dict[Key, list[str]], dict[str, Any]]:
    """Returns (component key -> advisory ids, advisory id -> full OSV record)."""
    hits = ids(sorted({(c.ecosystem, c.name, c.version) for c in components}), http)
    all_ids = sorted({i for v in hits.values() for i in v})
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        details = dict(zip(all_ids, pool.map(lambda i: http.get_json(VULN.format(i)), all_ids), strict=True))
    return hits, details


def ids(keys: list[Key], http: HttpClient) -> dict[Key, list[str]]:
    """Advisory ids per (ecosystem, name, version), without the records (also `advise`'s clean check of candidate
    versions). A key with no advisory is absent."""
    asks = [(key, version) for key in keys for version in query_versions(key)]
    found: dict[Key, set[str]] = {}
    for start in range(0, len(asks), BATCH):
        chunk = asks[start : start + BATCH]
        queries = [{"package": {"ecosystem": e, "name": n}, "version": v} for (e, n, _), v in chunk]
        res = http.post_json(QUERYBATCH, {"queries": queries})
        results = res.get("results", [])
        if len(results) != len(chunk):
            raise ValueError(f"OSV returned {len(results)} results for {len(chunk)} queries")
        for (key, _), query, result in zip(chunk, queries, results, strict=True):
            got = [v["id"] for v in result.get("vulns", [])]
            token = result.get("next_page_token")
            while token:  # a package with very many advisories is paged
                page = http.post_json(QUERY, {**query, "page_token": token})
                got += [v["id"] for v in page.get("vulns", [])]
                token = page.get("next_page_token")
            if got:
                found.setdefault(key, set()).update(got)
    return {key: sorted(v) for key, v in found.items()}


def query_versions(key: Key) -> list[str]:
    """The versions to ask OSV about for one component. A PyPI version with a local label (PEP 440, such as
    torch 2.6.0+cpu) is a build of the public release 2.6.0, but OSV matches an advisory that lists exact
    versions only against the public string; so the public version is asked as well and both answers count."""
    ecosystem, _, version = key
    public = version.split("+", 1)[0]
    if ecosystem == "PyPI" and public and public != version:
        return [version, public]
    return [version]


def malicious_everywhere(name: str, http: HttpClient, ecosystem: str = "PyPI") -> list[dict[str, Any]]:
    """MAL- records that cover every version of a package (introduced 0, never fixed). Used on the names a
    user asks to install, before pip is called. A record about single compromised releases is left to the
    check of the resolved versions."""
    query: dict[str, Any] = {"package": {"ecosystem": ecosystem, "name": name}}
    ids: list[str] = []
    while True:
        page = http.post_json(QUERY, query)
        ids += [v["id"] for v in page.get("vulns", []) if str(v.get("id", "")).startswith("MAL-")]
        token = page.get("next_page_token")
        if not token:
            break
        query = {**query, "page_token": token}
    out = []
    for vid in sorted(set(ids)):
        record = http.get_json(VULN.format(vid))
        for affected in record.get("affected") or []:
            ranges = affected.get("ranges") or []
            if any(
                [e.get("introduced") for e in r.get("events") or []] == ["0"]
                and not any("fixed" in e or "last_affected" in e for e in r.get("events") or [])
                for r in ranges
            ):
                out.append(record)
                break
    return out
