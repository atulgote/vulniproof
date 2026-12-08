"""OSV records -> findings: one per package, version and canonical id; highest severity kept with its source."""

from __future__ import annotations

import re
from typing import Any

from vulniproof.model import Component, Cvss, Finding, Severity
from vulniproof.names import next_fix, normalize

_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def canonical(vid: str, aliases: list[str]) -> str:
    ids = [vid, *aliases]
    for prefix in ("CVE-", "GHSA-"):
        hits = sorted(a for a in ids if a.startswith(prefix))
        if hits:
            return hits[0]
    return vid


def fixed_versions(record: dict[str, Any], package: str) -> list[str]:
    out: set[str] = set()
    for affected in record.get("affected") or []:
        name = (affected.get("package") or {}).get("name", "")
        if normalize(str(name)) != package:
            continue
        for rng in affected.get("ranges") or []:
            if rng.get("type") not in ("ECOSYSTEM", "SEMVER"):
                continue
            for event in rng.get("events") or []:
                fixed = event.get("fixed")
                if isinstance(fixed, str) and fixed:
                    out.add(fixed)
    return sorted(out)


def severity_of(record: dict[str, Any]) -> tuple[Severity, str | None]:
    vid = str(record.get("id", ""))
    if vid.startswith("MAL-"):
        return Severity.CRITICAL, "osv-malicious"
    stated = Severity.parse((record.get("database_specific") or {}).get("severity"))
    if stated is not Severity.UNKNOWN:
        return stated, "ghsa" if vid.startswith("GHSA-") else "osv"
    return Severity.UNKNOWN, None


def clean(text: str, limit: int = 300) -> str:
    return _CONTROL.sub(" ", text).strip()[:limit]


def merge(components: list[Component], hits: dict[Any, list[str]], details: dict[str, Any]) -> list[Finding]:
    found: dict[tuple[str, str, str, str], Finding] = {}
    for comp in components:
        for vid in hits.get((comp.ecosystem, comp.name, comp.version), []):
            record = details[vid]
            aliases = [str(a) for a in record.get("aliases") or []]
            cid = canonical(vid, aliases)
            key = (comp.ecosystem, comp.name, comp.version, cid)
            f = found.get(key)
            if f is None:
                f = Finding(id=cid, ecosystem=comp.ecosystem, package=comp.name, version=comp.version)
                found[key] = f
            f.aliases = sorted({*f.aliases, vid, *aliases} - {cid})
            sev, src = severity_of(record)
            if sev.rank > f.severity.rank:
                f.severity, f.severity_source = sev, src
            if vid.startswith("MAL-"):
                f.malicious = True
            for s in record.get("severity") or []:
                c = Cvss(type=str(s.get("type", "")), vector=str(s.get("score", "")))
                if c not in f.cvss:
                    f.cvss.append(c)
            f.fixed_versions = sorted({*f.fixed_versions, *fixed_versions(record, comp.name)})
            f.locations = sorted({*f.locations, comp.location})
            f.pinned = f.pinned and comp.pinned
            f.sources = sorted({*f.sources, "osv"})
            published = str(record.get("published") or "")[:10] or None
            if published and (f.published is None or published < f.published):
                f.published = published
            if not f.summary:
                f.summary = clean(str(record.get("summary") or record.get("details") or ""))
    out = list(found.values())
    for f in out:
        f.next_fix = next_fix(f.version, f.fixed_versions)
    return sorted(out, key=lambda f: (not f.malicious, -f.severity.rank, f.package, f.version, f.id))
