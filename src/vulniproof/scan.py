"""The scan pipeline: discover -> inventory -> OSV -> merge -> KEV / EPSS -> result."""

from __future__ import annotations

import datetime as dt
import os
from collections.abc import Callable

from vulniproof import __version__
from vulniproof.ai import files
from vulniproof.http import HttpClient, HttpError
from vulniproof.merge import merge
from vulniproof.model import Component, ScanResult, SourceInfo, TargetInfo
from vulniproof.sources import epss, kev, osv
from vulniproof.targets import Inventory, TargetError, discover, lockfile, notebook, pyproject, requirements, venv
from vulniproof.targets.spec import from_requirement

READERS: dict[str, Callable[[str, str], Inventory]] = {
    "requirements": requirements.inventory,
    "pyproject": pyproject.inventory,
    "lockfile": lockfile.inventory,
    "venv": venv.inventory,
    "notebook": notebook.inventory,
}


def _now() -> str:
    return dt.datetime.now(dt.UTC).replace(microsecond=0).isoformat()


def collect(paths: list[str], exclude: list[str] | None = None, *, ai: bool = False) -> ScanResult:
    """Inventory only (no network). `ai`: keep the A5 notebook notes, and a folder holding only files the A3-A6
    checks read (code, models, .env) is not 'nothing to scan'."""
    result = ScanResult(tool_version=__version__, generated_at=_now(), root=", ".join(paths))
    for path in paths:
        if not os.path.exists(path):
            result.errors.append(f"{path}: does not exist")
            continue
        root = path if os.path.isdir(path) else os.path.dirname(os.path.abspath(path))
        targets = discover.discover(path, exclude)
        if not targets and not (ai and files.any_files(path, exclude)):
            result.errors.append(f"{path}: nothing to scan (no requirement, pyproject, lock file or venv found)")
        for kind, target in targets:
            rel = os.path.relpath(target, root).replace(os.sep, "/")
            info = TargetInfo(kind=kind, path=rel)
            try:
                inv = READERS[kind](target, root)
            except (TargetError, OSError) as exc:
                info.error = str(exc)
                result.errors.append(f"{rel}: {exc}")
            else:
                info.components = len(inv.components)
                result.components += inv.components
                result.unchecked += inv.unchecked
                if ai:
                    result.issues += inv.issues
            result.targets.append(info)
    return result


def collect_specs(specs: list[str]) -> ScanResult:
    """`check name==version ...`: requirement strings typed on the command line."""
    result = ScanResult(tool_version=__version__, generated_at=_now(), root="command line")
    for spec in specs:
        item = from_requirement(spec, "command line", None)
        if isinstance(item, Component):
            result.components.append(item)
        else:
            result.unchecked.append(item)
    result.targets.append(TargetInfo(kind="specs", path="command line", components=len(result.components)))
    return result


def evaluate(result: ScanResult, http: HttpClient, *, enrich: bool = True) -> ScanResult:
    """Looks the components up and fills findings. A failed OSV lookup is an error, never 'no findings'."""
    comps = result.components
    try:
        hits, details = osv.lookup(comps, http)
    except (HttpError, ValueError, KeyError) as exc:
        result.sources.append(SourceInfo(name=osv.NAME, status="failed", detail=str(exc)))
        result.errors.append(f"OSV lookup failed, nothing was decided: {exc}")
        return result
    result.sources.append(SourceInfo(name=osv.NAME, status="ok", fetched_at=_now(), detail=osv.ATTRIBUTION))
    result.findings = merge(comps, hits, details)
    if not enrich or not result.findings:
        result.sources += [SourceInfo(name=n, status="skipped") for n in (kev.NAME, epss.NAME)]
        return result
    try:
        catalog, released = kev.fetch(http)
    except (HttpError, ValueError, KeyError) as exc:
        result.sources.append(SourceInfo(name=kev.NAME, status="failed", detail=str(exc)))
    else:
        result.sources.append(SourceInfo(name=kev.NAME, status="ok", fetched_at=_now(), detail=f"catalog {released}"))
        for f in result.findings:
            for cid in (f.id, *f.aliases):
                if cid in catalog:
                    f.kev, f.kev_date_added = True, catalog[cid] or None
                    break
    cves = sorted({c for f in result.findings for c in (f.id, *f.aliases) if c.startswith("CVE-")})
    try:
        scores = epss.fetch(cves, http) if cves else {}
    except (HttpError, ValueError, KeyError) as exc:
        result.sources.append(SourceInfo(name=epss.NAME, status="failed", detail=str(exc)))
    else:
        result.sources.append(SourceInfo(name=epss.NAME, status="ok", fetched_at=_now(), detail=epss.ATTRIBUTION))
        for f in result.findings:
            for cid in (f.id, *f.aliases):
                if cid in scores:
                    f.epss, f.epss_percentile, f.epss_date = (
                        scores[cid][0],
                        scores[cid][1],
                        scores[cid][2] or None,
                    )
                    break
    return result
