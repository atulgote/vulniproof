"""The compatibility matrix in force and the support horizon (architecture §4c).

A fix must not break what runs today, and must not land on a release line whose end of life or end of support comes
before the next finding. So:

- `load_matrix`: the project's `vulniproof-matrix.toml` (or `--matrix FILE`): which packages move together (groups),
  when the owner finished it (`finalized`) and when it must be reviewed again (`review_by`). Read offline. A missing
  `finalized` or a passed `review_by` marks the matrix NOT READY: the fix order is shown, but is not a plan to act on.
- `lookup` (`--horizon`, online): the release line of every finding's package from PyPI (CURRENT / WATCH / STALE), and
  the end of life of each scanned environment's Python from endoflife.date, with plan_by = eol - 90 days.

Nothing here changes a finding's severity, deadline or policy result, or the exit code.
"""

from __future__ import annotations

import configparser
import datetime as dt
import hashlib
import os
import tomllib
from typing import Any

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

from vulniproof.http import HttpClient
from vulniproof.model import Horizon, MatrixGroup, MatrixInfo, MatrixResource, Runtime, ScanResult, SourceInfo
from vulniproof.names import normalize

MATRIX_FILE = "vulniproof-matrix.toml"
PYPI = "https://pypi.org/pypi/{name}/json"
# API v1 (the v0 paths /api/{product}/{cycle}.json are deprecated); the API is MIT-licensed (its OpenAPI `info`)
EOL = "https://endoflife.date/api/v1/products/{product}/releases/{cycle}"
STALE_AFTER_DAYS = 180
LEAD_DAYS = 90


class MatrixError(Exception):
    """The matrix file cannot be read or has a wrong value: the scan stops with exit 2 (never silently ignored)."""


def _date(value: object, key: str) -> dt.date | None:
    if value is None:
        return None
    if isinstance(value, dt.datetime):
        return value.date()
    if isinstance(value, dt.date):
        return value
    if isinstance(value, str):
        try:
            return dt.date.fromisoformat(value)
        except ValueError:
            pass
    raise MatrixError(f"{key}: a date (YYYY-MM-DD) is needed, got {value!r}")


def load_matrix(path: str, today: dt.date) -> MatrixInfo:
    """Read and check the matrix file. Unknown keys are refused (a typo must not drop a group silently)."""
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
        data: dict[str, Any] = tomllib.loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise MatrixError(f"{path}: {exc}") from exc
    unknown = set(data) - {"finalized", "review_by", "groups", "holds", "resources"}
    if unknown:
        raise MatrixError(
            f"{path}: unknown key(s) {', '.join(sorted(unknown))} (finalized, review_by, groups, holds, resources)"
        )
    finalized, review_by = _date(data.get("finalized"), "finalized"), _date(data.get("review_by"), "review_by")
    groups: dict[str, MatrixGroup] = {}
    table = data.get("groups", {})
    if not isinstance(table, dict):
        raise MatrixError(f"{path}: [groups] must be a table of groups")
    for name, g in table.items():
        if not isinstance(g, dict) or set(g) - {"packages", "locations"}:
            raise MatrixError(f"{path}: groups.{name}: only 'packages' and 'locations' are allowed")
        pkgs, locs = g.get("packages"), g.get("locations", [])
        if not isinstance(pkgs, list) or len(pkgs) < 2 or not all(isinstance(p, str) and p for p in pkgs):
            raise MatrixError(f"{path}: groups.{name}.packages: two or more package names are needed")
        if not isinstance(locs, list) or not all(isinstance(x, str) for x in locs):
            raise MatrixError(f"{path}: groups.{name}.locations: a list of paths is needed")
        groups[name] = MatrixGroup(packages=sorted({normalize(p) for p in pkgs}), locations=locs)
    holds = _holds(path, data.get("holds", {}))
    resources = _resources(path, data.get("resources", {}))
    not_ready = []
    if finalized is None:
        not_ready.append("not finalized: the owner has not accepted the matrix (set `finalized` when done)")
    if review_by is None:
        not_ready.append("no `review_by` date: the matrix is never reviewed again")
    elif review_by < today:
        not_ready.append(f"the review was due {review_by}: re-check the groups and the horizon, then move `review_by`")
    return MatrixInfo(
        path=path.replace(os.sep, "/"),
        sha256=hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest(),
        finalized=str(finalized) if finalized else None,
        review_by=str(review_by) if review_by else None,
        days_to_review=(review_by - today).days if review_by else None,
        ready=not not_ready,
        not_ready=not_ready,
        groups=groups,
        holds=holds,
        resources=resources,
    )


def _range(path: str, key: str, value: object) -> str:
    if not isinstance(value, str) or not value.strip():
        raise MatrixError(f'{path}: {key}: a version range is needed, e.g. "<2" or ">=14,<18"')
    try:
        SpecifierSet(value)
    except InvalidSpecifier as exc:
        raise MatrixError(f"{path}: {key}: not a version range: {value!r}") from exc
    return value.strip()


def _holds(path: str, table: object) -> dict[str, str]:
    """[holds]: package = "range" the owner keeps it in (advise recommends nothing outside it)."""
    if not isinstance(table, dict):
        raise MatrixError(f'{path}: [holds] must be a table of package = "range"')
    return {normalize(name): _range(path, f"holds.{name}", value) for name, value in table.items()}


def _resources(path: str, table: object) -> dict[str, MatrixResource]:
    """[resources.<name>]: version, product (endoflife.date), needs = {other = "range"}, note."""
    if not isinstance(table, dict):
        raise MatrixError(f"{path}: [resources] must be a table of resources")
    out: dict[str, MatrixResource] = {}
    for name, r in table.items():
        where = f"resources.{name}"
        if not isinstance(r, dict) or set(r) - {"version", "product", "needs", "note"}:
            raise MatrixError(f"{path}: {where}: only 'version', 'product', 'needs' and 'note' are allowed")
        version, product, note = r.get("version"), r.get("product"), r.get("note", "")
        if not isinstance(version, str) or not version.strip():
            raise MatrixError(f"{path}: {where}.version: the version in use is needed (a string)")
        if product is not None and (not isinstance(product, str) or not product.strip()):
            raise MatrixError(f"{path}: {where}.product: an endoflife.date product id is needed, e.g. postgresql")
        if not isinstance(note, str):
            raise MatrixError(f"{path}: {where}.note: text is needed")
        needs = r.get("needs", {})
        if not isinstance(needs, dict):
            raise MatrixError(f'{path}: {where}.needs: a table of resource = "range" is needed')
        out[name] = MatrixResource(
            version=version.strip(),
            product=product.strip() if isinstance(product, str) else None,
            needs={other: _range(path, f"{where}.needs.{other}", value) for other, value in needs.items()},
            note=note,
        )
    for name, r in out.items():
        for other in r.needs:
            if other not in out:
                raise MatrixError(f"{path}: resources.{name}.needs.{other}: no resource named {other!r} in the matrix")
    return out


def group_names(matrix: MatrixInfo | None, location: str, package: str) -> list[str]:
    """The groups that apply at a location and hold the package (its members move in the same step)."""
    if matrix is None:
        return []
    return [
        n for n, g in matrix.groups.items() if package in g.packages and (not g.locations or location in g.locations)
    ]


def group_sets(matrix: MatrixInfo | None, location: str) -> list[list[str]]:
    """The groups that apply at a location (a group without locations applies everywhere)."""
    if matrix is None:
        return []
    return [g.packages for g in matrix.groups.values() if not g.locations or location in g.locations]


# ---------------------------------------------------------------- line status (PyPI)


def _line(v: Version) -> tuple[int, ...]:
    return (0, v.minor) if v.major == 0 else (v.major,)


def line_status(doc: dict[str, Any], version: str, today: dt.date, stale_after: int = STALE_AFTER_DAYS) -> Horizon:
    """The line facts of `version` from a PyPI JSON document. Pre-releases count only for a pre-release train; yanked
    files never count."""
    try:
        cur = Version(version)
    except InvalidVersion:
        return Horizon(status="UNKNOWN", note=f"not a PEP 440 version: {version}")
    rel: dict[Version, dt.date] = {}
    releases = doc.get("releases") if isinstance(doc, dict) else None
    for v, files in (releases or {}).items():
        try:
            parsed = Version(v)
        except InvalidVersion:
            continue
        live = [f for f in files or [] if isinstance(f, dict) and not f.get("yanked") and f.get("upload_time")]
        if not live or (parsed.is_prerelease and not cur.is_prerelease):
            continue
        rel[parsed] = min(dt.date.fromisoformat(str(f["upload_time"])[:10]) for f in live)
    if not rel:
        return Horizon(status="UNKNOWN", note="no releases on PyPI")
    same = [v for v in rel if _line(v) == _line(cur)]
    newest = max(rel)
    last = max(same) if same else None
    out = Horizon(
        line=".".join(map(str, _line(cur))) + (".x" if cur.major > 0 else ""),
        line_last=f"{last} ({rel[last]})" if last else "",
        newer=str(newest) if _line(newest) != _line(cur) else None,
        status="CURRENT",
    )
    if out.newer:
        age = (today - rel[last]).days if last else 10**6
        out.status = "STALE" if age > stale_after else "WATCH"
        out.note = "the next fix can only come from a line move" if out.status == "STALE" else "a newer line exists"
    return out


# ---------------------------------------------------------------- runtime end of life


def venv_python(path: str) -> str | None:
    """The Python release cycle (3.11) of a virtual environment, from its pyvenv.cfg (venv: version; virtualenv:
    version_info). Read as text; the environment's Python is never run."""
    full = venv_python_full(path)
    return ".".join(full.split(".")[:2]) if full else None


def venv_python_full(path: str) -> str | None:
    """The environment's Python as major.minor[.micro] (3.11.9), from pyvenv.cfg; None: not stated."""
    cp = configparser.ConfigParser()
    try:
        with open(os.path.join(path, "pyvenv.cfg"), encoding="utf-8") as fh:
            cp.read_string("[v]\n" + fh.read())
    except (OSError, configparser.Error):
        return None
    raw = cp.get("v", "version", fallback=None) or cp.get("v", "version_info", fallback=None)
    parts = (raw or "").strip().split(".")
    if len(parts) < 2 or not parts[0].isdigit() or not parts[1].isdigit():
        return None
    micro = parts[2] if len(parts) > 2 and parts[2].isdigit() else None
    return ".".join([parts[0], parts[1], *([micro] if micro else [])])


def _day(value: object) -> dt.date | None:
    try:
        return dt.date.fromisoformat(value) if isinstance(value, str) else None
    except ValueError:
        return None


def runtime(doc: dict[str, Any], cycle: str, location: str, today: dt.date) -> Runtime:
    """A release cycle from endoflife.date API v1 (`{"result": {"isEol", "eolFrom", "eoasFrom", "latest": {"name"}}}`).
    `isEol` true counts even without a date; a cycle with no end-of-life date is `supported` with plan_by unknown."""
    rel = doc.get("result") if isinstance(doc, dict) else None
    rel = rel if isinstance(rel, dict) else {}
    eol, sup = _day(rel.get("eolFrom")), _day(rel.get("eoasFrom"))
    plan_by = eol - dt.timedelta(days=LEAD_DAYS) if eol else None
    if rel.get("isEol") is True or (eol and eol <= today):
        status = "EOL"
    elif plan_by and plan_by <= today:
        status = "DUE"
    else:
        status = "supported"
    latest = rel.get("latest")
    return Runtime(
        name="python",
        version=cycle,
        location=location,
        eol=str(eol) if eol else None,
        support=str(sup) if sup else None,
        plan_by=str(plan_by) if plan_by else None,
        latest=str(latest["name"]) if isinstance(latest, dict) and latest.get("name") else None,
        status=status,
        note="" if eol or rel.get("isEol") is True else "no end-of-life date known",
    )


def lookup(result: ScanResult, client: HttpClient, roots: list[str], today: dt.date) -> None:
    """`--horizon`: fills `finding.horizon` (PyPI) and `result.runtimes` (venv targets' Python, endoflife.date).
    A failed look-up is shown (UNKNOWN + a failed source), never a silent CURRENT."""
    failed: list[str] = []
    docs: dict[str, Any] = {}
    for f in result.findings:
        if f.ecosystem != "PyPI":
            continue
        if f.package not in docs:
            try:
                docs[f.package] = client.get_json(PYPI.format(name=f.package))
            except Exception as exc:
                docs[f.package] = None
                failed.append(f"PyPI {f.package}: {exc}")
        doc = docs[f.package]
        f.horizon = (
            line_status(doc, f.version, today)
            if doc is not None
            else Horizon(status="UNKNOWN", note="PyPI look-up failed")
        )
    for t in result.targets:
        if t.kind != "venv":
            continue
        cycle = next((c for r in roots if (c := venv_python(os.path.join(r, t.path)))), None)
        if cycle is None:
            result.runtimes.append(
                Runtime(
                    name="python", version="unknown", location=t.path, status="UNKNOWN", note="no version in pyvenv.cfg"
                )
            )
            continue
        try:
            rt = runtime(client.get_json(EOL.format(product="python", cycle=cycle)), cycle, t.path, today)
        except Exception as exc:
            failed.append(f"endoflife.date python {cycle}: {exc}")
            rt = Runtime(name="python", version=cycle, location=t.path, status="UNKNOWN", note="look-up failed")
        result.runtimes.append(rt)
    result.sources.append(
        SourceInfo(
            name="horizon",
            status="failed" if failed else "ok",
            detail="; ".join(failed) if failed else "PyPI release lines, endoflife.date",
            fetched_at=dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
        )
    )
