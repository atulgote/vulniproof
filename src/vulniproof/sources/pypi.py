"""PyPI JSON API (https://docs.pypi.org/api/json/): does a project exist, when was it first uploaded, which
versions exist and which are yanked. Only names go out; nothing is downloaded or run."""

from __future__ import annotations

import datetime as dt
import urllib.parse
from dataclasses import dataclass, field
from typing import Any

from vulniproof.http import HttpClient, HttpError

NAME = "pypi"
URL = "https://pypi.org/pypi/{}/json"
ATTRIBUTION = "PyPI JSON API (https://pypi.org)"


@dataclass(frozen=True)
class Release:
    uploaded: dt.date | None
    yanked: bool


@dataclass(frozen=True)
class Project:
    name: str
    latest: str | None
    releases: dict[str, Release] = field(default_factory=dict)

    @property
    def first_upload(self) -> dt.date | None:
        return min((r.uploaded for r in self.releases.values() if r.uploaded), default=None)

    @property
    def newest_upload(self) -> dt.date | None:
        return max((r.uploaded for r in self.releases.values() if r.uploaded and not r.yanked), default=None)


def trim(doc: dict[str, Any]) -> dict[str, Any]:
    """Only what vulniproof reads, one entry per version: the earliest upload time of its files, and whether
    every file is yanked (also the form the test recordings keep)."""
    info = doc.get("info") or {}
    releases = {}
    for version, files in (doc.get("releases") or {}).items():
        times = sorted(str(f.get("upload_time_iso_8601")) for f in files if f.get("upload_time_iso_8601"))
        yanked = bool(files) and all(bool(f.get("yanked")) for f in files)
        releases[version] = [{"upload_time_iso_8601": times[0] if times else None, "yanked": yanked}] if files else []
    return {"info": {"name": info.get("name"), "version": info.get("version")}, "releases": releases}


def _date(text: object) -> dt.date | None:
    try:
        return dt.date.fromisoformat(str(text)[:10])
    except ValueError:
        return None


def parse(doc: dict[str, Any]) -> Project:
    doc = trim(doc)
    releases = {}
    for version, files in doc["releases"].items():
        dates = [d for f in files if (d := _date(f["upload_time_iso_8601"]))]
        releases[version] = Release(min(dates, default=None), bool(files) and all(f["yanked"] for f in files))
    return Project(name=str(doc["info"]["name"] or ""), latest=doc["info"]["version"], releases=releases)


def project(name: str, http: HttpClient) -> Project | None:
    """None: no such project on PyPI (HTTP 404). Other failures raise HttpError."""
    try:
        doc = http.get_json(URL.format(urllib.parse.quote(name, safe="")))
    except HttpError as exc:
        if exc.status == 404:
            return None
        raise
    return parse(doc)
