"""Compatibility facts of one release, read offline from PyPI answers (architecture §4d).

Every rule here is a fact a package publishes about itself: the Pythons it supports (`Requires-Python`), the
interpreters and platforms its wheels are built for (the wheel file names, PEP 425), whether it is yanked, and its
own requirements (`Requires-Dist`, with environment markers evaluated for the project's Python and platform, not
the Python vulniproof runs on). Nothing is guessed: a missing fact is reported as not known.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import platform as _platform
import sys
from dataclasses import dataclass
from typing import Any

from packaging import tags
from packaging.markers import default_environment
from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.utils import InvalidWheelFilename, parse_wheel_filename
from packaging.version import InvalidVersion, Version

# Named platforms for --platform: (pip / wheel platform tags, marker values). Linux tags are glibc-based manylinux up
# to 2.28 (RHEL 8, Debian 10 and later); give an exact tag such as manylinux_2_34_x86_64 for a newer glibc.
_MARKERS = {
    "windows": {"sys_platform": "win32", "platform_system": "Windows", "os_name": "nt"},
    "linux": {"sys_platform": "linux", "platform_system": "Linux", "os_name": "posix"},
    "macos": {"sys_platform": "darwin", "platform_system": "Darwin", "os_name": "posix"},
}
NAMED = ("windows-x86_64", "windows-arm64", "linux-x86_64", "linux-aarch64", "macos-arm64", "macos-x86_64")
GLIBC_DEFAULT = 28


class PlatformError(ValueError):
    """--platform names no known platform."""


@dataclass(frozen=True)
class Platform:
    name: str
    tags: tuple[str, ...]  # wheel platform tags, best first
    markers: dict[str, str]

    @property
    def foreign(self) -> bool:
        """Named by the user, not taken from this machine (it may still be the same kind of machine)."""
        return not self.name.startswith("this machine")

    @property
    def runs_here(self) -> bool:
        """Files for this platform can be installed on this machine."""
        here = platform(None).markers
        return all(self.markers[k].lower() == here[k].lower() for k in ("sys_platform", "platform_machine"))


def _manylinux(arch: str, glibc: int) -> list[str]:
    out = [f"manylinux_2_{m}_{arch}" for m in range(glibc, 4, -1)]
    legacy = {17: "manylinux2014", 12: "manylinux2010", 5: "manylinux1"}
    out += [f"{name}_{arch}" for m, name in legacy.items() if m <= glibc and (arch == "x86_64" or m == 17)]
    return out


def platform(name: str | None = None) -> Platform:
    """The platform the wheel rule and pip's resolver use. None: this machine."""
    if name is None:
        here = tuple(dict.fromkeys(tags.platform_tags()))
        system = {"win32": "windows", "darwin": "macos"}.get(sys.platform, "linux")
        machine = _platform.machine().lower()
        return Platform(f"this machine ({system}-{machine})", here, {**_MARKERS[system], "platform_machine": machine})
    key = name.strip().lower()
    if key.startswith("manylinux_2_"):  # an exact glibc tag: manylinux_2_34_x86_64 also accepts older ones
        parts = key.split("_")
        if len(parts) >= 4 and parts[2].isdigit():
            arch = "_".join(parts[3:])
            return Platform(
                key, tuple(_manylinux(arch, int(parts[2]))), {**_MARKERS["linux"], "platform_machine": arch}
            )
    if key not in NAMED:
        raise PlatformError(f"--platform {name!r}: use one of {', '.join(NAMED)}, or an exact manylinux_2_N_<arch> tag")
    system, arch = key.split("-")
    if system == "windows":
        plats: tuple[str, ...] = ("win_amd64",) if arch == "x86_64" else ("win_arm64",)
        machine = "AMD64" if arch == "x86_64" else "ARM64"
    elif system == "linux":
        plats, machine = tuple(_manylinux(arch, GLIBC_DEFAULT)), arch
    else:
        plats = tuple(tags.mac_platforms((14, 0), arch))
        machine = arch
    return Platform(key, plats, {**_MARKERS[system], "platform_machine": machine})


def python_tuple(version: str) -> tuple[int, int]:
    parts = version.split(".")
    return int(parts[0]), int(parts[1])


def supported_tags(python: str, plat: Platform) -> frozenset[tags.Tag]:
    """The wheel tags a CPython of this version on this platform installs (PEP 425 order does not matter here)."""
    py = python_tuple(python)
    out = set(tags.cpython_tags(python_version=py, platforms=list(plat.tags)))
    out |= set(tags.compatible_tags(python_version=py, interpreter=f"cp{py[0]}{py[1]}", platforms=list(plat.tags)))
    return frozenset(out)


def marker_env(python: str, plat: Platform) -> dict[str, str]:
    """Environment markers for the project's Python and platform (not vulniproof's own Python)."""
    env: dict[str, str] = {k: str(v) for k, v in default_environment().items()}
    full = python if python.count(".") >= 2 else f"{python}.0"
    env.update(plat.markers)
    env.update(
        {
            "python_version": ".".join(python.split(".")[:2]),
            "python_full_version": full,
            "implementation_name": "cpython",
            "platform_python_implementation": "CPython",
            "implementation_version": full,
            "extra": "",
        }
    )
    return env


@dataclass(frozen=True)
class Release:
    version: str
    requires_python: str | None
    wheels: tuple[frozenset[tags.Tag], ...]
    sdist: bool
    yanked: bool
    uploaded: dt.date | None


def releases(doc: dict[str, Any] | None) -> dict[str, Release]:
    """Release facts from a PyPI JSON project document (https://pypi.org/pypi/<name>/json)."""
    out: dict[str, Release] = {}
    for version, files in ((doc or {}).get("releases") or {}).items():
        if not isinstance(files, list) or not files:
            continue
        rp = next((str(f["requires_python"]) for f in files if isinstance(f, dict) and f.get("requires_python")), None)
        wheels: list[frozenset[tags.Tag]] = []
        sdist = False
        dates: list[dt.date] = []
        live = [f for f in files if isinstance(f, dict) and not f.get("yanked")]
        for f in live:
            fn = str(f.get("filename", ""))
            if fn.endswith(".whl"):
                try:
                    wheels.append(parse_wheel_filename(fn)[3])
                except (InvalidWheelFilename, InvalidVersion):
                    continue
            elif f.get("packagetype") == "sdist" or fn.endswith((".tar.gz", ".zip")):
                sdist = True
            stamp = f.get("upload_time_iso_8601") or f.get("upload_time")
            with contextlib.suppress(ValueError):
                dates.append(dt.date.fromisoformat(str(stamp)[:10]))
        out[version] = Release(version, rp, tuple(wheels), sdist, not live, min(dates, default=None))
    return out


def python_ok(rel: Release, python: str) -> bool:
    """Requires-Python accepts the project's Python (no statement: accepted, as pip does)."""
    if not rel.requires_python:
        return True
    full = python if python.count(".") >= 2 else f"{python}.0"
    try:
        return SpecifierSet(rel.requires_python).contains(full, prereleases=True)
    except (InvalidSpecifier, InvalidVersion):
        return True  # pip ignores a broken Requires-Python too


def wheel_ok(rel: Release, supported: frozenset[tags.Tag]) -> str:
    """'wheel': a wheel installs here. 'sdist': only a source archive (it would be built: package code runs).
    'none': no file for this Python and platform."""
    if any(t & supported for t in rel.wheels):
        return "wheel"
    return "sdist" if rel.sdist else "none"


def requirement(text: str) -> Requirement | None:
    try:
        return Requirement(text)
    except InvalidRequirement:
        return None


def applies(req: Requirement, env: dict[str, str]) -> bool:
    """The requirement applies on the project's Python and platform with no extra asked for."""
    if req.marker is None:
        return True
    try:
        return bool(req.marker.evaluate(env))
    except Exception:  # an unknown marker variable: count it as applying (the safe reading)
        return True


def fits(spec: str | SpecifierSet, version: str) -> bool:
    try:
        s = spec if isinstance(spec, SpecifierSet) else SpecifierSet(spec)
        return s.contains(Version(version), prereleases=True)
    except (InvalidSpecifier, InvalidVersion):
        return False


def change(old: str, new: str) -> str | None:
    """patch | minor | MAJOR, by the first release number that differs (0.x: a minor step is MAJOR, as semver)."""
    try:
        a, b = Version(old), Version(new)
    except InvalidVersion:
        return None
    ra, rb = (*a.release, 0, 0), (*b.release, 0, 0)
    if ra[0] != rb[0] or (ra[0] == 0 and ra[1] != rb[1]):
        return "MAJOR"
    return "minor" if ra[1] != rb[1] else "patch"


def vkey(version: str) -> Version | None:
    try:
        return Version(version)
    except InvalidVersion:
        return None
