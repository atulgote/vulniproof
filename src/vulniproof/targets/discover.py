"""Find what to scan under a path: requirement files, pyproject.toml, lock files, notebooks and virtual
environments."""

from __future__ import annotations

import fnmatch
import os

from vulniproof.targets import lockfile, venv

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "__pycache__", ".tox", ".nox", ".mypy_cache",
    ".pytest_cache", ".ruff_cache", "site-packages", "dist", "build", ".eggs", ".ipynb_checkpoints",
}  # fmt: skip


def is_store(path: str) -> bool:
    """vulniproof's own project folder (architecture AD-22): never scanned."""
    return os.path.basename(path) == "vulniproof" and (
        os.path.isfile(os.path.join(path, "settings.toml")) or os.path.isdir(os.path.join(path, "runs"))
    )


def kind_of_file(name: str) -> str | None:
    if name == "pyproject.toml":
        return "pyproject"
    if lockfile.is_lockfile(name):
        return "lockfile"
    if name.lower().endswith(".ipynb"):
        return "notebook"
    if fnmatch.fnmatch(name.lower(), "*requirements*.txt") or fnmatch.fnmatch(name.lower(), "*constraints*.txt"):
        return "requirements"
    return None


def discover(path: str, exclude: list[str] | None = None) -> list[tuple[str, str]]:
    """Returns (kind, path) pairs in a stable order. `exclude`: paths relative to `path` that are skipped."""
    if os.path.isfile(path):
        return [(kind_of_file(os.path.basename(path)) or "requirements", path)]
    if venv.is_venv(path):
        return [("venv", path)]
    skip = {os.path.normcase(os.path.normpath(os.path.join(path, e))) for e in exclude or []}
    found: list[tuple[str, str]] = []
    for dirpath, dirnames, filenames in os.walk(path):
        keep = []
        for d in sorted(dirnames):
            full = os.path.join(dirpath, d)
            if (
                d in SKIP_DIRS
                or os.path.islink(full)
                or os.path.normcase(os.path.normpath(full)) in skip
                or is_store(full)
            ):
                continue
            if venv.is_venv(full):
                found.append(("venv", full))
                continue
            keep.append(d)
        dirnames[:] = keep
        in_requirements_dir = os.path.basename(dirpath).lower() == "requirements"
        for name in sorted(filenames):
            kind: str | None = kind_of_file(name) or (
                "requirements" if in_requirements_dir and name.endswith(".txt") else None
            )
            full = os.path.join(dirpath, name)
            if kind and os.path.normcase(os.path.normpath(full)) not in skip:
                found.append((kind, full))
    return found
