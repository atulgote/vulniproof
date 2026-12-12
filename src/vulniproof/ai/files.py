"""Files the A3-A6 checks read: Python code, notebooks, model files, .env files and service start scripts.
Same skip rules as target discovery (no venvs, caches, node_modules, symlinks); nothing is imported or run."""

from __future__ import annotations

import fnmatch
import os
from collections.abc import Iterator

from vulniproof.targets import venv
from vulniproof.targets.discover import SKIP_DIRS, is_store

MODEL_EXT = {".pkl", ".pickle", ".pt", ".pth", ".ckpt", ".joblib", ".bin"}
SERVICE_GLOBS = ("dockerfile*", "*.dockerfile", "*.sh", "*.yml", "*.yaml", "procfile", "makefile", "*.ps1", "*.cmd",
                 "*.bat", "*.service")  # fmt: skip


def kind_of(name: str) -> str | None:
    low = name.lower()
    ext = os.path.splitext(low)[1]
    if low == ".env" or low.startswith(".env.") or low.endswith(".env"):
        return "env"
    if ext == ".py":
        return "python"
    if ext == ".ipynb":
        return "notebook"
    if ext in MODEL_EXT:
        return "model"
    if any(fnmatch.fnmatch(low, g) for g in SERVICE_GLOBS):
        return "service"
    return None


def walk(path: str, exclude: list[str] | None = None) -> Iterator[tuple[str, str, str]]:
    """(kind, full path, path relative to the root with '/' separators), in a stable order."""
    if os.path.isfile(path):
        kind = kind_of(os.path.basename(path))
        if kind:
            yield kind, path, os.path.basename(path)
        return
    skip = {os.path.normcase(os.path.normpath(os.path.join(path, e))) for e in exclude or []}
    for dirpath, dirnames, filenames in os.walk(path):
        dirnames[:] = [
            d
            for d in sorted(dirnames)
            if d not in SKIP_DIRS
            and not os.path.islink(os.path.join(dirpath, d))
            and os.path.normcase(os.path.normpath(os.path.join(dirpath, d))) not in skip
            and not venv.is_venv(os.path.join(dirpath, d))
            and not is_store(os.path.join(dirpath, d))
        ]
        for name in sorted(filenames):
            full = os.path.join(dirpath, name)
            kind = kind_of(name)
            if kind and not os.path.islink(full) and os.path.normcase(os.path.normpath(full)) not in skip:
                yield kind, full, os.path.relpath(full, path).replace(os.sep, "/")


def any_files(path: str, exclude: list[str] | None = None) -> bool:
    return next(walk(path, exclude), None) is not None
