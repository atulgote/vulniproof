"""An installed virtual environment, read from its *.dist-info metadata (its Python is never run)."""

from __future__ import annotations

import glob
import os
from email.parser import HeaderParser

from vulniproof.model import Component
from vulniproof.names import normalize
from vulniproof.targets import Inventory, TargetError

KIND = "venv"


def is_venv(path: str) -> bool:
    return os.path.isfile(os.path.join(path, "pyvenv.cfg"))


def site_packages(path: str) -> list[str]:
    found = [os.path.join(path, "Lib", "site-packages")]
    found += glob.glob(os.path.join(path, "lib", "python*", "site-packages"))
    found += glob.glob(os.path.join(path, "lib", "pypy*", "site-packages"))
    return [d for d in found if os.path.isdir(d)]


def inventory(path: str, root: str) -> Inventory:
    dirs = site_packages(path)
    if not dirs:
        raise TargetError(f"{path}: has pyvenv.cfg but no site-packages folder")
    rel = os.path.relpath(path, root).replace(os.sep, "/")
    inv = Inventory()
    seen: set[tuple[str, str]] = set()
    for sp in dirs:
        for meta in sorted(glob.glob(os.path.join(sp, "*.dist-info", "METADATA"))):
            with open(meta, encoding="utf-8", errors="replace") as fh:
                headers = HeaderParser().parsestr(fh.read(256 * 1024), headersonly=True)
            name, version = headers.get("Name"), headers.get("Version")
            if not name or not version:
                continue
            key = (normalize(name), version.strip())
            if key not in seen:
                seen.add(key)
                inv.components.append(Component(name=key[0], version=key[1], location=rel))
                inv.requires.setdefault(rel, {})[key[0]] = {
                    "version": key[1],
                    "requires": [r.strip() for r in headers.get_all("Requires-Dist") or []],
                }
    return inv
