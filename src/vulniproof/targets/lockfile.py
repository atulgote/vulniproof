"""Lock files: uv.lock and pylock.toml (PEP 751, written by `pip lock`)."""

from __future__ import annotations

import os
import tomllib

from vulniproof.model import Component, Unchecked
from vulniproof.names import normalize
from vulniproof.targets import Inventory, TargetError, read_text

KIND = "lockfile"


def is_lockfile(name: str) -> bool:
    return name == "uv.lock" or name == "pylock.toml" or (name.startswith("pylock.") and name.endswith(".toml"))


def inventory(path: str, root: str) -> Inventory:
    try:
        data = tomllib.loads(read_text(path))
    except tomllib.TOMLDecodeError as exc:
        raise TargetError(f"{path}: not valid TOML ({exc})") from exc
    rel = os.path.relpath(path, root).replace(os.sep, "/")
    entries = data.get("package") if os.path.basename(path) == "uv.lock" else data.get("packages")
    inv = Inventory()
    for entry in entries or []:
        if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
            continue
        name = normalize(entry["name"])
        source = entry.get("source") or {}
        if isinstance(source, dict) and ({"editable", "virtual", "directory", "path"} & set(source)):
            continue  # uv.lock: the project itself or a local path, not a published package
        if "directory" in entry:
            continue  # pylock.toml: a local directory, not a published package
        version = entry.get("version")
        if isinstance(version, str) and version:
            inv.components.append(Component(name=name, version=version, location=rel))
        else:
            how = "a VCS or archive source" if {"vcs", "archive"} & set(entry) else "no version in the lock file"
            inv.unchecked.append(Unchecked(name=name, location=rel, reason=how))
    return inv
