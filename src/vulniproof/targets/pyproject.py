"""pyproject.toml: [project] dependencies + every optional extra, [dependency-groups], [build-system] requires."""

from __future__ import annotations

import os
import tomllib
from typing import Any

from vulniproof.model import Component
from vulniproof.targets import Inventory, TargetError, read_text
from vulniproof.targets.spec import from_requirement

KIND = "pyproject"


def _line_of(text: str, spec: str) -> int | None:
    for no, line in enumerate(text.splitlines(), 1):
        if spec in line:
            return no
    return None


def requirement_strings(data: dict[str, Any]) -> list[str]:
    out: list[str] = []
    project = data.get("project") or {}
    out += [s for s in project.get("dependencies") or [] if isinstance(s, str)]
    for extra in (project.get("optional-dependencies") or {}).values():
        out += [s for s in extra or [] if isinstance(s, str)]
    for group in (data.get("dependency-groups") or {}).values():
        out += [s for s in group or [] if isinstance(s, str)]  # {include-group = ...} tables are skipped
    out += [s for s in (data.get("build-system") or {}).get("requires") or [] if isinstance(s, str)]
    return out


def inventory(path: str, root: str) -> Inventory:
    text = read_text(path)
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise TargetError(f"{path}: not valid TOML ({exc})") from exc
    rel = os.path.relpath(path, root).replace(os.sep, "/")
    inv = Inventory()
    for spec in requirement_strings(data):
        item = from_requirement(spec, rel, _line_of(text, spec))
        (inv.components if isinstance(item, Component) else inv.unchecked).append(item)  # type: ignore[arg-type]
    return inv
