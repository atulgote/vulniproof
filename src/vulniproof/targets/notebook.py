"""Jupyter notebooks (A5): `!pip install` / `%pip install` / `uv pip install` lines in code cells are
dependencies too. Each requirement becomes a component (checked against OSV and by A1); each install line is
also noted, because a notebook that installs its own packages is not pinned by any lock file."""

from __future__ import annotations

import json
import re
import shlex

from vulniproof.model import Component, Issue
from vulniproof.pipargs import requirement_args
from vulniproof.targets import Inventory, TargetError, read_text
from vulniproof.targets.spec import from_requirement

KIND = "notebook"
_SHELL = re.compile(r"^\s*(?:!|%)")


def cells(text: str) -> list[tuple[int, str]]:
    """(cell number counted from 1, source) of every code cell. An empty file (a placeholder) has none."""
    if not text.strip():
        return []
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as exc:
        raise TargetError(f"not a notebook ({exc.msg})") from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("cells"), list):
        raise TargetError("not a notebook (no cell list)")
    out = []
    for n, cell in enumerate(doc["cells"], 1):
        if isinstance(cell, dict) and cell.get("cell_type") == "code":
            src = cell.get("source", "")
            out.append((n, "".join(src) if isinstance(src, list) else str(src)))
    return out


def install_args(line: str) -> list[str] | None:
    """The pip arguments of a shell or magic install line, or None when it is not one."""
    if not _SHELL.match(line):
        return None
    try:
        words = shlex.split(_SHELL.sub("", line, count=1).split("#", 1)[0].split("&&", 1)[0])
    except ValueError:
        return None
    for i, w in enumerate(words[:-1]):
        if (w == "pip" or re.fullmatch(r"pip3(?:\.\d+)?", w)) and words[i + 1] == "install":
            return words[i + 2 :]
    return None


def python_source(source: str) -> str:
    """The cell with shell and magic lines blanked, so it parses as Python and keeps its line numbers."""
    lines = source.splitlines()
    return "\n".join("" if _SHELL.match(ln) else ln for ln in lines)


def inventory(path: str, root: str) -> Inventory:
    import os

    rel = os.path.relpath(path, root).replace(os.sep, "/")
    inv = Inventory()
    for n, source in cells(read_text(path)):
        for line in source.splitlines():
            args = install_args(line)
            if args is None:
                continue
            reqs = requirement_args(args, local_paths=False)
            for text in reqs:
                item = from_requirement(text, rel, None)
                (inv.components if isinstance(item, Component) else inv.unchecked).append(item)  # type: ignore[arg-type]
            inv.issues.append(
                Issue(
                    check="A5",
                    code="notebook-install",
                    level="note",
                    package=", ".join(reqs) or "pip install",
                    locations=[rel],
                    message=f"the notebook installs packages itself (cell {n})",
                    suggestion="list them, pinned, in a requirements or lock file",
                )
            )
    return inv
