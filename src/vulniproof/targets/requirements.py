"""requirements*.txt (pip format), with -r / -c includes."""

from __future__ import annotations

import os

from vulniproof.model import Component
from vulniproof.targets import Inventory, TargetError, read_text
from vulniproof.targets.spec import from_requirement

KIND = "requirements"
MAX_DEPTH = 10


def logical_lines(text: str) -> list[tuple[int, str]]:
    """Joins backslash continuations and drops comments; keeps the first physical line number."""
    out: list[tuple[int, str]] = []
    buf, start = "", 0
    for no, raw in enumerate(text.splitlines(), 1):
        line = raw.split(" #", 1)[0].split("\t#", 1)[0]
        if line.lstrip().startswith("#"):
            line = ""
        if not buf:
            start = no
        if line.rstrip().endswith("\\"):
            buf += line.rstrip()[:-1] + " "
            continue
        buf += line
        if buf.strip():
            out.append((start, buf.strip()))
        buf = ""
    if buf.strip():
        out.append((start, buf.strip()))
    return out


def inventory(path: str, root: str, _seen: frozenset[str] = frozenset(), _depth: int = 0) -> Inventory:
    real = os.path.realpath(path)
    if real in _seen or _depth > MAX_DEPTH:
        raise TargetError(f"{path}: include loop or more than {MAX_DEPTH} nested -r files")
    seen = _seen | {real}
    rel = os.path.relpath(path, root).replace(os.sep, "/")
    inv = Inventory()
    for no, line in logical_lines(read_text(path)):
        if line.startswith(("-r ", "-c ", "--requirement", "--constraint")):
            target = line.split(None, 1)[1].strip() if " " in line else line.split("=", 1)[1]
            sub = inventory(os.path.join(os.path.dirname(path), target), root, seen, _depth + 1)
            inv.components += sub.components
            inv.unchecked += sub.unchecked
            continue
        if line.startswith("-"):
            continue  # -e / --index-url / --hash on its own line etc.: not a requirement
        spec = line.split(" --hash", 1)[0].split(" -", 1)[0].strip()
        item = from_requirement(spec, rel, no)
        (inv.components if isinstance(item, Component) else inv.unchecked).append(item)  # type: ignore[arg-type]
    return inv
