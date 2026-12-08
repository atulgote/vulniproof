"""vulniproof-decisions.json (schema `decisions/v1`, owner decision 2026-12-08): an optional, committed record of
when a finding was first seen or installed, and of every malicious-package refusal or override. The earliest
entry for a package and advisory starts that finding's deadline clock. 'by' is `git config user.name` only:
never an e-mail address, a login or a machine name."""

from __future__ import annotations

import json
import os
import shutil
import subprocess

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from vulniproof.model import Decision

SCHEMA = "decisions/v1"


class DecisionsError(Exception):
    pass


class DecisionsFile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_: str = Field(SCHEMA, alias="schema")
    decisions: list[Decision] = Field(default_factory=list)


def load(path: str) -> list[Decision]:
    if not os.path.isfile(path):
        return []
    try:
        with open(path, encoding="utf-8") as fh:
            doc = DecisionsFile.model_validate(json.load(fh))
    except (OSError, ValueError, ValidationError) as exc:
        raise DecisionsError(f"{path}: {exc}") from exc
    if doc.schema_ != SCHEMA:
        raise DecisionsError(f"{path}: schema {doc.schema_!r} is not {SCHEMA!r}")
    return doc.decisions


def save(path: str, decisions: list[Decision]) -> None:
    """Sorted and stable, so a commit diff shows only what changed."""
    unique = {d.model_dump_json(): d for d in decisions}
    ordered = sorted(unique.values(), key=lambda d: (d.date, d.package, d.version, d.id, d.kind))
    doc = {"schema": SCHEMA, "decisions": [d.model_dump(mode="json") for d in ordered]}
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(doc, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    os.replace(tmp, path)


def who(cwd: str = ".") -> str:
    """git user.name, else 'unknown'."""
    git = shutil.which("git")
    if git is None:
        return "unknown"
    try:
        out = subprocess.run(  # noqa: S603 - fixed arguments, no shell
            [git, "config", "user.name"], cwd=cwd, capture_output=True, text=True, timeout=10, check=False
        )
    except (OSError, subprocess.SubprocessError):
        return "unknown"
    name = out.stdout.strip()
    return name if out.returncode == 0 and name and "@" not in name else "unknown"


def first_dates(decisions: list[Decision]) -> dict[tuple[str, str, str], str]:
    """(ecosystem, package, advisory id) -> earliest recorded date. The version is left out on purpose: moving
    to another still-affected version does not restart the clock."""
    out: dict[tuple[str, str, str], str] = {}
    for d in decisions:
        k = (d.ecosystem, d.package, d.id)
        if k not in out or d.date < out[k]:
            out[k] = d.date
    return out
