"""The pre-commit hooks file: the dependency hook runs on exactly the files vulniproof reads as dependency
files, and every hook runs a vulniproof command that exists."""

from __future__ import annotations

import argparse
import re
from pathlib import Path

import pytest

from vulniproof.cli import build_parser
from vulniproof.targets.discover import kind_of_file

HOOKS = (Path(__file__).parents[1] / ".pre-commit-hooks.yaml").read_text(encoding="utf-8")


def field(hook: str, name: str) -> str:
    block = HOOKS.split(f"- id: {hook}\n", 1)[1].split("\n- id:", 1)[0]
    match = re.search(rf"^  {name}: (.+)$", block, re.MULTILINE)
    assert match, (hook, name)
    return match.group(1).strip()


@pytest.mark.parametrize(
    ("path", "hit"),
    [
        ("requirements.txt", True),
        ("app/requirements-dev.txt", True),
        ("constraints.txt", True),
        ("requirements/base.txt", True),
        ("pyproject.toml", True),
        ("sub/uv.lock", True),
        ("pylock.toml", True),
        ("pylock.dev.toml", True),
        ("README.md", False),
        ("setup.cfg", False),
        ("docs/requirements.md", False),
        ("mypyproject.toml", False),
    ],
)
def test_dependency_hook_files(path: str, hit: bool) -> None:
    pattern = re.compile(field("vulniproof", "files"))
    assert bool(pattern.search(path)) is hit
    name = path.rsplit("/", 1)[-1]
    in_requirements_dir = "/requirements/" in f"/{path}"
    assert hit is (kind_of_file(name) is not None or (in_requirements_dir and name.endswith(".txt")))


def test_hook_commands_exist() -> None:
    sub = next(a for a in build_parser()._actions if isinstance(a, argparse._SubParsersAction))
    commands = set(sub.choices)
    for hook in ("vulniproof", "vulniproof-scan"):
        entry = field(hook, "entry").split()
        assert entry[0] == "vulniproof" and entry[1] in commands
        assert field(hook, "language") == "python"
