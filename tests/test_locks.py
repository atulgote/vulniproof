"""The two locks agree: requirements-runtime.txt (the fresh-install CI job installs the wheel's dependencies from
it) pins the same versions as the runtime part of requirements-dev.txt (everything else in CI)."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

ROOT = Path(__file__).resolve().parent.parent
PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s;\\]+)", re.MULTILINE)


def pins(name: str) -> dict[str, str]:
    text = (ROOT / name).read_text(encoding="utf-8")
    return {canonicalize_name(m.group(1)): m.group(2) for m in PIN.finditer(text)}


def test_runtime_lock_matches_dev_lock() -> None:
    runtime, dev = pins("requirements-runtime.txt"), pins("requirements-dev.txt")
    assert runtime, "requirements-runtime.txt has no pins"
    assert {n: dev.get(n) for n in runtime} == runtime


def test_runtime_lock_covers_the_declared_dependencies_with_hashes() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    runtime = pins("requirements-runtime.txt")
    for dep in map(Requirement, project["dependencies"]):
        name = canonicalize_name(dep.name)
        assert name in runtime and dep.specifier.contains(runtime[name]), dep
    text = (ROOT / "requirements-runtime.txt").read_text(encoding="utf-8")
    assert text.count("--hash=sha256:") >= len(runtime)
