"""pip install arguments: which ones are requirements (used by the install guard and the notebook reader)."""

from __future__ import annotations

import os
from collections.abc import Sequence

from packaging.requirements import InvalidRequirement, Requirement

# pip install options that take a value: the value is not a requirement.
VALUE_OPTS = {
    "-r", "--requirement", "-c", "--constraint", "-e", "--editable", "-t", "--target", "--platform",
    "--python-version", "--implementation", "--abi", "--root", "--prefix", "--src", "-i", "--index-url",
    "--extra-index-url", "-f", "--find-links", "--upgrade-strategy", "--progress-bar", "-C", "--config-settings",
    "--global-option", "--no-binary", "--only-binary", "--log", "--proxy", "--retries", "--timeout",
    "--exists-action", "--trusted-host", "--cert", "--client-cert", "--cache-dir", "--python", "--report",
    "--keyring-provider", "--group", "--root-user-action",
}  # fmt: skip


def requirement_args(pip_args: Sequence[str], *, local_paths: bool = True) -> list[str]:
    """The arguments that are requirement strings (not options, option values, URLs or local paths)."""
    out: list[str] = []
    skip = False
    for arg in pip_args:
        if skip:
            skip = False
            continue
        if arg.startswith("-"):
            skip = arg in VALUE_OPTS
            continue
        if "://" in arg or (local_paths and os.path.exists(arg)):
            continue
        try:
            Requirement(arg)
        except InvalidRequirement:
            continue
        out.append(arg)
    return out


def requested(pip_args: Sequence[str]) -> list[Requirement]:
    return [Requirement(a) for a in requirement_args(pip_args)]
