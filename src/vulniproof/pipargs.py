"""pip install arguments: which ones are requirements (used by the install guard and the notebook reader); and what
pip says when a set does not resolve."""

from __future__ import annotations

import os
import re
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


_CAUSES = re.compile(r"^The conflict is caused by:\s*\n((?:[ \t]+\S.*(?:\n|$))+)", re.M)
_PROGRESS = re.compile(r"^\s*(Collecting|Using cached|Downloading|Obtaining|Preparing|INFO:)", re.I)
MAX_CAUSES = 6


def conflict(out: str) -> str:
    """Which requirements clash, from pip's "The conflict is caused by:" lines; "" when it names none. pip prints
    them as information, so never with --quiet: its error line alone names only lines of a temporary file."""
    m = _CAUSES.search(out.replace("\r\n", "\n"))
    if not m:
        return ""
    lines = list(dict.fromkeys(ln.strip() for ln in m.group(1).splitlines() if ln.strip()))
    said = [ln.replace("The user requested", "the set asks for", 1) for ln in lines]
    more = f" | and {len(said) - MAX_CAUSES} more" if len(said) > MAX_CAUSES else ""
    return "conflict: " + " | ".join(ln[:200] for ln in said[:MAX_CAUSES]) + more


def without_progress(out: str) -> list[str]:
    """pip's output without its progress lines (a package name in them can look like a reason)."""
    return [ln for ln in out.splitlines() if not _PROGRESS.match(ln)]
