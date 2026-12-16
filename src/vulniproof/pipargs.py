"""pip: how it is started, which install arguments are requirements (used by the install guard and the notebook
reader), and what it says when a set does not resolve."""

from __future__ import annotations

import json
import os
import re
import sys
from collections.abc import Sequence

from packaging.markers import default_environment
from packaging.requirements import InvalidRequirement, Requirement

from vulniproof import compat
from vulniproof.names import normalize


def pip_command() -> list[str]:
    """`python -P -m pip`. -P keeps the current folder out of the module search: it is the scanned project, and a
    pip.py (or a pip folder) in it would otherwise run instead of pip."""
    return [sys.executable, "-P", "-m", "pip"]


# pip takes --platform and --python-version for the files it picks, but reads the conditions of a requirement
# (`; sys_platform == "win32"`) for the machine and the Python it runs on. This starts pip with the target's values.
_PIP_FOR = """import importlib.util, json, sys
if importlib.util.find_spec("pip") is None:
    sys.exit("No module named pip")
env = json.loads(sys.argv.pop(1))
try:
    from pip._vendor.packaging import markers
    here = markers.default_environment
    from pip._internal.cli.main import main
except (ImportError, AttributeError):
    sys.exit("ERROR: this pip cannot resolve for another platform or Python than its own: use another version of pip")
markers.default_environment = lambda: {**here(), **env}
sys.argv[0] = "pip"
sys.exit(main())
"""


def pip_for(python: str, plat: compat.Platform) -> list[str]:
    """The command that starts pip so that it resolves for this Python and platform, not for this machine."""
    want = compat.marker_env(python, plat)
    want.pop("extra", None)
    if not plat.foreign:
        want = {k: v for k, v in want.items() if k not in plat.markers}
    here = {k: str(v) for k, v in default_environment().items()}
    asked = ["python_version", *(plat.markers if plat.foreign else ())]
    if all(want[k] == here.get(k) for k in asked):
        return pip_command()
    return [sys.executable, "-P", "-c", _PIP_FOR, json.dumps(want)]


def pip_missing(out: str) -> bool:
    return re.search(r"No module named '?pip'?\s*$", out, re.M) is not None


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


def _clashing(lines: list[str]) -> list[str]:
    """Of pip's causes, the pins a requirement does not accept and those requirements: pip lists every requirement
    on the packages it was looking at (128 for one clash on a large environment)."""
    pins: dict[str, tuple[str, str]] = {}
    needs: list[tuple[str, Requirement]] = []
    for ln in lines:
        who, _, what = ln.partition(" depends on ")
        asked = what or who.removeprefix("The user requested ")
        spec, semi, marker = asked.partition(";")  # pip joins a range with " and "
        try:
            req = Requirement(spec.replace(" and ", ",") + semi + marker)
        except InvalidRequirement:
            continue
        if what:
            needs.append((ln, req))
        elif len(req.specifier) == 1 and (one := next(iter(req.specifier))).operator == "==" and "*" not in one.version:
            pins[normalize(req.name)] = (ln, one.version)
    out: list[str] = []
    for ln, req in needs:
        pin = pins.get(normalize(req.name))
        if pin and not req.specifier.contains(pin[1], prereleases=True):
            out += [x for x in (pin[0], ln) if x not in out]
    return out


def conflict(out: str) -> str:
    """Which requirements clash, from pip's "The conflict is caused by:" lines; "" when it names none. pip prints
    them as information, so never with --quiet: its error line alone names only lines of a temporary file."""
    m = _CAUSES.search(out.replace("\r\n", "\n"))
    if not m:
        return ""
    lines = list(dict.fromkeys(ln.strip() for ln in m.group(1).splitlines() if ln.strip()))
    lines = _clashing(lines) or lines
    said = [ln.replace("The user requested", "the set asks for", 1) for ln in lines]
    more = f" | and {len(said) - MAX_CAUSES} more" if len(said) > MAX_CAUSES else ""
    return "conflict: " + " | ".join(ln[:200] for ln in said[:MAX_CAUSES]) + more


def without_progress(out: str) -> list[str]:
    """pip's output without its progress lines (a package name in them can look like a reason)."""
    return [ln for ln in out.splitlines() if not _PROGRESS.match(ln)]
