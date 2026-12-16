"""How pip is started, and what it says when a set does not resolve: the packages that clash, not
lines of a temporary file."""

from __future__ import annotations

import json
import subprocess
import sys
import zipfile
from pathlib import Path

from vulniproof import compat, install, pipargs

# pip 26.3, --dry-run of torch==2.13.0 + torchvision==0.15.2 (2026-12-15), shortened
REAL = """Collecting torch==2.13.0 (from -r C:\\Temp\\set.txt (line 1))
  Using cached torch-2.13.0-cp311-cp311-win_amd64.whl.metadata (39 kB)
INFO: pip is looking at multiple versions of torchvision to determine which version is compatible with other requirements.

The conflict is caused by:
    The user requested torch==2.13.0
    torchvision 0.15.2 depends on torch==2.0.1

Additionally, some packages in these conflicts have no matching distributions available for your environment:
    torch

To fix this you could try to:
1. loosen the range of package versions you've specified
ERROR: Cannot install -r C:\\Temp\\set.txt (line 2) and torch==2.13.0 because these package versions have conflicts.
ERROR: ResolutionImpossible: for help visit https://pip.pypa.io/
"""  # noqa: E501


def test_the_clash_is_named_from_pips_own_words() -> None:
    want = "conflict: the set asks for torch==2.13.0 | torchvision 0.15.2 depends on torch==2.0.1"
    assert pipargs.conflict(REAL) == want == pipargs.conflict(REAL.replace("\n", "\r\n"))
    assert pipargs.conflict("ERROR: No matching distribution found for x") == ""


def test_a_long_list_of_causes_is_cut_and_counted_and_a_cause_is_named_once() -> None:
    out = "The conflict is caused by:\n" + "".join(f"    app{n} 1 depends on lib<{n}\n" for n in (0, 0, *range(1, 9)))
    said = pipargs.conflict(out)
    assert said.count("app0 ") == 1 and said.endswith("app5 1 depends on lib<5 | and 3 more")


def test_of_many_causes_only_those_that_contradict_a_pin_are_named() -> None:
    """CIP, 2026-12-15: 128 causes for one clash."""
    fine = "".join(f"    app{n} 1 depends on aiohttp<4 and >=3.{n}\n" for n in range(10))
    extra = '    fsspec[http] 2026.6.0 depends on aiohttp!=4.0.0a0; extra == "http"\n'
    out = (
        f"The conflict is caused by:\n    The user requested aiohttp==3.14.3\n    The user requested yarl==1.0\n{fine}"
        f"{extra}    instructor 1.18.0 depends on aiohttp<4.0.0 and >=3.14.5\n    app 1 depends on not a name\n"
    )
    assert pipargs.conflict(out) == (
        "conflict: the set asks for aiohttp==3.14.3 | instructor 1.18.0 depends on aiohttp<4.0.0 and >=3.14.5"
    )


def test_progress_lines_are_not_reasons() -> None:
    kept = pipargs.without_progress(REAL)
    assert not [ln for ln in kept if "Collecting" in ln or "Using cached" in ln or ln.startswith("INFO")]
    assert any(ln.startswith("ERROR: Cannot install") for ln in kept)


# ---------------------------------------------------------------- how pip is started (T6, 2026-12-16)


def _other() -> compat.Platform:
    return compat.platform("linux-x86_64" if sys.platform == "win32" else "windows-x86_64")


def _here() -> str:
    return ".".join(str(v) for v in sys.version_info[:3])


def test_a_module_named_pip_in_the_scanned_project_never_runs(tmp_path: Path) -> None:
    (tmp_path / "pip.py").write_text("open('RAN', 'w').close()\n", encoding="utf-8")
    (tmp_path / "json.py").write_text("open('RAN', 'w').close()\n", encoding="utf-8")
    for start in (pipargs.pip_command(), pipargs.pip_for("3.11", _other()), install.pip_command(["requests"])[:4]):
        done = subprocess.run([*start, "--version"], cwd=tmp_path, capture_output=True, text=True, check=False)
        assert "pip " in done.stdout, done.stderr
        assert not (tmp_path / "RAN").exists(), start


def test_pip_for_this_machine_is_plain_pip_and_for_another_platform_or_python_it_is_told() -> None:
    assert pipargs.pip_for(_here(), compat.platform(None)) == pipargs.pip_command()
    env = json.loads(pipargs.pip_for(_here(), _other())[-1])
    assert env["sys_platform"] == _other().markers["sys_platform"] and "extra" not in env
    older = json.loads(pipargs.pip_for("3.9.2", compat.platform(None))[-1])
    assert older["python_version"] == "3.9" and older["python_full_version"] == "3.9.2"
    assert "platform_machine" not in older  # this machine's own values stay


def test_pip_reads_the_conditions_of_a_requirement_for_the_target(tmp_path: Path) -> None:
    """ask-a-question, 2026-12-16: locust needs pywin32 on Windows only; pip on Windows asked for it for Linux too."""
    for name in ("wanted", "unwanted"):
        info = f"{name}-1.0.dist-info"
        with zipfile.ZipFile(tmp_path / f"{name}-1.0-py3-none-any.whl", "w") as z:
            z.writestr(f"{info}/METADATA", f"Metadata-Version: 2.1\nName: {name}\nVersion: 1.0\n")
            z.writestr(f"{info}/WHEEL", "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
            z.writestr(f"{info}/RECORD", "")
    target = _other()
    req = tmp_path / "set.txt"
    there = target.markers["sys_platform"]
    req.write_text(f"wanted==1.0; sys_platform == '{there}'\nunwanted==1.0; sys_platform == '{sys.platform}'\n",
                   encoding="utf-8")  # fmt: skip
    cmd = [*pipargs.pip_for(_here(), target), "install", "--dry-run", "--ignore-installed", "--no-index",
           "--find-links", str(tmp_path), "--only-binary", ":all:", "--disable-pip-version-check",
           "--python-version", _here(), "--report", str(tmp_path / "r.json"), "-r", str(req)]  # fmt: skip
    for tag in target.tags:
        cmd += ["--platform", tag]
    done = subprocess.run(cmd, cwd=tmp_path, capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stderr
    report = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
    assert [i["metadata"]["name"] for i in report["install"]] == ["wanted"]


def test_no_pip_is_told_from_a_missing_module() -> None:
    assert pipargs.pip_missing("C:\\Python\\python.exe: No module named pip\n")
    assert pipargs.pip_missing("ModuleNotFoundError: No module named 'pip'")
    assert not pipargs.pip_missing("ERROR: No module named pipx_thing")
