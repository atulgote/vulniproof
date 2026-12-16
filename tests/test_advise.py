"""`vulniproof advise` (architecture §4d): the recommended version from every resource and how they fit together.

Offline: a small hand-built world answers as PyPI, OSV and endoflife.date do, and a fake pip writes the report the
real `pip install --dry-run --report` writes. Each test is a known answer: the inputs decide one right version.
"""

from __future__ import annotations

import datetime as dt
import json
import re
import sys
import tomllib
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from vulniproof import advise, compat, horizon
from vulniproof.cli import main
from vulniproof.http import HttpClient
from vulniproof.model import Advice, AlsoMove, Finding, MatrixInfo, MatrixResource, ScanResult, Severity
from vulniproof.output import markdown, sarif
from vulniproof.sources import osv

TODAY = dt.date(2026, 12, 11)
PY = "3.11.9"


class World:
    """PyPI, OSV and endoflife.date as one fake transport."""

    def __init__(self) -> None:
        self.pypi: dict[str, dict[str, dict[str, Any]]] = {}
        self.vulns: dict[tuple[str, str], list[str]] = {}
        self.records: dict[str, dict[str, Any]] = {}
        self.eol: dict[str, list[dict[str, Any]]] = {}
        self.fail: set[str] = set()
        self.calls: list[str] = []

    def release(
        self,
        name: str,
        version: str,
        *,
        rp: str | None = None,
        wheels: tuple[str, ...] = ("py3-none-any",),
        sdist: bool = True,
        yanked: bool = False,
        date: str = "2026-06-01",
        requires: tuple[str, ...] = (),
    ) -> World:
        self.pypi.setdefault(name, {})[version] = {
            "rp": rp, "wheels": wheels, "sdist": sdist, "yanked": yanked, "date": date, "requires": list(requires),
        }  # fmt: skip
        return self

    def _project(self, name: str) -> dict[str, Any]:
        releases = {}
        for v, r in self.pypi[name].items():
            files = [
                {"filename": f"{name.replace('-', '_')}-{v}-{tag}.whl", "packagetype": "bdist_wheel"}
                for tag in r["wheels"]
            ]
            if r["sdist"]:
                files.append({"filename": f"{name}-{v}.tar.gz", "packagetype": "sdist"})
            for f in files:
                f.update(
                    requires_python=r["rp"],
                    yanked=r["yanked"],
                    upload_time=f"{r['date']}T10:00:00",
                    upload_time_iso_8601=f"{r['date']}T10:00:00Z",
                )
            releases[v] = files
        return {"info": {"name": name, "version": max(self.pypi[name])}, "releases": releases}

    def transport(
        self, method: str, url: str, body: bytes | None, timeout: float, headers: dict[str, str] | None = None
    ) -> tuple[int, bytes]:
        self.calls.append(f"{method} {url}")
        if any(f in url for f in self.fail):
            return 503, b"{}"
        if url == osv.QUERYBATCH:
            queries = json.loads(body or b"{}")["queries"]
            results = []
            for q in queries:
                ids = self.vulns.get((q["package"]["name"], q["version"]), [])
                results.append({"vulns": [{"id": i} for i in ids]} if ids else {})
            return 200, json.dumps({"results": results}).encode()
        if m := re.fullmatch(r"https://api\.osv\.dev/v1/vulns/(.+)", url):
            return 200, json.dumps(self.records[m.group(1)]).encode()
        if m := re.fullmatch(r"https://pypi\.org/pypi/([^/]+)/json", url):
            name = m.group(1)
            return (200, json.dumps(self._project(name)).encode()) if name in self.pypi else (404, b"{}")
        if m := re.fullmatch(r"https://pypi\.org/pypi/([^/]+)/([^/]+)/json", url):
            name, version = m.groups()
            if name not in self.pypi or version not in self.pypi[name]:
                return 404, b"{}"
            return 200, json.dumps({"info": {"requires_dist": self.pypi[name][version]["requires"] or None}}).encode()
        if m := re.fullmatch(r"https://endoflife\.date/api/v1/products/([^/]+)", url):
            product = m.group(1)
            if product not in self.eol:
                return 404, b"{}"
            return 200, json.dumps({"result": {"name": product, "releases": self.eol[product]}}).encode()
        return 404, b"{}"

    def http(self) -> HttpClient:
        return HttpClient(self.transport, retries=0, sleep=lambda s: None)

    def facts(self) -> advise.Facts:
        return advise.Facts(self.http())


class FakePip:
    """Writes the report `pip install --dry-run --report` writes; `fails(lines)` True: a resolver conflict."""

    def __init__(self, fails: Callable[[list[str]], bool] = lambda lines: False, missing: bool = False) -> None:
        self.fails, self.missing = fails, missing
        self.cmds: list[list[str]] = []
        self.sets: list[list[str]] = []

    def __call__(self, cmd: list[str]) -> tuple[int, str]:
        self.cmds.append(cmd)
        if self.missing:
            return 1, "/usr/bin/python: No module named pip"
        lines = Path(cmd[cmd.index("-r") + 1]).read_text(encoding="utf-8").split()
        self.sets.append(lines)
        if self.fails(lines):
            # as pip 26: what clashes is information, so not printed with --quiet
            causes = (
                "Collecting lib==1.2 (from -r C:\\Temp\\set.txt (line 2))\n\nThe conflict is caused by:\n"
                "    The user requested lib==1.2\n    app 2.0 depends on lib<1.2\n\nTo fix this you could try to:\n"
            )
            return 1, ("" if "--quiet" in cmd else causes) + (
                "ERROR: Cannot install -r C:\\Temp\\set.txt (line 1) and lib==1.2 because these package versions have "
                "conflicting dependencies.\nERROR: ResolutionImpossible: for help visit https://pip.pypa.io/\n"
            )
        names = [re.split(r"[=<>]", line)[0] for line in lines]
        report = {"install": [{"metadata": {"name": n, "version": "x"}} for n in names]}
        Path(cmd[cmd.index("--report") + 1]).write_text(json.dumps(report), encoding="utf-8")
        return 0, ""


def where(
    installed: dict[str, str],
    requires: dict[str, list[str]] | None = None,
    *,
    python: str = PY,
    plat: str = "windows-x86_64",
    holds: dict[str, str] | None = None,
    graph: bool = True,
) -> advise.Where:
    g: dict[str, dict[str, object]] = {
        n: {"version": v, "requires": (requires or {}).get(n, [])} for n, v in installed.items()
    }
    return advise.Where(
        location=".venv",
        python=python,
        python_note="",
        plat=compat.platform(plat),
        installed=installed,
        unpinned=set(),
        graph=g if graph else None,
        holds=holds or {},
    )


def vuln(pkg: str, version: str, fixed: list[str], **kw: Any) -> Finding:
    return Finding(
        id=f"GHSA-{pkg}",
        package=pkg,
        version=version,
        severity=Severity.HIGH,
        fixed_versions=fixed,
        next_fix=fixed[0] if fixed else None,
        locations=[".venv"],
        **kw,
    )


def recommend(world: World, w: advise.Where, f: Finding, matrix: MatrixInfo | None = None) -> Advice:
    return advise.Engine(world.facts(), matrix).advise(w, f.package, f.version, [f], TODAY)


# ---------------------------------------------------------------- the rules, one by one


def test_python_rule_skips_a_version_that_needs_a_newer_python() -> None:
    world = World().release("lib", "1.0").release("lib", "1.1", rp=">=3.12").release("lib", "1.2", rp=">=3.10")
    a = recommend(world, where({"lib": "1.0"}), vuln("lib", "1.0", ["1.1"]))
    assert (a.status, a.recommended, a.newest_safe, a.change) == ("RECOMMENDED", "1.2", "1.2", "minor")
    assert a.skipped[0].version == "1.1"
    assert a.skipped[0].reason == "needs Python >=3.12, the project runs 3.11.9"
    assert a.python == PY and a.platform == "windows-x86_64"


def test_newest_version_for_a_newer_python_is_not_the_newest_safe() -> None:
    """The owner's case: the newest release needs Python 3.14; the project runs 3.11."""
    world = World().release("lib", "1.0").release("lib", "1.1").release("lib", "1.3").release("lib", "2.0", rp=">=3.14")
    a = recommend(world, where({"lib": "1.0"}), vuln("lib", "1.0", ["1.1"]))
    assert (a.recommended, a.newest_safe, a.change) == ("1.1", "1.3", "minor")


def test_wheel_rule_needs_a_file_for_this_python_and_platform() -> None:
    world = (
        World()
        .release("lib", "1.0", wheels=("cp311-cp311-win_amd64",), sdist=False)
        .release("lib", "1.1", wheels=("cp312-cp312-win_amd64", "cp311-cp311-manylinux_2_17_x86_64"), sdist=False)
        .release("lib", "1.2", wheels=("cp311-cp311-win_amd64",), sdist=False)
    )
    a = recommend(world, where({"lib": "1.0"}), vuln("lib", "1.0", ["1.1"]))
    assert a.recommended == "1.2"
    assert a.skipped[0].reason == "no file for Python 3.11.9 on windows-x86_64"
    linux = recommend(world, where({"lib": "1.0"}, plat="linux-x86_64"), vuln("lib", "1.0", ["1.1"]))
    assert linux.recommended == "1.1"  # the same release has a wheel there


def test_source_only_release_is_skipped_when_the_installed_one_has_a_wheel() -> None:
    world = World().release("lib", "1.0").release("lib", "1.1", wheels=()).release("lib", "1.2")
    a = recommend(world, where({"lib": "1.0"}), vuln("lib", "1.0", ["1.1"]))
    assert a.recommended == "1.2"
    assert "it would be built: its code runs on install" in a.skipped[0].reason


def test_source_only_package_stays_allowed_when_it_always_was() -> None:
    world = World().release("lib", "1.0", wheels=()).release("lib", "1.1", wheels=())
    assert recommend(world, where({"lib": "1.0"}), vuln("lib", "1.0", ["1.1"])).recommended == "1.1"


def test_clean_rule_skips_a_version_with_any_advisory() -> None:
    world = World().release("lib", "1.0").release("lib", "1.1").release("lib", "1.2")
    world.vulns[("lib", "1.1")] = ["GHSA-other"]
    a = recommend(world, where({"lib": "1.0"}), vuln("lib", "1.0", ["1.1"]))
    assert a.recommended == "1.2"
    assert a.skipped[0].reason == "has 1 known advisory (GHSA-other)"


def test_floor_is_the_highest_of_the_lowest_fixes_of_all_findings() -> None:
    """Two advisories on one package, fixed in 1.1 and 1.3: nothing below 1.3 closes both, even when the per-version
    advisory look-up does not mark 1.1 / 1.2 (the advisory ranges are the rule, the look-up is a second check)."""
    world = World().release("lib", "1.0").release("lib", "1.1").release("lib", "1.2").release("lib", "1.3")
    one, two = vuln("lib", "1.0", ["1.1"]), vuln("lib", "1.0", ["1.3"])
    two.id = "GHSA-lib-2"
    a = advise.Engine(world.facts(), None).advise(where({"lib": "1.0"}), "lib", "1.0", [one, two], TODAY)
    assert (a.status, a.recommended) == ("RECOMMENDED", "1.3")


def test_yanked_and_prerelease_versions_are_never_candidates() -> None:
    world = World().release("lib", "1.0").release("lib", "1.1", yanked=True).release("lib", "1.2rc1")
    world.release("lib", "1.2")
    a = recommend(world, where({"lib": "1.0"}), vuln("lib", "1.0", ["1.1"]))
    assert a.recommended == "1.2" and a.skipped == []


def test_matrix_hold_is_never_left() -> None:
    world = World().release("lib", "1.0").release("lib", "1.1").release("lib", "2.0")
    world.vulns[("lib", "1.1")] = ["GHSA-x"]
    a = recommend(world, where({"lib": "1.0"}, holds={"lib": "<2"}), vuln("lib", "1.0", ["1.1"]))
    assert a.status == "BLOCKED" and a.recommended is None and a.newest_safe is None
    assert [s.reason for s in a.skipped] == ["has 1 known advisory (GHSA-x)", "outside the matrix hold lib<2"]


def test_a_package_that_needs_it_moves_with_it() -> None:
    """app 2.0 accepts only lib<1.2 and lib 1.1 is vulnerable: lib 1.2 + app 2.1 (which accepts it)."""
    world = World().release("lib", "1.0").release("lib", "1.1").release("lib", "1.2")
    world.release("app", "2.0", requires=("lib<1.2",)).release("app", "2.1", requires=("lib<2",))
    world.vulns[("lib", "1.1")] = ["GHSA-x"]
    w = where({"lib": "1.0", "app": "2.0"}, {"app": ["lib<1.2"]})
    a = recommend(world, w, vuln("lib", "1.0", ["1.1"]))
    assert a.recommended == "1.2"
    assert a.also_move == [AlsoMove(package="app", version="2.0", to="2.1", reason="app 2.0 accepts only lib<1.2")]


def test_every_limit_of_the_dependent_release_must_accept_it() -> None:
    """app 2.1 has two lines on lib (one with a marker that applies here); one refuses lib 1.2, so app 2.2 is next."""
    world = World().release("lib", "1.0").release("lib", "1.1").release("lib", "1.2")
    world.release("app", "2.0", requires=("lib<1.2",))
    world.release("app", "2.1", requires=("lib>=1.0", 'lib<1.2; python_version >= "3"'))
    world.release("app", "2.2", requires=("lib<2",))
    world.vulns[("lib", "1.1")] = ["GHSA-x"]
    a = recommend(world, where({"lib": "1.0", "app": "2.0"}, {"app": ["lib<1.2"]}), vuln("lib", "1.0", ["1.1"]))
    assert [(m.package, m.to) for m in a.also_move] == [("app", "2.2")]


def test_blocked_when_no_release_of_the_package_that_needs_it_accepts_it() -> None:
    world = World().release("lib", "1.0").release("lib", "1.1").release("lib", "1.2")
    world.release("app", "2.0", requires=("lib<1.2",)).release("app", "2.1", requires=("lib<1.2",))
    world.vulns[("lib", "1.1")] = ["GHSA-x"]
    a = recommend(world, where({"lib": "1.0", "app": "2.0"}, {"app": ["lib<1.2"]}), vuln("lib", "1.0", ["1.1"]))
    assert a.status == "BLOCKED"
    assert a.skipped[1].reason == "refused by app 2.0 (lib<1.2); none of the next 1 app releases accepts lib 1.2"


def test_in_a_requirement_file_a_pinned_package_that_needs_it_moves_with_it() -> None:
    """VerifyVision-Pro 2026-12-15: requirements.txt only, torchvision 0.15.2 pins torch ==2.0.1. Without an
    environment the pins' own requirements come from PyPI, so the dependent moves too."""
    world = World().release("lib", "1.0").release("lib", "1.1")
    world.release("app", "2.0", requires=("lib==1.0",)).release("app", "2.1", requires=("lib==1.1",))
    a = recommend(world, where({"lib": "1.0", "app": "2.0"}, graph=False), vuln("lib", "1.0", ["1.1"]))
    assert a.recommended == "1.1"
    assert a.also_move == [AlsoMove(package="app", version="2.0", to="2.1", reason="app 2.0 accepts only lib==1.0")]


def test_a_dependent_many_releases_behind_is_still_found() -> None:
    """Each app release pins one lib release; the one that accepts lib 1.1 is 40 releases on."""
    world = World().release("lib", "1.0").release("lib", "1.1").release("app", "2.0", requires=("lib==1.0",))
    for i in range(1, 40):
        world.release("app", f"2.{i}", requires=("lib==1.0",))
    world.release("app", "2.40", requires=("lib==1.1",))
    a = recommend(world, where({"lib": "1.0", "app": "2.0"}, graph=False), vuln("lib", "1.0", ["1.1"]))
    assert [(m.package, m.to) for m in a.also_move] == [("app", "2.40")]


def test_what_it_needs_itself_moves_too() -> None:
    world = World().release("lib", "1.0").release("lib", "1.1", requires=("dep>=2",))
    world.release("dep", "1.5").release("dep", "2.0").release("dep", "2.1")
    a = recommend(world, where({"lib": "1.0", "dep": "1.5"}), vuln("lib", "1.0", ["1.1"]))
    assert a.recommended == "1.1"
    assert a.also_move == [AlsoMove(package="dep", version="1.5", to="2.0", reason="lib 1.1 needs dep>=2")]


def test_what_needs_a_moved_package_moves_too() -> None:
    # CIP 2026-12-11: langchain 1.x needs langchain-core 1.x, and langchain-openai 0.3 accepts only core < 1
    world = World().release("lib", "1.0").release("lib", "1.1", requires=("core>=2",))
    world.release("core", "1.0").release("core", "2.0")
    world.release("plugin", "1.0", requires=("core<2",)).release("plugin", "1.1", requires=("core>=2",))
    w = where({"lib": "1.0", "core": "1.0", "plugin": "1.0"}, {"lib": ["core<2"], "plugin": ["core<2"]})
    a = recommend(world, w, vuln("lib", "1.0", ["1.1"]))
    assert a.recommended == "1.1"
    assert [(m.package, m.to) for m in a.also_move] == [("core", "2.0"), ("plugin", "1.1")]
    assert a.also_move[1].reason == "plugin 1.0 accepts only core<2"


def test_blocked_when_a_moved_package_is_refused_by_something_that_cannot_move() -> None:
    world = World().release("lib", "1.0").release("lib", "1.1", requires=("core>=2",))
    world.release("core", "1.0").release("core", "2.0").release("plugin", "1.0", requires=("core<2",))
    w = where({"lib": "1.0", "core": "1.0", "plugin": "1.0"}, {"lib": ["core<2"], "plugin": ["core<2"]})
    a = recommend(world, w, vuln("lib", "1.0", ["1.1"]))
    assert a.status == "BLOCKED"
    assert a.skipped[0].reason.startswith("with core 2.0: refused by plugin 1.0 (core<2)")


def test_requirement_markers_are_read_for_the_projects_platform() -> None:
    world = World().release("lib", "1.0").release("lib", "1.1", requires=('dep>=2; sys_platform == "linux"',))
    world.release("dep", "1.5").release("dep", "2.0")
    f = vuln("lib", "1.0", ["1.1"])
    assert recommend(world, where({"lib": "1.0", "dep": "1.5"}), f).also_move == []
    linux = recommend(world, where({"lib": "1.0", "dep": "1.5"}, plat="linux-x86_64"), f)
    assert [m.to for m in linux.also_move] == ["2.0"]


def test_requirement_markers_are_read_for_the_projects_python_not_vulniproofs() -> None:
    world = World().release("lib", "1.0").release("lib", "1.1", requires=('dep>=2; python_version < "3.12"',))
    world.release("dep", "1.5").release("dep", "2.0")
    f = vuln("lib", "1.0", ["1.1"])
    assert [m.to for m in recommend(world, where({"lib": "1.0", "dep": "1.5"}), f).also_move] == ["2.0"]
    assert recommend(world, where({"lib": "1.0", "dep": "1.5"}, python="3.13.1"), f).also_move == []


def test_no_fix_when_every_newer_version_has_an_advisory() -> None:
    world = World().release("lib", "1.0").release("lib", "1.1").release("lib", "1.2")
    world.vulns[("lib", "1.1")] = ["GHSA-a"]
    world.vulns[("lib", "1.2")] = ["GHSA-b"]
    a = recommend(world, where({"lib": "1.0"}), vuln("lib", "1.0", ["1.1"]))
    assert a.status == "NO FIX" and a.recommended is None


def test_no_fix_when_nothing_newer_exists() -> None:
    a = recommend(World().release("lib", "1.0"), where({"lib": "1.0"}), vuln("lib", "1.0", []))
    assert a.status == "NO FIX"


def test_malicious_package_is_removed_not_upgraded() -> None:
    a = recommend(World().release("evil", "1.0"), where({"evil": "1.0"}), vuln("evil", "1.0", [], malicious=True))
    assert a.status == "REMOVE" and a.recommended is None
    assert a.notes == ["reported malicious: remove it; no clean version is known"]


def test_failed_lookup_is_unknown_never_a_recommendation() -> None:
    world = World().release("lib", "1.0").release("lib", "1.1")
    world.fail.add("pypi.org/pypi/lib/json")
    a = recommend(world, where({"lib": "1.0"}), vuln("lib", "1.0", ["1.1"]))
    assert a.status == "UNKNOWN" and a.recommended is None and a.notes == ["the PyPI look-up failed"]


def test_major_step_and_stale_line_are_called_out() -> None:
    world = World().release("lib", "1.0", date="2024-01-01").release("lib", "2.0", date="2024-02-01")
    world.release("lib", "3.0", date="2026-11-01")
    a = recommend(world, where({"lib": "1.0"}), vuln("lib", "1.0", ["2.0"]))
    assert (a.recommended, a.change, a.line) == ("2.0", "MAJOR", "STALE")
    assert any("major step" in n for n in a.notes) and any("plan the line move" in n for n in a.notes)


def test_matrix_group_is_named_on_the_advice(tmp_path: Path) -> None:
    p = tmp_path / "m.toml"
    p.write_text('[groups.web]\npackages = ["lib", "app"]\n', encoding="utf-8")
    m = horizon.load_matrix(str(p), TODAY)
    world = World().release("lib", "1.0").release("lib", "1.1")
    assert recommend(world, where({"lib": "1.0"}), vuln("lib", "1.0", ["1.1"]), m).groups == ["web"]


# ---------------------------------------------------------------- pip's proof


def proof_world() -> World:
    world = World().release("lib", "1.0").release("lib", "1.2").release("app", "2.0").release("app", "2.1")
    return world.release("zed", "1.0").release("zed", "1.1")


def rec(pkg: str, now: str, to: str, *moves: AlsoMove) -> Advice:
    return Advice(
        location=".venv", package=pkg, version=now, status="RECOMMENDED", recommended=to, also_move=list(moves)
    )


def test_proof_runs_a_dry_run_for_the_projects_python_and_platform() -> None:
    world = proof_world()
    w = where({"lib": "1.0", "app": "2.0", "local-tool": "0.1"})
    a = rec("lib", "1.0", "1.2", AlsoMove(package="app", version="2.0", to="2.1", reason="r"))
    pip = FakePip()
    advise.prove(w, [a], world.facts(), pip)
    assert a.proof == "yes"
    assert a.proof_note.startswith("the whole set installs together.")
    assert "Left out of the proof: local-tool (not on PyPI)" in a.proof_note
    cmd = pip.cmds[0]
    assert cmd[cmd.index("install") + 1] == "--dry-run"  # never a real install
    for opt in ("--ignore-installed", "--report", "-r"):
        assert opt in cmd
    assert cmd[cmd.index("--only-binary") + 1] == ":all:"  # no package code runs
    assert cmd[cmd.index("--python-version") + 1] == PY
    assert cmd[cmd.index("--platform") + 1] == "win_amd64"
    assert pip.sets[0] == ["app==2.1", "lib==1.2"]


def test_proof_on_this_machine_passes_no_platform() -> None:
    w = where({"lib": "1.0"})
    w.plat = compat.platform(None)
    pip = FakePip()
    advise.prove(w, [rec("lib", "1.0", "1.2")], proof_world().facts(), pip)
    assert "--platform" not in pip.cmds[0]


def test_proof_finds_which_change_does_not_resolve() -> None:
    world = proof_world()
    w = where({"lib": "1.0", "app": "2.0", "zed": "1.0"})
    bad, good = rec("lib", "1.0", "1.2"), rec("zed", "1.0", "1.1")
    pip = FakePip(fails=lambda lines: "lib==1.2" in lines)
    advise.prove(w, [bad, good], world.facts(), pip)
    assert bad.proof == "no" and bad.proof_note == "conflict: the set asks for lib==1.2 | app 2.0 depends on lib<1.2"
    assert good.proof == "yes" and good.proof_note.startswith("installs with the rest as installed")
    assert len(pip.cmds) == 4  # whole set, as installed, each change alone


def test_proof_not_known_when_the_installed_set_does_not_resolve_either() -> None:
    a = rec("lib", "1.0", "1.2")
    advise.prove(where({"lib": "1.0"}), [a], proof_world().facts(), FakePip(fails=lambda lines: True))
    assert a.proof == "not known" and "as installed does not resolve either" in a.proof_note


def test_proof_names_a_package_without_a_wheel() -> None:
    """T1 finding F3 (healthcare-delta-project, pyspark): a source-only package makes the proof impossible; the note
    says so instead of blaming the environment."""
    a = rec("lib", "1.0", "1.2")

    def source_only(cmd: list[str]) -> tuple[int, str]:
        return 1, (
            "ERROR: Could not find a version that satisfies the requirement spark<3.6.0,>=3.5.0 (from versions: none)\n"
            "ERROR: No matching distribution found for spark<3.6.0,>=3.5.0\n"
        )

    advise.prove(where({"lib": "1.0", "spark": "3.5.1"}), [a], proof_world().facts(), source_only)
    assert a.proof == "not known" and "no wheel for spark" in a.proof_note and "never builds" in a.proof_note
    assert "does not resolve either" not in a.proof_note


def test_proof_note_keeps_pips_reason_after_its_ignored_versions_line() -> None:
    """T2 finding (Mind2Web, --python 3.10): pip's 1,000-character "Ignored the following versions ..." line came
    first and the 900-character cut dropped the real reason; the note must show it."""
    a = rec("lib", "1.0", "1.2")
    ignored = "ERROR: Ignored the following versions that require a different python version: " + "; ".join(
        f"4.{i}.0 Requires-Python >=3.11" for i in range(60)
    )
    many = ", ".join(f"2.{i}.0" for i in range(40))

    def old_pin(cmd: list[str]) -> tuple[int, str]:
        return 1, (
            f"{ignored}\n"
            f"ERROR: Could not find a version that satisfies the requirement torch==1.9.9 (from versions: {many})\n"
            "ERROR: No matching distribution found for torch==1.9.9\n"
        )

    advise.prove(where({"lib": "1.0", "torch": "1.9.9"}), [a], proof_world().facts(), old_pin)
    assert a.proof == "not known"
    assert "No matching distribution found for torch==1.9.9" in a.proof_note
    assert "Ignored the following versions" not in a.proof_note
    assert "40 in all" in a.proof_note and len(a.proof_note) < 900


def test_proof_not_run_without_pip() -> None:
    a = rec("lib", "1.0", "1.2")
    advise.prove(where({"lib": "1.0"}), [a], proof_world().facts(), FakePip(missing=True))
    assert (a.proof, a.proof_note) == ("not run", "pip is not available to vulniproof")


def test_proof_takes_the_higher_version_when_two_changes_ask_for_one_package() -> None:
    a = rec("lib", "1.0", "1.2", AlsoMove(package="zed", version="1.0", to="1.0", reason="r"))
    b = rec("zed", "1.0", "1.1")
    pip = FakePip()
    advise.prove(where({"lib": "1.0", "zed": "1.0"}), [a, b], proof_world().facts(), pip)
    assert "zed==1.1" in pip.sets[0] and "Version clash: zed: 1.0 and 1.1 asked for, 1.1 used." in a.proof_note


def many(n: int) -> tuple[World, advise.Where, list[Advice]]:
    world = World()
    for i in range(n):
        world.release(f"p{i}", "1.0").release(f"p{i}", "1.1")
    return world, where({f"p{i}": "1.0" for i in range(n)}), [rec(f"p{i}", "1.0", "1.1") for i in range(n)]


def test_proof_bisects_a_failing_set_to_the_changes_that_do_not_install() -> None:
    world, w, items = many(20)  # 20 changes, 2 of them conflict: every one gets an answer, none "not known"
    pip = FakePip(fails=lambda lines: "p3==1.1" in lines or "p17==1.1" in lines)
    advise.prove(w, items, world.facts(), pip)
    assert {a.package for a in items if a.proof == "no"} == {"p3", "p17"}
    assert all(a.proof == "yes" for a in items if a.package not in ("p3", "p17"))
    assert "together with" in items[0].proof_note
    assert len(pip.cmds) <= 2 + advise.MAX_PIP  # whole set + as installed + the bisection


def test_proof_stops_at_the_pip_run_limit() -> None:
    world, w, items = many(40)
    pip = FakePip(fails=lambda lines: any(line.endswith("==1.1") for line in lines))  # every change conflicts
    advise.prove(w, items, world.facts(), pip)
    assert len(pip.cmds) == 2 + advise.MAX_PIP
    assert {a.proof for a in items} <= {"no", "not known"}
    assert any(a.proof == "not known" and "limit" in a.proof_note for a in items)


def test_a_clean_release_beyond_the_first_40_vulnerable_ones_is_found() -> None:
    world = World().release("lib", "1.0")  # langchain-core / chromadb in CIP: dozens of newer releases still affected
    for i in range(1, 50):
        world.release("lib", f"1.{i}")
        world.vulns[("lib", f"1.{i}")] = ["GHSA-old"]
    world.release("lib", "2.0")
    a = recommend(world, where({"lib": "1.0"}), vuln("lib", "1.0", ["1.1"]))  # the finding's own fix is 1.1
    assert (a.status, a.recommended) == ("RECOMMENDED", "2.0")
    assert len(a.skipped) == advise.MAX_SKIPPED and a.skipped[0].version == "1.1"


# ---------------------------------------------------------------- Python as a resource


def python_eol() -> list[dict[str, Any]]:
    def cycle(name: str, eol: str, released: str, is_eol: bool = False) -> dict[str, Any]:
        return {"name": name, "eolFrom": eol, "isEol": is_eol, "releaseDate": released, "latest": {"name": name + ".1"}}

    return [
        cycle("3.16", "2032-10-31", "2027-10-01"),  # not released yet
        cycle("3.13", "2029-10-31", "2024-10-07"),
        cycle("3.12", "2028-10-31", "2023-10-02"),
        cycle("3.11", "2027-10-31", "2022-10-24"),
        cycle("3.9", "2025-10-31", "2020-10-05", is_eol=True),
    ]


def readiness_world(blocker: bool) -> World:
    world = World()
    world.eol["python"] = python_eol()
    world.release("fast", "1.0", wheels=("cp311-cp311-win_amd64",), sdist=False)
    world.release("fast", "1.1", wheels=tuple(f"cp3{m}-cp3{m}-win_amd64" for m in (11, 12, 13)), sdist=False)
    world.release("pure", "1.0")
    if blocker:
        world.release("old", "1.0", wheels=("cp311-cp311-win_amd64",), sdist=False)
    return world


def test_python_readiness_names_upgrades_and_blockers() -> None:
    installed = {"fast": "1.0", "pure": "1.0", "old": "1.0", "pip": "24.0"}
    p = advise.python_readiness(where(installed), readiness_world(True).facts(), TODAY)
    assert p is not None and p.eol == "2027-10-31" and p.recommended is None
    assert [o.version for o in p.options] == ["3.12", "3.13"]  # newer, released, not EOL
    o = p.options[0]
    assert (o.ready, o.as_is, o.upgrades) == (False, 1, ["fast 1.0 -> 1.1"])
    assert o.blockers == ["old 1.0: no release for Python 3.12 on windows-x86_64 (newest 1.0)"]
    assert p.note.startswith("no newer supported Python")


def test_python_readiness_recommends_the_newest_ready_python() -> None:
    p = advise.python_readiness(where({"fast": "1.0", "pure": "1.0"}), readiness_world(False).facts(), TODAY)
    assert p is not None and p.recommended == "3.13"
    assert p.note.startswith("Python 3.13: every package has a release for it (1 need an upgrade first).")


# ---------------------------------------------------------------- resources from the matrix


def pg_eol() -> list[dict[str, Any]]:
    def cycle(n: int, eol: str, is_eol: bool = False, patch: int = 10) -> dict[str, Any]:
        return {
            "name": str(n),
            "eolFrom": eol,
            "isEol": is_eol,
            "releaseDate": "2020-01-01",
            "latest": {"name": f"{n}.{patch}"},
        }

    return [cycle(18, "2030-11-14"), cycle(17, "2029-11-08", patch=7), cycle(16, "2028-11-09"),
            cycle(15, "2027-11-11"), cycle(14, "2026-11-12", True), cycle(13, "2025-11-13", True)]  # fmt: skip


def matrix(resources: dict[str, MatrixResource]) -> MatrixInfo:
    return MatrixInfo(path="m.toml", sha256="0" * 64, ready=True, resources=resources)


def test_resource_past_eol_moves_to_the_first_cycle_the_others_accept() -> None:
    world = World()
    world.eol["postgresql"] = pg_eol()
    m = matrix(
        {
            "postgres": MatrixResource(version="13.4", product="postgresql"),
            "zitadel": MatrixResource(version="v4.20.8", needs={"postgres": ">=14,<18"}),
        }
    )
    pg, zi = advise.resources(m, world.facts(), TODAY)
    assert (pg.name, pg.cycle, pg.status, pg.recommended, pg.newest_supported) == (
        "postgres", "13", "EOL", "15.10", "17.7",
    )  # fmt: skip
    assert pg.blocked_by == ["now: zitadel needs postgres>=14,<18"]
    assert zi.status == "MANUAL"
    assert "CONFLICT NOW: zitadel needs postgres>=14,<18, postgres is 13.4" in zi.notes


def test_supported_resource_stays_on_its_cycle_with_the_newest_patch() -> None:
    world = World()
    world.eol["postgresql"] = pg_eol()
    (pg,) = advise.resources(
        matrix({"postgres": MatrixResource(version="17.2", product="postgresql")}), world.facts(), TODAY
    )
    assert (pg.status, pg.recommended, pg.newest_supported) == ("supported", "17.7", "18.10")
    assert pg.notes == ["stay on 17: newest patch 17.7"]


def test_resource_due_within_90_days_of_eol() -> None:
    world = World()
    world.eol["postgresql"] = pg_eol()
    (pg,) = advise.resources(
        matrix({"postgres": MatrixResource(version="15.3", product="postgresql")}),
        world.facts(),
        TODAY + dt.timedelta(days=300),
    )
    assert pg.status == "DUE" and pg.recommended == "16.10"


def test_resource_is_eol_on_its_end_of_life_day_even_before_the_source_says_so() -> None:
    """15 ends 2027-11-11 and the source still says isEol false: that day it is EOL, the day before DUE."""
    world = World()
    world.eol["postgresql"] = pg_eol()
    m = matrix({"postgres": MatrixResource(version="15.3", product="postgresql")})
    (on_day,) = advise.resources(m, world.facts(), dt.date(2027, 11, 11))
    (day_before,) = advise.resources(m, world.facts(), dt.date(2027, 11, 10))
    assert (on_day.status, day_before.status) == ("EOL", "DUE")


def test_resource_lookup_failure_is_unknown() -> None:
    world = World()
    (pg,) = advise.resources(matrix({"pg": MatrixResource(version="17.2", product="postgresql")}), world.facts(), TODAY)
    assert pg.status == "UNKNOWN" and pg.recommended is None


# ---------------------------------------------------------------- the matrix file


def load(tmp_path: Path, text: str) -> MatrixInfo:
    p = tmp_path / "m.toml"
    p.write_text(text, encoding="utf-8")
    return horizon.load_matrix(str(p), TODAY)


def test_matrix_holds_and_resources_load(tmp_path: Path) -> None:
    m = load(
        tmp_path,
        '[holds]\nTorch = "<2.7"\n\n[resources.postgres]\nversion = "17.2"\nproduct = "postgresql"\n\n'
        '[resources.zitadel]\nversion = "v4.20.8"\nneeds = { postgres = ">=14,<18" }\nnote = "vendor docs 2026-12"\n',
    )
    assert m.holds == {"torch": "<2.7"}
    assert m.resources["zitadel"].needs == {"postgres": ">=14,<18"} and m.resources["zitadel"].product is None
    assert m.resources["postgres"].product == "postgresql"


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ('[holds]\ntorch = "not a range"\n', "holds.torch: not a version range"),
        ("[holds]\ntorch = 2\n", "holds.torch: a version range is needed"),
        ('[resources.pg]\nversion = "17"\nport = 5432\n', "only 'version', 'product', 'needs' and 'note'"),
        ('[resources.pg]\nproduct = "postgresql"\n', "resources.pg.version: the version in use is needed"),
        ('[resources.app]\nversion = "1"\nneeds = { pg = ">=14" }\n', "resources.app.needs.pg: no resource named 'pg'"),
    ],
)
def test_matrix_refuses_bad_holds_and_resources(tmp_path: Path, text: str, message: str) -> None:
    with pytest.raises(horizon.MatrixError, match=re.escape(message)):
        load(tmp_path, text)


def test_draft_matrix_loads_and_is_not_ready(tmp_path: Path) -> None:
    res = ScanResult(tool_version="0", generated_at="t", root=".")
    res._graph = {".venv": {"a": {"version": "1", "requires": ["b==2"]}, "b": {"version": "2", "requires": []},
                            "c": {"version": "1", "requires": ["a>=1"]}}}  # fmt: skip
    res.advice = [rec("lib", "1.0", "1.2", AlsoMove(package="app", version="2.0", to="2.1", reason="r"))]
    res.matrix = matrix({"pg": MatrixResource(version="17.2", product="postgresql", note='say "hi"')})
    res.matrix.holds = {"torch": "<2.7"}
    text = advise.draft_matrix(res, TODAY)
    tomllib.loads(text)
    m = load(tmp_path, text)
    assert not m.ready and m.finalized is None
    assert m.groups["move-lib"].packages == ["app", "lib"] and m.groups["move-lib"].locations == [".venv"]
    assert m.groups["pinned-a"].packages == ["a", "b"]  # c needs a with a lower limit only: not pinned
    assert m.holds == {"torch": "<2.7"} and m.resources["pg"].note == 'say "hi"'


# ---------------------------------------------------------------- compat


def test_platform_names_and_tags() -> None:
    linux = compat.platform("linux-x86_64")
    assert "manylinux2014_x86_64" in linux.tags and "manylinux_2_28_x86_64" in linux.tags
    assert "manylinux_2_34_x86_64" not in linux.tags
    assert "manylinux_2_34_x86_64" in compat.platform("manylinux_2_34_x86_64").tags
    assert compat.platform("windows-x86_64").tags == ("win_amd64",)
    assert compat.platform("windows-x86_64").markers["sys_platform"] == "win32"
    assert compat.platform(None).name.startswith("this machine")
    with pytest.raises(compat.PlatformError):
        compat.platform("solaris")


def test_supported_tags_follow_the_projects_python() -> None:
    from packaging.tags import Tag

    tags311 = compat.supported_tags("3.11", compat.platform("linux-x86_64"))
    assert Tag("cp311", "cp311", "manylinux2014_x86_64") in tags311
    assert Tag("cp38", "abi3", "manylinux2014_x86_64") in tags311
    assert Tag("py3", "none", "any") in tags311
    assert Tag("cp312", "cp312", "manylinux2014_x86_64") not in tags311


@pytest.mark.parametrize(
    ("old", "new", "kind"),
    [("1.2.3", "1.2.4", "patch"), ("1.2.3", "1.3.0", "minor"), ("1.2.3", "2.0", "MAJOR"), ("0.4.1", "0.5.0", "MAJOR"),
     ("0.4.1", "0.4.2", "patch"), ("x", "1", None)],
)  # fmt: skip
def test_change_kind(old: str, new: str, kind: str | None) -> None:
    assert compat.change(old, new) == kind


def test_python_ok_reads_requires_python() -> None:
    rel = compat.Release("1", ">=3.10,<3.13", (), True, False, None)
    assert compat.python_ok(rel, "3.12.4") and not compat.python_ok(rel, "3.13")
    assert compat.python_ok(compat.Release("1", None, (), True, False, None), "3.14")
    assert compat.python_ok(compat.Release("1", ">=3.x", (), True, False, None), "3.14")  # broken: as pip, accepted


# ---------------------------------------------------------------- the command


def venv(root: Path, dists: dict[str, tuple[str, list[str]]], python: str = "3.11.9") -> None:
    (root / ".venv").mkdir(parents=True)
    (root / ".venv" / "pyvenv.cfg").write_text(f"home = x\nversion = {python}\n", encoding="utf-8")
    for name, (version, requires) in dists.items():
        meta = root / ".venv" / "Lib" / "site-packages" / f"{name}-{version}.dist-info" / "METADATA"
        meta.parent.mkdir(parents=True)
        lines = [
            "Metadata-Version: 2.1",
            f"Name: {name}",
            f"Version: {version}",
            *(f"Requires-Dist: {r}" for r in requires),
        ]
        meta.write_text("\n".join(lines) + "\n", encoding="utf-8")


def cli_world() -> World:
    world = World().release("lib", "1.0").release("lib", "1.1").release("lib", "1.2")
    world.release("app", "2.0", requires=("lib<1.2",)).release("app", "2.1", requires=("lib<2",))
    world.vulns[("lib", "1.0")] = ["GHSA-lib"]
    world.vulns[("lib", "1.1")] = ["GHSA-lib2"]
    world.records["GHSA-lib"] = {
        "id": "GHSA-lib",
        "summary": "bad",
        "affected": [{"package": {"ecosystem": "PyPI", "name": "lib"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.1"}]}]}],
        "database_specific": {"severity": "HIGH"},
    }  # fmt: skip
    world.eol["python"] = python_eol()
    return world


def test_cli_advise_end_to_end(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    venv(tmp_path / "p", {"lib": ("1.0", []), "app": ("2.0", ["lib<1.2"])})
    pip = FakePip()
    monkeypatch.setattr(advise, "_run", pip)
    out, md, draft = tmp_path / "r.json", tmp_path / "r.md", tmp_path / "draft.toml"
    code = main(
        ["advise", str(tmp_path / "p"), "--no-enrich", "--no-ai", "--platform", "windows-x86_64", "--fail-on", "none",
         "--format", "json", "-o", str(out), "--report", f"markdown={md}", "--write-matrix", str(draft)],
        http=cli_world().http(),
    )  # fmt: skip
    assert code == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    (a,) = data["advice"]
    assert (a["package"], a["recommended"], a["proof"], a["python"]) == ("lib", "1.2", "yes", "3.11.9")
    assert a["also_move"][0]["package"] == "app" and a["also_move"][0]["to"] == "2.1"
    assert data["python_readiness"][0]["current"] == "3.11.9"
    assert any(s["name"] == "advise" and s["status"] == "ok" for s in data["sources"])
    text = md.read_text(encoding="utf-8")
    assert "## Recommended versions" in text and "cannot prove the application behaves the same" in text
    assert "| .venv | lib | 1.0 | 1.2 | minor |" in text
    assert horizon.load_matrix(str(draft), TODAY).groups["move-lib"].packages == ["app", "lib"]
    assert pip.sets[0] == ["app==2.1", "lib==1.2"]


def test_cli_advise_no_resolve_runs_no_pip(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    venv(tmp_path / "p", {"lib": ("1.0", [])})
    pip = FakePip()
    monkeypatch.setattr(advise, "_run", pip)
    out = tmp_path / "r.json"
    args = ["advise", str(tmp_path / "p"), "--no-enrich", "--no-ai", "--no-resolve", "--fail-on", "none"]
    assert main([*args, "--format", "json", "-o", str(out)], http=cli_world().http()) == 0
    assert pip.cmds == [] and json.loads(out.read_text(encoding="utf-8"))["advice"][0]["proof"] == "not run"


@pytest.mark.parametrize(
    "extra",
    [["--python", "three"], ["--python", "2.7"], ["--platform", "solaris"]],
)
def test_cli_advise_usage_errors(tmp_path: Path, extra: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["advise", str(tmp_path), *extra], http=World().http())
    assert exc.value.code == 2


def test_cli_advise_never_overwrites_a_matrix(tmp_path: Path) -> None:
    existing = tmp_path / "m.toml"
    existing.write_text("# mine\n", encoding="utf-8")
    with pytest.raises(SystemExit) as exc:
        main(["advise", str(tmp_path), "--write-matrix", str(existing)], http=World().http())
    assert exc.value.code == 2 and existing.read_text(encoding="utf-8") == "# mine\n"


def test_sarif_message_carries_the_recommendation() -> None:
    res = ScanResult(tool_version="0", generated_at="t", root=".")
    res.findings = [vuln("lib", "1.0", ["1.1"])]
    res.advice = [rec("lib", "1.0", "1.2")]
    res.advice[0].proof = "yes"
    doc = json.loads(sarif.render(res))
    assert doc["runs"][0]["results"][0]["message"]["text"].endswith(
        "Recommended: 1.2 (smallest safe step; pip proof: yes)."
    )
    assert "## Recommended versions" in markdown.render(res)


def test_a_blocked_package_names_the_step_that_moves_it() -> None:
    core = Advice(location=".venv", package="core", version="0.3", status="BLOCKED")
    lib = rec("lib", "0.3", "1.3", AlsoMove(package="core", version="0.3", to="1.4", reason="r"))
    advise._covered([core, lib])
    assert core.notes == ["moves to 1.4 as part of lib 1.3 (see that row)"]
    assert lib.notes == []


def test_a_package_needed_only_on_this_machines_platform_is_left_out_for_another_platform() -> None:
    # CIP 2026-12-11: .venv-hybrid made on Windows, planned for Linux: mcp needs pywin32 only on win32
    other = "linux-x86_64" if sys.platform == "win32" else "windows-x86_64"
    req = f'winonly>=1; sys_platform == "{sys.platform}"'
    w = where({"app": "1.0", "winonly": "1.0"}, {"app": [req]}, plat=other)
    assert w.elsewhere == {"winonly"}
    world = World().release("app", "1.0").release("app", "1.1").release("winonly", "1.0")
    lines, left = advise._set(w, world.facts(), {})
    assert lines == ["app==1.0"] and left == ["winonly (needed only on this machine's platform)"]
    same = {"win32": "windows-x86_64", "darwin": "macos-arm64"}.get(sys.platform, "linux-x86_64")
    assert where({"app": "1.0", "winonly": "1.0"}, {"app": [req]}, plat=same).elsewhere == set()  # same OS: kept
