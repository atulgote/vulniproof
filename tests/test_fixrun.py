"""Fix dry run and apply (VP-110; BRD BR-42, BR-44; architecture AD-36; owner decisions Q11-Q14 of 2026-12-15):
pip's report + re-scan by default, a candidate environment only when asked and only within the download limit
(default 200 MB, adjustable, a warning when hit), the project's tests only with --run-tests; apply only after GO on
the same commit, pins rewritten, final commit on the fix branch, never a push."""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any

import pytest
from recorded import RecordedTransport
from test_store import HAS_GIT, REQ, git, make_repo, saving  # noqa: F401 - the fixture

from vulniproof import fix, fixrun
from vulniproof import matrix as m
from vulniproof.cli import main
from vulniproof.config import Project
from vulniproof.http import HttpClient
from vulniproof.store import settings_text

MB = 1024 * 1024


# ---------------------------------------------------------------- pieces


def _part(package: str, place: str, target: str | None, moves: list[str] | None = None) -> fix.Part:
    return fix.Part(package=package, version="1.0", place=place, ids=["CVE-1"], severity="HIGH", target=target,
                    moves=moves or [], readiness="r")  # fmt: skip


def _record(parts: list[fix.Part]) -> fix.FixRecord:
    return fix.FixRecord(vr="VR-001", slug="s", branch="fix/vuln-VR-001-s", packages=sorted({p.package for p in parts}),
                         ids=["CVE-1"], severity="HIGH", parts=parts)  # fmt: skip


def test_changes_per_place_take_the_targets_and_the_also_moves() -> None:
    rec = _record([_part("numpy", ".venv", "2.0", ["SciPy 1.0 -> 1.1"]), _part("numpy", "req.txt", "2.0"),
                   _part("pillow", ".venv", None)])  # fmt: skip
    by, missing = fixrun.changes_by_place(rec)
    assert by == {".venv": {"numpy": ("1.0", "2.0"), "scipy": ("1.0", "1.1")}, "req.txt": {"numpy": ("1.0", "2.0")}}
    assert missing == ["pillow 1.0 in .venv: no fix known"]


def _doc() -> m.MatrixDoc:
    g = m.Generated(by="T", at="x", tool_version="t", main_branch="main")
    s = m.Summary(environments={}, requirement_files={}, ties=0, ties_not_holding=0, groups=0, version_differs=0)
    rows = [
        m.InventoryRow(package="numpy", status="declared",
                       installed=[m.Installed(environment=".venv", version="1.0", declared_here=True, flag="declared")],
                       declared=[m.Declared(file="req.txt", version="1.0", pinned=True)]),
        m.InventoryRow(package="pip", status="x",
                       installed=[m.Installed(environment=".venv", version="24.0", flag="environment tooling")]),
        m.InventoryRow(package="flask", status="declared", declared=[m.Declared(file="req.txt", version="2.0")]),
        m.InventoryRow(package="rich", status="declared", declared=[m.Declared(file="req.txt")]),
    ]  # fmt: skip
    return m.MatrixDoc(rows=rows, ties=[], groups=[], pairs={".venv": ["req.txt"]}, impacts=[], project="p",
                       generated=g, content_sha256="h", summary=s)  # fmt: skip


def test_the_candidate_is_the_whole_place_with_the_changes() -> None:
    doc = _doc()
    assert fixrun.place_kind(doc, ".venv") == "environment" and fixrun.place_kind(doc, "req.txt") == "requirement file"
    assert fixrun.candidate_lines(doc, ".venv", "environment", {"numpy": ("1.0", "2.0")}) == ["numpy==2.0"]
    assert fixrun.candidate_lines(doc, "req.txt", "requirement file", {"scipy": ("1.0", "1.1")}) == [
        "flask>=2.0", "numpy==1.0", "rich", "scipy==1.1"
    ]  # fmt: skip


def test_apply_moves_a_pin_raises_the_lower_limit_of_a_range_and_says_what_it_cannot_change() -> None:
    text = "# deps\r\nNumPy[extra] == 1.0 ; python_version>'3' # keep\r\nnumpy-quaternion==1.0\r\nflask>=2.0\r\n"
    new, notes, problems = fixrun.rewrite(text, {"numpy": ("1.0", "2.0"), "scipy": ("1.0", "1.1")}, "VR-001")
    assert problems == []
    assert new == (
        "# deps\r\nNumPy[extra] == 2.0 ; python_version>'3' # keep\r\nnumpy-quaternion==1.0\r\nflask>=2.0\r\n"
        "scipy==1.1  # pinned by vulniproof VR-001\r\n"
    )
    assert notes[0].endswith("NumPy[extra] == 2.0 ; python_version>'3' # keep")
    assert notes[1] == "(not declared) -> scipy==1.1"
    _, _, problems = fixrun.rewrite("numpy==0.9\n", {"numpy": ("1.0", "2.0")}, "VR-001")
    assert "is pinned at 0.9, the dry run moved it from 1.0" in problems[0]


@pytest.mark.parametrize(
    ("line", "want"),
    [
        # ask-a-question, 2026-12-16: the dry run said GO, apply refused the range
        ("openai>=1.61.0,<3", "openai>=2.20.0,<3"),
        ("openai[x] >= 1.61.0 , < 3 ; os_name>'3'  # why", "openai[x] >= 2.20.0 , < 3 ; os_name>'3'  # why"),
        ("openai", "openai>=2.20.0"),
        ("openai  # any", "openai>=2.20.0  # any"),
        ("openai<3", "openai<3,>=2.20.0"),
        ("openai~=1.61", None),  # below 2: does not allow the new version
        ("openai>=1.61.0,<2", None),
        ("openai==1.61.0,<2", None),
        ("openai==1.*", None),
        ("openai @ https://example.org/openai.whl", None),
        # changed by hand before: nothing to do
        ("openai==2.20.0", "openai==2.20.0"),
        ("openai>=2.20.0,<3", "openai>=2.20.0,<3"),
        ("openai==2.20", "openai==2.20"),
    ],
)  # fmt: skip
def test_each_shape_of_a_requirement_line(line: str, want: str | None) -> None:
    new, notes, problems = fixrun.rewrite(f"{line}\nother==1.0\n", {"openai": ("1.61.0", "2.20.0")}, "VR-001")
    assert new == f"{want or line}\nother==1.0\n"
    assert len(problems) == (want is None) and len(notes) == (want is not None and want != line)
    if problems:
        assert "set openai to 2.20.0: change it by hand, commit, then run the dry run again" in problems[0]


def test_hashes_of_the_old_version_are_never_kept_for_the_new_one() -> None:
    text = "requests==2.19.0 \\\n    --hash=sha256:aa \\\n    --hash=sha256:bb\n"
    new, notes, problems = fixrun.rewrite(text, {"requests": ("2.19.0", "2.33.0")}, "VR-001")
    assert new == text and notes == []
    assert "has hashes of 2.19.0: make the file again for 2.33.0" in problems[0]
    assert fixrun.rewrite(text.replace("2.19.0", "2.33.0"), {"requests": ("2.19.0", "2.33.0")}, "VR-001")[2] == []
    one_line = "requests==2.19.0 --hash=sha256:aa\n"
    assert fixrun.rewrite(one_line, {"requests": ("2.19.0", "2.33.0")}, "VR-001")[2]


def test_pyproject_is_never_edited_and_accepted_once_changed_by_hand(tmp_path: Path) -> None:
    f = tmp_path / "pyproject.toml"
    change = {"requests": ("2.19.0", "2.33.0")}
    body = '[project]\nname = "p"\nversion = "1"\ndependencies = ["requests=={}"]\n'
    f.write_text(body.format("2.19.0"), encoding="utf-8")
    new, _, problems = fixrun.edit(str(tmp_path), "pyproject.toml", change, "VR-001")
    assert new is None and "requests (now 2.19.0)" in problems[0] and "set requests to 2.33.0 here" in problems[0]
    f.write_text(body.format("2.33.0"), encoding="utf-8")
    assert fixrun.edit(str(tmp_path), "pyproject.toml", change, "VR-001") == (None, [], [])
    assert fixrun.edit(str(tmp_path), "pyproject.toml", {"numpy": ("1.0", "2.0")}, "VR-001")[2]  # not in it


def _sizes_client(sizes: dict[str, int | None]) -> HttpClient:
    def transport(method: str, url: str, body: bytes | None, timeout: float) -> tuple[int, bytes]:
        name, version = url.split("/pypi/", 1)[1].split("/")[:2]
        size = sizes[name]
        urls = [] if size is None else [{"filename": f"{name}-{version}-py3-none-any.whl", "size": size}]
        return 200, json.dumps({"urls": urls}).encode()

    return HttpClient(transport, sleep=lambda s: None)


def _item(name: str, version: str = "1.0") -> dict[str, Any]:
    url = f"https://files.pythonhosted.org/packages/xx/{name}-{version}-py3-none-any.whl"
    return {"metadata": {"name": name, "version": version},
            "download_info": {"url": url, "archive_info": {"hashes": {"sha256": "ab" * 32}}}}  # fmt: skip


def test_download_size_from_pypi_and_an_unlisted_size_is_unknown() -> None:
    total, each = fixrun.sizes([_item("torch"), _item("six")], _sizes_client({"torch": 2300 * MB, "six": MB}))
    assert total == 2301 * MB and each[0][1] == "torch 1.0: 2300.0 MB"
    total, each = fixrun.sizes([_item("torch"), _item("six")], _sizes_client({"torch": None, "six": MB}))
    assert total is None and "torch 1.0: size not listed" in [t for _, t in each]
    msg = fixrun.limit_message("VR-004", ".venv", 2301 * MB, ["torch 1.0: 2300.0 MB"], 200)
    assert "needs about 2,301 MB of downloads (torch 1.0: 2300.0 MB), above the download limit of 200 MB" in msg
    assert "Nothing was downloaded" in msg and "download_limit_mb in vulniproof/settings.toml" in msg
    assert "--download-limit-mb 2401" in msg
    assert "an unknown amount" in fixrun.limit_message("VR-004", ".venv", None, [], 200)


def test_the_limit_is_a_setting_with_200_mb_by_default_and_init_writes_it() -> None:
    assert Project().download_limit_mb == 200
    with pytest.raises(ValueError):
        Project(download_limit_mb=-1)
    text = settings_text(main_branch="main")
    assert "download_limit_mb = 200" in text and "nothing is downloaded" in text.lower()
    assert "runs it only when\n# you ask" in text


def test_candidate_environments_never_live_inside_the_project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(fixrun.ENV_DIR_VAR, raising=False)
    home = fixrun.env_home("my proj")
    assert home.endswith(os.path.join("vulniproof", "envs", "my-proj"))
    assert fixrun.inside(str(tmp_path / "a" / "b"), str(tmp_path)) and not fixrun.inside(
        str(tmp_path), str(tmp_path / "a")
    )
    assert fixrun.env_home("p", str(tmp_path / "x")) == str(tmp_path / "x" / "p")


# ---------------------------------------------------------------- through the command line, in a git repository


class Pip:
    """Stands in for pip and the test command: writes the report the test asks for, records every command."""

    def __init__(
        self, install: list[dict[str, Any]], fail: str = "", as_is: list[dict[str, Any]] | str | None = None
    ) -> None:
        """`as_is`: the answer for the requirement file without the fix (a text: pip fails with it)."""
        self.install, self.fail, self.as_is = install, fail, as_is
        self.calls: list[list[str]] = []

    def __call__(self, cmd: list[str], cwd: str | None, env: dict[str, str] | None, timeout: int) -> tuple[int, str]:
        self.calls.append(cmd)
        if "--report" in cmd:
            asked = Path(cmd[cmd.index("-r") + 1]).read_text(encoding="utf-8").split()
            old = self.as_is is not None and REQ.strip() in asked
            if fail := self.as_is if old and isinstance(self.as_is, str) else self.fail:
                # as pip 26: what clashes is information, so not printed with --quiet
                return 1, fail.split("The conflict is caused by:")[0] if "--quiet" in cmd else fail
            with open(cmd[cmd.index("--report") + 1], "w", encoding="utf-8") as fh:
                json.dump({"install": self.as_is if old else self.install}, fh)
            return 0, ""
        if cmd[-1] == "freeze" or "freeze" in cmd:
            return 0, "requests==2.19.0\n"
        return 0, "1 passed"


def _client(sizes: dict[str, int | None]) -> HttpClient:
    """Recorded answers; OSV for a version not recorded: no vulnerability; PyPI file sizes as given."""
    recorded = RecordedTransport()
    pypi = _sizes_client(sizes)

    def transport(method: str, url: str, body: bytes | None, timeout: float) -> tuple[int, bytes]:
        one_version = url.startswith("https://pypi.org/pypi/") and url.endswith("/json") and url.count("/") == 6
        if one_version and url.split("/pypi/", 1)[1].split("/")[0] in sizes:
            return pypi._transport(method, url, body, timeout)
        if url.endswith("/v1/querybatch") and body is not None:
            out = []
            for q in json.loads(body)["queries"]:
                try:
                    out.append(json.loads(recorded(method, url, json.dumps({"queries": [q]}).encode(), timeout)[1])
                               ["results"][0])  # fmt: skip
                except AssertionError:
                    out.append({})
            return 200, json.dumps({"results": out}).encode()
        return recorded(method, url, body, timeout)

    return HttpClient(transport, sleep=lambda s: None)


def _started(tmp_path: Path, http: HttpClient, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, str]:
    proj = make_repo(tmp_path / "repo", {"requirements.txt": REQ})
    monkeypatch.chdir(proj)
    main(["scan", ".", "--no-ai", "--fail-on", "none", "-q"], http=http)
    assert main(["fix", "plan"]) == 0
    git(proj, "add", "-A")
    git(proj, "commit", "-qm", "matrix, register, plan")
    assert main(["fix", "start", "VR-001"]) == 0
    plan = fix.read_plan(str(proj / "vulniproof" / "fixes" / "plan.json"))
    assert plan is not None
    target = plan.fixes[0].parts[0].target
    assert target
    return proj, target


@pytest.mark.usefixtures("saving")
@pytest.mark.skipif(not HAS_GIT, reason="git not installed")
def test_dry_run_go_then_apply_commits_the_new_pin_on_the_fix_branch(
    http: HttpClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    proj, target = _started(tmp_path, http, monkeypatch)
    capsys.readouterr()
    client = _client({"requests": 60 * 1024})
    pip = Pip([_item("requests", target)])
    monkeypatch.setattr(fixrun, "_run", pip)
    assert main(["fix", "apply", "VR-001"]) == 2
    assert "no readable dry run for VR-001" in capsys.readouterr().err
    assert main(["fix", "dry-run", "VR-001"], http=client) == 0
    out = capsys.readouterr()
    assert "requirements.txt: resolve: pass" in out.out and "re-scan: pass" in out.out
    assert "not run: the project's tests: not run (ask with --run-tests)" in out.out
    assert "VR-001: dry run GO" in out.out
    assert len(pip.calls) == 1 and "--dry-run" in pip.calls[0]  # pip's report only: nothing built, no tests
    d = json.loads((proj / "vulniproof" / "fixes" / "VR-001" / "dry-run.json").read_text(encoding="utf-8"))
    assert d["schema"] == "vulniproof-fix-dry-run/v1" and d["verdict"] == "GO" and d["download_limit_mb"] == 200
    assert d["commit"] == git(proj, "rev-parse", "HEAD")
    assert d["places"][0]["candidate"] == [f"requests=={target}"] and d["places"][0]["download_mb"] == 0.1
    md = (proj / "vulniproof" / "fixes" / "VR-001" / "dry-run.md").read_text(encoding="utf-8")
    assert md.startswith("# VR-001: dry run — **GO**")
    assert str(tmp_path) not in json.dumps(d).replace("\\\\", "\\")  # no local path in the record
    # apply: the pin moves, one commit on the fix branch, nothing else
    before = git(proj, "rev-parse", "HEAD")
    assert main(["fix", "apply", "VR-001"]) == 0
    assert "applied and committed" in capsys.readouterr().out
    assert (proj / "requirements.txt").read_text(encoding="utf-8") == f"requests=={target}\n"
    assert git(proj, "rev-parse", "HEAD~1") == before and git(proj, "status", "--porcelain") == ""
    assert git(proj, "rev-parse", "--abbrev-ref", "HEAD") == "fix/vuln-VR-001-requests"
    assert git(proj, "log", "-1", "--format=%s").startswith("VR-001: requests to the fixed versions")
    shown = git(proj, "show", "--name-only", "--format=", "HEAD").split()
    assert "requirements.txt" in shown and "vulniproof/fixes/VR-001/apply.json" in shown
    # a second apply: the dry run is bound to the commit before
    assert main(["fix", "apply", "VR-001"]) == 2 and "run the dry run again" in capsys.readouterr().err


@pytest.mark.usefixtures("saving")
@pytest.mark.skipif(not HAS_GIT, reason="git not installed")
def test_over_the_download_limit_nothing_is_built_and_the_user_is_told_how_to_raise_it(
    http: HttpClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    proj, target = _started(tmp_path, http, monkeypatch)
    monkeypatch.setenv(fixrun.ENV_DIR_VAR, str(tmp_path / "envs"))
    capsys.readouterr()
    pip = Pip([_item("requests", target)])
    monkeypatch.setattr(fixrun, "_run", pip)
    client = _client({"requests": 300 * MB})
    assert main(["fix", "dry-run", "VR-001", "--build-env"], http=client) == 1
    out = capsys.readouterr()
    assert (
        "vulniproof: warning: VR-001 dry run, requirements.txt: a candidate environment needs about 300 MB" in out.err
    )
    assert "above the download limit of 200 MB (BR-44). Nothing was downloaded." in out.err
    assert "VR-001: dry run STOP" in out.out
    assert len(pip.calls) == 1 and not (tmp_path / "envs").exists()  # no venv, no install
    log = (proj / "vulniproof" / "fixes" / "VR-001" / "dry-run.log").read_text(encoding="utf-8")
    assert "above the download limit of 200 MB" in log
    d = json.loads((proj / "vulniproof" / "fixes" / "VR-001" / "dry-run.json").read_text(encoding="utf-8"))
    assert d["verdict"] == "STOP" and "above the download limit" in d["warnings"][0]
    # this run only: a higher limit builds it (venv, hashed install, pip check), outside the project
    assert main(["fix", "dry-run", "VR-001", "--build-env", "--download-limit-mb", "400"], http=client) == 0
    kinds = [" ".join(c) for c in pip.calls[2:]]
    assert any("-m venv --without-pip" in k for k in kinds)
    assert any("--require-hashes" in k and "--no-deps" in k for k in kinds) and any(k.endswith(" check") for k in kinds)
    venv = next(c for c in pip.calls if "venv" in c)[-1]
    assert venv.startswith(str(tmp_path / "envs")) and not fixrun.inside(venv, str(proj))
    assert not os.path.exists(venv)  # removed afterwards (--keep-env keeps it)
    assert os.listdir(tmp_path / "envs") == []  # and no empty folders left behind
    # 0: never a candidate environment
    assert main(["fix", "dry-run", "VR-001", "--build-env", "--download-limit-mb", "0"], http=client) == 1
    # a size PyPI does not list counts as over the limit
    capsys.readouterr()
    unknown = _client({"requests": None})
    assert main(["fix", "dry-run", "VR-001", "--build-env", "--download-limit-mb", "400"], http=unknown) == 1
    assert "needs an unknown amount of downloads" in capsys.readouterr().err
    # candidate environments never inside the project
    monkeypatch.setenv(fixrun.ENV_DIR_VAR, str(proj / "envs"))
    assert main(["fix", "dry-run", "VR-001", "--build-env", "--download-limit-mb", "400"], http=client) == 2
    assert "is inside the project" in capsys.readouterr().err
    # without --build-env the size is shown, and why it does not stop this run
    monkeypatch.setenv(fixrun.ENV_DIR_VAR, str(tmp_path / "envs"))
    assert main(["fix", "dry-run", "VR-001"], http=client) == 0
    assert (
        "download size: pass: a candidate environment would download 300.0 MB; above the download limit of 200 MB "
        "(nothing is downloaded now; the limit applies to --build-env)" in capsys.readouterr().out
    )


@pytest.mark.usefixtures("saving")
@pytest.mark.skipif(not HAS_GIT, reason="git not installed")
def test_tests_run_only_when_asked_and_a_set_that_does_not_resolve_or_keeps_the_ids_is_stop(
    http: HttpClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    proj, target = _started(tmp_path, http, monkeypatch)
    monkeypatch.setenv(fixrun.ENV_DIR_VAR, str(tmp_path / "envs"))
    settings = proj / "vulniproof" / "settings.toml"
    text = settings.read_text(encoding="utf-8")
    settings.write_text(re.sub(r'test_command = ""', 'test_command = "pytest -q"', text), encoding="utf-8")
    git(proj, "add", "-A")
    git(proj, "commit", "-qm", "test command")
    capsys.readouterr()
    client = _client({"requests": MB})
    pip = Pip([_item("requests", target)])
    monkeypatch.setattr(fixrun, "_run", pip)
    assert main(["fix", "dry-run", "VR-001", "--run-tests"], http=client) == 0
    assert ["pytest", "-q"] in pip.calls and "tests: pass" in capsys.readouterr().out
    # pip cannot resolve the fixed set: STOP with pip's words
    monkeypatch.setattr(fixrun, "_run", Pip([], fail="ERROR: ResolutionImpossible: conflict in x"))
    assert main(["fix", "dry-run", "VR-001"], http=client) == 1
    assert "resolve: stop: ERROR: ResolutionImpossible: conflict in x" in capsys.readouterr().out
    # a dependency with no wheel for this Python: left out once, STOP, and the user is told about the python setting
    no_wheel = (
        "ERROR: Ignored the following versions that require a different python version: 9.0 Requires-Python >=3.11\n"
        "ERROR: No matching distribution found for antlr-x==4.9.* (from hydra-x)"
    )
    monkeypatch.setattr(fixrun, "_run", Pip([], fail=no_wheel))
    assert main(["fix", "dry-run", "VR-001"], http=client) == 1
    capsys.readouterr()
    dry = json.loads((proj / "vulniproof" / "fixes" / "VR-001" / fixrun.DRY_JSON).read_text(encoding="utf-8"))
    (left,) = [w for w in dry["warnings"] if "left out" in w]
    assert left.count("antlr-x") == 1 and 'python = "3.10"' in left
    assert dry["reasons"] == [
        "requirements.txt: the fixed set does not resolve: ERROR: No matching distribution found for antlr-x==4.9.* "
        "(from hydra-x)"
    ]
    # the "fixed" version still has the record's ids: STOP
    monkeypatch.setattr(fixrun, "_run", Pip([_item("requests", "2.19.0")]))
    assert main(["fix", "dry-run", "VR-001"], http=client) == 1
    assert "re-scan: stop: still found:" in capsys.readouterr().out
    assert main(["fix", "apply", "VR-001"]) == 2 and "says STOP" in capsys.readouterr().err  # never after a STOP
    # pip names what clashes: shown, not only the lines of a temporary file
    clash = (
        "ERROR: Cannot install -r C:\\Temp\\set.txt (line 1) because these package versions have conflicting "
        "dependencies.\n\nThe conflict is caused by:\n    app 2.0 depends on lib<1.2\n\nTo fix this you could try to:\n"
    )
    monkeypatch.setattr(fixrun, "_run", Pip([], fail=clash))
    assert main(["fix", "dry-run", "VR-001"], http=client) == 1
    assert "resolve: stop: conflict: app 2.0 depends on lib<1.2\n" in capsys.readouterr().out
    # a new id the project did not have (the fix pulls it in, the file as it is does not): STOP
    with_jinja = [_item("requests", target), _item("jinja2", "2.10")]
    monkeypatch.setattr(fixrun, "_run", Pip(with_jinja, as_is=[_item("requests", "2.19.0")]))
    assert main(["fix", "dry-run", "VR-001"], http=client) == 1
    assert "new:" in capsys.readouterr().out
    # the file as it is now does not resolve: it cannot be told, so STOP, and the reason says so
    monkeypatch.setattr(fixrun, "_run", Pip(with_jinja, as_is="ERROR: ResolutionImpossible: conflict in old"))
    assert main(["fix", "dry-run", "VR-001"], http=client) == 1
    out = capsys.readouterr().out
    assert "new:" in out and "could not be checked: ERROR: ResolutionImpossible: conflict in old)" in out
    # a change outside the record's folder: refused
    (proj / "stray.txt").write_text("x", encoding="utf-8")
    assert main(["fix", "dry-run", "VR-001"], http=client) == 2
    assert "uncommitted changes outside vulniproof/fixes/VR-001/: stray.txt" in capsys.readouterr().err
    # off the fix branch: refused
    git(proj, "stash", "-q", "-u")
    git(proj, "switch", "-q", "main")
    assert main(["fix", "dry-run", "VR-001"], http=client) == 2
    assert "switch to the branch of VR-001" in capsys.readouterr().err


@pytest.mark.usefixtures("saving")
@pytest.mark.skipif(not HAS_GIT, reason="git not installed")
def test_an_id_in_a_package_the_file_does_not_name_is_not_new_when_the_file_has_it_without_the_fix(
    http: HttpClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """CIP dry run 2026-12-15: 54 ids in packages the 20 pins pull in (one with no fix at all) stopped every fix."""
    proj, target = _started(tmp_path, http, monkeypatch)
    capsys.readouterr()
    client = _client({"requests": MB, "jinja2": MB})
    pip = Pip([_item("requests", target), _item("jinja2", "2.10")],
              as_is=[_item("requests", "2.19.0"), _item("jinja2", "2.10")])  # fmt: skip
    monkeypatch.setattr(fixrun, "_run", pip)
    assert main(["fix", "dry-run", "VR-001"], http=client) == 0
    out = capsys.readouterr().out
    assert "re-scan: pass: the record's ids are gone; no new id" in out and "VR-001: dry run GO" in out
    assert len(pip.calls) == 2  # the fixed set, then the file as it is now
    d = json.loads((proj / "vulniproof" / "fixes" / "VR-001" / "dry-run.json").read_text(encoding="utf-8"))
    ids = d["places"][0]["indirect_ids"]
    assert ids and d["places"][0]["new_ids"] == []
    (told,) = d["warnings"]
    assert told.startswith(f"requirements.txt: {len(ids)} known vulnerability id(s) in packages the file does not name")
    assert "(jinja2 2.10)" in told and "open with and without this fix" in told


@pytest.mark.usefixtures("saving")
@pytest.mark.skipif(not HAS_GIT, reason="git not installed")
def test_go_means_apply_can_change_the_file(
    http: HttpClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    proj, target = _started(tmp_path, http, monkeypatch)
    client = _client({"requests": MB})
    pip = Pip([_item("requests", target)])
    monkeypatch.setattr(fixrun, "_run", pip)
    req = proj / "requirements.txt"
    req.write_text("requests==2.19.0,<2.20\n", encoding="utf-8")
    git(proj, "commit", "-qam", "a limit")
    capsys.readouterr()
    assert main(["fix", "dry-run", "VR-001"], http=client) == 1
    out = capsys.readouterr().out
    assert f"requirements.txt: edit: stop: requests: `requests==2.19.0,<2.20` does not allow {target}" in out
    assert pip.calls == []  # known before pip runs
    # a range: GO names the change, apply writes it
    req.write_text("requests>=2.19.0,<3\n", encoding="utf-8")
    git(proj, "commit", "-qam", "a range")
    assert main(["fix", "dry-run", "VR-001"], http=client) == 0
    assert f"edit: pass: requests>=2.19.0,<3 -> requests>={target},<3" in capsys.readouterr().out
    assert main(["fix", "apply", "VR-001"]) == 0
    assert req.read_text(encoding="utf-8") == f"requests>={target},<3\n"


@pytest.mark.usefixtures("saving")
@pytest.mark.skipif(not HAS_GIT, reason="git not installed")
def test_the_dry_run_is_for_the_platform_in_the_settings_and_says_so(
    http: HttpClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    proj, target = _started(tmp_path, http, monkeypatch)
    monkeypatch.setenv(fixrun.ENV_DIR_VAR, str(tmp_path / "envs"))
    other, tag = "linux-x86_64", "manylinux_2_28_x86_64"
    if sys.platform != "win32":
        other, tag = "windows-x86_64", "win_amd64"
    settings = proj / "vulniproof" / "settings.toml"
    text = settings.read_text(encoding="utf-8")
    assert 'platform = ""' in text
    settings.write_text(text.replace('platform = ""', f'platform = "{other}"'), encoding="utf-8")
    git(proj, "commit", "-qam", "platform")
    client = _client({"requests": MB})
    pip = Pip([_item("requests", target)])
    monkeypatch.setattr(fixrun, "_run", pip)
    capsys.readouterr()
    assert main(["fix", "dry-run", "VR-001"], http=client) == 0
    assert f"packages resolve together for {other}" in capsys.readouterr().out
    (cmd,) = pip.calls
    assert cmd[cmd.index("--platform") + 1] == tag and "-c" in cmd  # the files, and the conditions of a requirement
    folder = proj / "vulniproof" / "fixes" / "VR-001"
    assert json.loads((folder / "dry-run.json").read_text(encoding="utf-8"))["places"][0]["platform"] == other
    assert f", {other})" in (folder / "dry-run.md").read_text(encoding="utf-8")
    # its files do not run on this machine: no candidate environment is built from them
    assert main(["fix", "dry-run", "VR-001", "--build-env"], http=client) == 1
    assert f"a set for {other} cannot be installed on this machine" in capsys.readouterr().out
    assert not any("venv" in c for c in pip.calls)
    # an environment is on this machine: its set is resolved for this machine, whatever the settings say
    monkeypatch.setattr(fixrun, "place_kind", lambda m, place: "environment")
    pip.calls.clear()
    assert main(["fix", "dry-run", "VR-001"], http=client) == 0
    assert "--platform" not in pip.calls[0] and "packages resolve together for this machine" in capsys.readouterr().out


def test_the_schema_files_are_the_models() -> None:
    schemas = Path(__file__).parents[1] / "src" / "vulniproof" / "schemas"
    for name, model in (("fix-dry-run-v1", fixrun.DryRun), ("fix-apply-v1", fixrun.Applied)):
        shipped = json.loads((schemas / f"{name}.schema.json").read_text(encoding="utf-8"))
        assert shipped == model.model_json_schema(by_alias=True)
