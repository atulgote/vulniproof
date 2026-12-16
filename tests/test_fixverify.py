"""Fix verify and restore (VP-111; BRD BR-42, BR-21; owner design of 2026-12-15): apply writes rollback.md with the
fix; verify on main after the merge scans and says KEEP or ROLLBACK recommended, commits nothing; restore makes a
revert branch for the user to push and merge, keeps the record folder as evidence, creates no tag, never pushes."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from test_fixrun import Pip, _client, _item, _started
from test_store import HAS_GIT, git, saving  # noqa: F401 - the fixture

from vulniproof import fix, fixrun, fixverify
from vulniproof.cli import main
from vulniproof.http import HttpClient

# ---------------------------------------------------------------- the verdict, offline


def _started_record(packages: list[str], ids: list[str]) -> fix.Started:
    parts = [fix.Part(package=p, version="1.0", place="requirements.txt", ids=ids, severity="HIGH", target="2.0",
                      moves=[], readiness="r") for p in packages]  # fmt: skip
    rec = fix.FixRecord(vr="VR-001", slug="s", branch="fix/vuln-VR-001-s", packages=packages, ids=ids,
                        severity="HIGH", parts=parts)  # fmt: skip
    return fix.Started(record=rec, started_by="T", started_at="x", base_branch="main", base_commit="a" * 40,
                       plan_commit="p" * 40)  # fmt: skip


def _applied(not_moved: list[str] | None = None) -> fixrun.Applied:
    return fixrun.Applied(vr="VR-001", branch="b", dry_run_commit="c" * 40, by="T", at="x", tool_version="t",
                          not_moved=not_moved or [])  # fmt: skip


def _f(fid: str, package: str, where: str = "requirements.txt", aliases: list[str] | None = None) -> dict[str, object]:
    return {"id": fid, "aliases": aliases or [], "package": package, "version": "2.0", "locations": [where]}


def test_keep_when_the_ids_are_gone_and_nothing_new_in_what_moved() -> None:
    s = _started_record(["torch"], ["CVE-1", "CVE-2"])
    verdict, parts = fixverify.judge(s, _applied(), {"CVE-9"}, [_f("CVE-9", "flask"), _f("CVE-7", "numpy")])
    assert verdict == "KEEP" and parts["closed"] == ["CVE-1", "CVE-2"]
    assert parts["new_elsewhere"] == ["CVE-7 (numpy 2.0 in requirements.txt)"] and parts["new_in_moved"] == []


def test_rollback_names_an_id_still_found_or_new_in_a_moved_package() -> None:
    s = _started_record(["torch"], ["CVE-1", "CVE-2"])
    verdict, parts = fixverify.judge(s, _applied(), set(), [_f("GHSA-x", "torch", aliases=["CVE-1"])])
    assert verdict == "ROLLBACK" and parts["closed"] == ["CVE-2"]
    assert parts["still_open"] == ["CVE-1 (torch 2.0 in requirements.txt)"] and parts["new_in_moved"] == []
    verdict, parts = fixverify.judge(s, _applied(), set(), [_f("CVE-5", "Torch")])
    assert verdict == "ROLLBACK" and parts["new_in_moved"] == ["CVE-5 (Torch 2.0 in requirements.txt)"]
    # an id the register had open before is not new, and the same id in a package not moved is not "still open"
    verdict, _ = fixverify.judge(s, _applied(), {"CVE-5"}, [_f("CVE-5", "torch"), _f("CVE-1", "flask")])
    assert verdict == "KEEP"


def test_an_id_left_only_in_an_environment_the_fix_did_not_move_is_named_but_not_counted() -> None:
    s = _started_record(["torch"], ["CVE-1"])
    applied = _applied([".venv: left as it was (move it with --install, or rebuild it from its requirement files)"])
    verdict, parts = fixverify.judge(s, applied, set(), [_f("CVE-1", "torch", where=".venv")])
    assert verdict == "KEEP" and parts["left_in_environments"] == ["CVE-1 (torch 2.0 in .venv)"]


def test_the_rollback_plan_names_the_commits_and_the_commands() -> None:
    s = _started_record(["torch"], ["CVE-1"])
    applied = _applied()
    applied.lines = ["requirements.txt: torch==1.0 -> torch==2.0"]
    text = fixverify.rollback_text("VR-001", s, applied)
    assert "| Started from | `main` @ `aaaaaaa` |" in text and "| Dry run GO on | `ccccccc` |" in text
    assert "- requirements.txt: torch==1.0 -> torch==2.0" in text
    assert "`vulniproof fix verify VR-001`" in text and "`vulniproof fix restore VR-001`" in text
    assert "`revert/vuln-VR-001`" in text and "no git tags" in text and "- none" in text
    applied.at = "2026-12-15 08:34 UTC"
    assert "| Applied by | T, 2026-12-15 08:34 UTC |" in fixverify.rollback_text("VR-001", s, applied)


def test_the_schema_files_are_the_models() -> None:
    schemas = Path(__file__).parents[1] / "src" / "vulniproof" / "schemas"
    for name, model in (("fix-verify-v1", fixverify.Verified), ("fix-restore-v1", fixverify.Restored)):
        shipped = json.loads((schemas / f"{name}.schema.json").read_text(encoding="utf-8"))
        assert shipped == model.model_json_schema(by_alias=True)


# ---------------------------------------------------------------- through the command line, in a git repository


def _applied_on_branch(
    tmp_path: Path, http: HttpClient, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> tuple[Path, str, HttpClient]:
    proj, target = _started(tmp_path, http, monkeypatch)
    client = _client({"requests": 60 * 1024})
    monkeypatch.setattr(fixrun, "_run", Pip([_item("requests", target)]))
    assert main(["fix", "dry-run", "VR-001"], http=client) == 0
    assert main(["fix", "apply", "VR-001"]) == 0
    capsys.readouterr()
    return proj, target, client


@pytest.mark.usefixtures("saving")
@pytest.mark.skipif(not HAS_GIT, reason="git not installed")
def test_apply_commits_the_rollback_plan_then_verify_on_main_says_keep_and_commits_nothing(
    http: HttpClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    proj, target, client = _applied_on_branch(tmp_path, http, monkeypatch, capsys)
    shown = git(proj, "show", "--name-only", "--format=", "HEAD").split()
    assert "vulniproof/fixes/VR-001/rollback.md" in shown
    plan = (proj / "vulniproof" / "fixes" / "VR-001" / "rollback.md").read_text(encoding="utf-8")
    assert f"requests==2.19.0 -> requests=={target}" in plan
    # verify refuses on the fix branch and before the merge
    assert main(["fix", "verify", "VR-001"], http=client) == 2
    assert "switch to the main branch main" in capsys.readouterr().err
    git(proj, "switch", "-q", "main")
    assert main(["fix", "verify", "VR-001"], http=client) == 2
    assert "merge the fix's pull request first" in capsys.readouterr().err
    git(proj, "merge", "-q", "--no-ff", "-m", "Merge VR-001", "fix/vuln-VR-001-requests")
    head = git(proj, "rev-parse", "HEAD")
    assert main(["fix", "verify", "VR-001"], http=client) == 0
    out = capsys.readouterr().out
    assert "VR-001: verify KEEP" in out and "nothing committed" in out
    v = json.loads((proj / "vulniproof" / "fixes" / "VR-001" / "verify.json").read_text(encoding="utf-8"))
    assert v["schema"] == "vulniproof-fix-verify/v1" and v["verdict"] == "KEEP" and v["commit"] == head
    assert v["closed"] and v["still_open"] == [] and "_scan_main_" in v["run"]
    assert git(proj, "rev-parse", "HEAD") == head  # nothing committed
    reg = json.loads((proj / "vulniproof" / "register.json").read_text(encoding="utf-8"))
    assert {e["id"]: e["status"] for e in reg["entries"]}[v["closed"][0]] in ("fixed", "being fixed")
    md = (proj / "vulniproof" / "fixes" / "VR-001" / "verify.md").read_text(encoding="utf-8")
    assert md.startswith("# VR-001: verify — **KEEP**") and "git branch -d fix/vuln-VR-001-requests" in md
    assert "UTC UTC" not in md and " UTC, by " in md
    assert git(proj, "tag") == ""  # no tags, ever


@pytest.mark.usefixtures("saving")
@pytest.mark.skipif(not HAS_GIT, reason="git not installed")
def test_verify_says_rollback_when_an_id_is_still_found_and_restore_makes_a_revert_branch(
    http: HttpClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    proj, _, client = _applied_on_branch(tmp_path, http, monkeypatch, capsys)
    git(proj, "switch", "-q", "main")
    git(proj, "merge", "-q", "--no-ff", "-m", "Merge VR-001", "fix/vuln-VR-001-requests")
    merge = git(proj, "rev-parse", "HEAD")
    (proj / "requirements.txt").write_text("requests==2.19.0\n", encoding="utf-8")  # someone puts the old pin back
    git(proj, "commit", "-qam", "old pin again")
    assert main(["fix", "verify", "VR-001"], http=client) == 1
    out = capsys.readouterr().out
    assert "still found:" in out and "requests 2.19.0 in requirements.txt" in out
    assert "VR-001: verify ROLLBACK recommended" in out and "fix restore VR-001" in out
    git(proj, "reset", "-q", "--hard", merge)
    # restore: refuses changes outside vulniproof/ and anything staged
    (proj / "app.py").write_text("x = 1\n", encoding="utf-8")
    assert main(["fix", "restore", "VR-001"]) == 2 and "outside vulniproof/" in capsys.readouterr().err
    (proj / "app.py").unlink()
    (proj / "vulniproof" / "notes.md").write_text("x\n", encoding="utf-8")
    git(proj, "add", "vulniproof/notes.md")
    assert main(["fix", "restore", "VR-001"]) == 2 and "staged changes" in capsys.readouterr().err
    git(proj, "rm", "-q", "--cached", "vulniproof/notes.md")
    (proj / "vulniproof" / "notes.md").unlink()
    assert main(["fix", "restore", "VR-001"]) == 0
    out = capsys.readouterr().out
    assert "put back: requirements.txt" in out and "reverted on the new branch revert/vuln-VR-001" in out
    assert "never pushes or merges" in out
    assert git(proj, "rev-parse", "--abbrev-ref", "HEAD") == "revert/vuln-VR-001"
    assert (
        git(proj, "rev-parse", "HEAD~1") == merge
        and git(proj, "status", "--porcelain", "--", ".", ":(exclude)vulniproof") == ""
    )
    assert (proj / "requirements.txt").read_text(encoding="utf-8") == "requests==2.19.0\n"
    folder = proj / "vulniproof" / "fixes" / "VR-001"
    assert (folder / "apply.json").is_file() and (folder / "rollback.md").is_file()  # the evidence stays
    r = json.loads((folder / "restore.json").read_text(encoding="utf-8"))
    assert r["schema"] == "vulniproof-fix-restore/v1" and r["merge"] is True and r["reverted"] == merge
    assert r["files"] == ["requirements.txt"] and r["from_commit"] == merge
    assert git(proj, "log", "-1", "--format=%s").startswith("Revert VR-001: back to the versions before the fix")
    assert "vulniproof/fixes/VR-001/restore.json" in git(proj, "show", "--name-only", "--format=", "HEAD").split()
    assert git(proj, "tag") == ""
    # a second restore: the branch exists already
    git(proj, "switch", "-q", "main")
    assert main(["fix", "restore", "VR-001"]) == 2 and "exists already" in capsys.readouterr().err


@pytest.mark.usefixtures("saving")
@pytest.mark.skipif(not HAS_GIT, reason="git not installed")
def test_restore_after_a_fast_forward_reverts_the_fix_commit_itself(
    http: HttpClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    proj, _, _ = _applied_on_branch(tmp_path, http, monkeypatch, capsys)
    fix_commit = git(proj, "rev-parse", "HEAD")
    git(proj, "switch", "-q", "main")
    git(proj, "merge", "-q", "--ff-only", "fix/vuln-VR-001-requests")
    assert fixverify.fix_target(str(proj), fix_commit) == (fix_commit, False)
    assert main(["fix", "restore", "VR-001"]) == 0
    r = json.loads((proj / "vulniproof" / "fixes" / "VR-001" / "restore.json").read_text(encoding="utf-8"))
    assert r["merge"] is False and r["reverted"] == fix_commit
    assert (proj / "requirements.txt").read_text(encoding="utf-8") == "requests==2.19.0\n"


@pytest.mark.usefixtures("saving")
@pytest.mark.skipif(not HAS_GIT, reason="git not installed")
def test_restore_with_install_puts_a_moved_environment_back_from_its_restore_point(
    http: HttpClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    proj, _, _ = _applied_on_branch(tmp_path, http, monkeypatch, capsys)
    git(proj, "switch", "-q", "main")
    git(proj, "merge", "-q", "--no-ff", "-m", "Merge VR-001", "fix/vuln-VR-001-requests")
    folder = proj / "vulniproof" / "fixes" / "VR-001"
    applied = json.loads((folder / "apply.json").read_text(encoding="utf-8"))
    applied["environments"], applied["restore_points"] = [".venv"], {".venv": "restore-point-venv.txt"}
    (folder / "apply.json").write_text(json.dumps(applied), encoding="utf-8")
    git(proj, "commit", "-qam", "an environment was moved too")
    envs = tmp_path / "envs"
    (envs / proj.name / "VR-001").mkdir(parents=True)
    (envs / proj.name / "VR-001" / "restore-point-venv.txt").write_text("requests==2.19.0\n", encoding="utf-8")

    calls: list[list[str]] = []

    def pip(cmd: list[str], cwd: str | None, env: dict[str, str] | None, timeout: int) -> tuple[int, str]:
        calls.append(cmd)
        return 0, "requests==2.19.0\nidna==3.0\n" if "freeze" in cmd else ""

    monkeypatch.setattr(fixrun, "_run", pip)
    code = main(["fix", "restore", "VR-001"])
    assert code == 0, capsys.readouterr().err
    assert "not put back: .venv: left as it is (put it back with --install" in capsys.readouterr().out
    git(proj, "switch", "-q", "main")
    git(proj, "branch", "-D", "revert/vuln-VR-001")
    assert main(["fix", "restore", "VR-001", "--install", "--env-dir", str(envs)]) == 0
    assert "environment put back: .venv" in capsys.readouterr().out
    assert any("install" in c and "-r" in c for c in calls)
    assert any(c[-3:] == ["uninstall", "-y", "idna"] for c in calls)  # what the fix added goes again
    r = json.loads((folder / "restore.json").read_text(encoding="utf-8"))
    assert r["environments"] == [".venv"] and r["not_restored"] == []


@pytest.mark.usefixtures("saving")
@pytest.mark.skipif(not HAS_GIT, reason="git not installed")
def test_restore_stops_and_leaves_nothing_when_a_later_commit_changed_the_same_pin(
    http: HttpClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    proj, _, _ = _applied_on_branch(tmp_path, http, monkeypatch, capsys)
    git(proj, "switch", "-q", "main")
    git(proj, "merge", "-q", "--no-ff", "-m", "Merge VR-001", "fix/vuln-VR-001-requests")
    (proj / "requirements.txt").write_text("requests==9.9.9\n", encoding="utf-8")
    git(proj, "commit", "-qam", "a newer pin")
    head = git(proj, "rev-parse", "HEAD")
    assert main(["fix", "restore", "VR-001"]) == 2
    err = capsys.readouterr().err
    assert "does not apply cleanly" in err and "requirements.txt" in err and "nothing changed" in err
    assert git(proj, "rev-parse", "--abbrev-ref", "HEAD") == "main" and git(proj, "rev-parse", "HEAD") == head
    assert git(proj, "branch", "--list", "revert/*") == ""
    assert git(proj, "status", "--porcelain", "--", ".", ":(exclude)vulniproof") == ""
    assert (proj / "requirements.txt").read_text(encoding="utf-8") == "requests==9.9.9\n"
