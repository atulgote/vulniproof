"""The project folder vulniproof/ (architecture AD-22, AD-24) and the progress log (AD-23), on recorded responses.
Git runs only in temporary repositories made by the test."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from vulniproof import progress, store
from vulniproof.cli import main
from vulniproof.http import HttpClient
from vulniproof.model import ScanResult
from vulniproof.output import markdown
from vulniproof.store import RunRecord

REQ = "requests==2.19.0\n"
SECRET = "st0re-PLANTED-value-41c2"  # noqa: S105 - planted; must never appear in the folder or the log
HAS_GIT = shutil.which("git") is not None


@pytest.fixture
def saving(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(store.NO_STORE_ENV, raising=False)


def git(cwd: Path, *args: str) -> str:
    out = subprocess.run(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "-c", "init.defaultBranch=main",  # noqa: S607
         *args],
        cwd=cwd, capture_output=True, text=True, check=True,
    )  # fmt: skip
    return out.stdout.strip()


def make_repo(path: Path, files: dict[str, str]) -> Path:
    path.mkdir(parents=True)
    for name, text in files.items():
        (path / name).parent.mkdir(parents=True, exist_ok=True)
        (path / name).write_text(text, encoding="utf-8")
    git(path, "init", "-q")
    git(path, "config", "user.name", "Test")  # vulniproof's own commits (fix apply / restore) need one, as on any
    git(path, "config", "user.email", "test@example.invalid")  # user's machine; a CI runner has none
    git(path, "add", ".")
    git(path, "commit", "-q", "-m", "first")
    return path


def runs(root: Path) -> list[Path]:
    """Oldest first. Two runs in the same second sort by commit in their names, so the time run.json was written
    decides between them (a fast machine makes such pairs)."""

    def when(p: Path) -> tuple[str, int]:
        rec = p / "run.json"
        return p.name[:16], rec.stat().st_mtime_ns if rec.exists() else 0

    return sorted((root / "vulniproof" / "runs").iterdir(), key=when)


def record(run: Path) -> RunRecord:
    return RunRecord.model_validate_json((run / "run.json").read_text(encoding="utf-8"))


def test_scan_saves_the_run_in_the_project_folder(saving: None, http: HttpClient, tmp_path: Path) -> None:
    proj = tmp_path / "app"
    proj.mkdir()
    (proj / "requirements.txt").write_text(REQ, encoding="utf-8")
    code = main(["scan", str(proj), "--no-ai", "--fail-on", "none", "-q"], http=http)
    assert code == 0
    folder = proj / "vulniproof"
    assert {p.name for p in folder.iterdir()} == {
        "README.md", ".gitignore", "settings.toml", "runs", "matrix.json", "matrix.md",
        "register.json", "register.md",
    }  # fmt: skip
    assert store.AUTO_MARK in (folder / "settings.toml").read_text(encoding="utf-8")
    [run] = runs(proj)
    assert run.name.endswith("_scan_no-git") or "_scan_" in run.name
    assert {p.name for p in run.iterdir()} == {"scan.md", "scan.json", "run.json", "vulniproof.log"}
    rec = record(run)
    assert rec.schema_ == "vulniproof-run/v1" and rec.command == "scan" and rec.exit_code == 0
    assert rec.project == "app" and rec.counts["high"] >= 1 and any(f.package == "requests" for f in rec.findings)
    assert rec.reports == ["run.json", "scan.json", "scan.md", "vulniproof.log"]
    assert rec.matrix and rec.matrix.startswith("written")  # not a git work tree: nothing to tell main from a branch
    # inside the project: relative; outside: only the name (not json.dumps: on Windows it doubles the backslashes)
    assert not [a for a in rec.arguments if str(tmp_path) in a]
    assert ScanResult.model_validate_json((run / "scan.json").read_text(encoding="utf-8")).findings
    # the folder itself is never scanned: a requirement file inside it is not a target
    (run / "requirements.txt").write_text("jinja2==2.10\n", encoding="utf-8")
    out = tmp_path / "r.json"
    main(["scan", str(proj), "--no-ai", "--no-store", "--format", "json", "-o", str(out), "-q"], http=http)
    assert [t.path for t in ScanResult.model_validate_json(out.read_text(encoding="utf-8")).targets] == [
        "requirements.txt"
    ]


def test_a_later_run_never_overwrites_what_the_user_changed(saving: None, http: HttpClient, tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text(REQ, encoding="utf-8")
    main(["scan", str(tmp_path), "--no-ai", "--fail-on", "none", "-q"], http=http)
    folder = tmp_path / "vulniproof"
    mine = {name: f"# changed by the team: {name}\n" for name in ("README.md", ".gitignore")}
    for name, text in mine.items():
        (folder / name).write_text(text, encoding="utf-8")
    main(["scan", str(tmp_path), "--no-ai", "--fail-on", "none", "-q"], http=http)
    assert {name: (folder / name).read_text(encoding="utf-8") for name in mine} == mine
    assert len(runs(tmp_path)) == 2


def test_no_store_and_the_environment_switch_write_nothing(
    saving: None, http: HttpClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "requirements.txt").write_text(REQ, encoding="utf-8")
    main(["scan", str(tmp_path), "--no-ai", "--no-store", "-q", "-o", str(tmp_path / "x.md")], http=http)
    assert not (tmp_path / "vulniproof").exists()
    monkeypatch.setenv(store.NO_STORE_ENV, "1")
    main(["scan", str(tmp_path), "--no-ai", "-q", "-o", str(tmp_path / "y.md")], http=http)
    assert not (tmp_path / "vulniproof").exists()


def test_check_and_sbom_never_save(saving: None, http: HttpClient, tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text(REQ, encoding="utf-8")
    main(["check", str(tmp_path / "requirements.txt"), "--no-ai", "-q", "-o", str(tmp_path / "c.md")], http=http)
    main(["sbom", str(tmp_path), "-o", str(tmp_path / "bom.json")])
    assert not (tmp_path / "vulniproof").exists()


@pytest.mark.skipif(not HAS_GIT, reason="git is not installed")
def test_git_facts_branch_commit_clean_and_dirty(saving: None, http: HttpClient, tmp_path: Path) -> None:
    proj = make_repo(tmp_path / "repo", {"requirements.txt": REQ})
    head = git(proj, "rev-parse", "HEAD")

    def scan() -> Path:  # the run folder this scan made (two runs in one second do not sort by time)
        before = set(runs(proj)) if (proj / "vulniproof" / "runs").is_dir() else set()
        main(["scan", str(proj), "--no-ai", "--fail-on", "none", "-q"], http=http)
        [new] = set(runs(proj)) - before
        return new

    run1 = scan()
    first = record(run1)
    assert first.git is not None
    assert (first.git.branch, first.git.commit, first.git.dirty, first.git.is_main) == ("main", head, False, True)
    assert run1.name.endswith(f"_scan_main_{head[:7]}")
    # the run's own files are not "uncommitted changes": the next run is still clean
    assert record(scan()).git.dirty is False  # type: ignore[union-attr]
    # a change outside vulniproof/ is: the run is kept but marked
    git(proj, "switch", "-q", "-c", "fix/requests")
    (proj / "notes.txt").write_text("not committed yet\n", encoding="utf-8")  # an untracked file counts too
    run3 = scan()
    last = record(run3)
    assert last.git is not None and last.git.dirty and last.git.branch == "fix/requests" and not last.git.is_main
    assert "_scan_fix-requests_" in run3.name
    # the project folder is git's top level, also when a subfolder or a file is scanned
    sub = proj / "services" / "api"
    sub.mkdir(parents=True)
    (sub / "requirements.txt").write_text(REQ, encoding="utf-8")
    main(["scan", str(sub), "--no-ai", "--fail-on", "none", "-q"], http=http)
    assert not (sub / "vulniproof").exists() and len(runs(proj)) == 4


@pytest.mark.skipif(not HAS_GIT, reason="git is not installed")
def test_store_elsewhere_records_the_scanned_projects_branch_and_commit(
    saving: None, http: HttpClient, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """An audit (--store DIR) leaves the project untouched but still says which branch and commit it scanned."""
    proj = make_repo(tmp_path / "audited", {"requirements.txt": REQ})
    git(proj, "switch", "-q", "-c", "feature/x")
    head = git(proj, "rev-parse", "HEAD")
    out = tmp_path / "evidence"
    assert main(["scan", str(proj), "--no-ai", "--fail-on", "none", "--store", str(out)], http=http) == 0
    assert not (proj / "vulniproof").exists() and git(proj, "status", "--porcelain") == ""
    [run] = runs(out)
    rec = record(run)
    assert rec.git is not None and (rec.git.branch, rec.git.commit, rec.git.dirty) == ("feature/x", head, False)
    assert run.name.endswith(f"_scan_feature-x_{head[:7]}")
    assert rec.project == "audited" and rec.arguments[1] == "."  # relative to the scanned project, no local path
    assert not [a for a in rec.arguments if str(tmp_path) in a]
    assert "<outside the project>/evidence" in rec.arguments  # --store DIR outside the project: only its name
    assert f"scanned project: {proj}" in capsys.readouterr().err


@pytest.mark.skipif(not HAS_GIT, reason="git is not installed")
def test_commit_choice_records_ignores_raw_reports_and_logs(saving: None, http: HttpClient, tmp_path: Path) -> None:
    proj = make_repo(tmp_path / "repo", {"requirements.txt": REQ})
    main(["scan", str(proj), "--no-ai", "--fail-on", "none", "-q"], http=http)
    untracked = git(proj, "status", "--porcelain", "--untracked-files=all").splitlines()
    names = {line[3:] for line in untracked}
    run = runs(proj)[0].name
    assert f"vulniproof/runs/{run}/run.json" in names and f"vulniproof/runs/{run}/scan.md" in names
    assert f"vulniproof/runs/{run}/scan.json" not in names and f"vulniproof/runs/{run}/vulniproof.log" not in names
    assert {"vulniproof/README.md", "vulniproof/settings.toml", "vulniproof/.gitignore"} <= names
    assert not (proj / ".gitignore").exists()  # the project's own .gitignore is never written


def test_init_writes_the_answers_and_the_commit_choice(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    proj = tmp_path / "app"
    proj.mkdir()
    code = main(["init", str(proj), "--yes", "--main-branch", "develop", "--python", "3.11", "--platform",
                 "linux-x86_64", "--test-command", "pytest -q", "--commit", "none"])  # fmt: skip
    assert code == 0
    text = (proj / "vulniproof" / "settings.toml").read_text(encoding="utf-8")
    for line in ('main_branch = "develop"', 'python = "3.11"', 'platform = "linux-x86_64"',
                 'test_command = "pytest -q"', 'commit = "none"'):  # fmt: skip
        assert line in text
    assert (proj / "vulniproof" / ".gitignore").read_text(encoding="utf-8").splitlines()[-1] == "*"
    assert (proj / "vulniproof" / "README.md").is_file()
    from vulniproof.config import load

    cfg, path = load(str(proj))
    assert path and path.endswith("settings.toml") and cfg.project.python == "3.11" and cfg.store.commit == "none"
    # a second init does not overwrite the answers; --force does
    assert main(["init", str(proj), "--yes"]) == 2
    assert "exists" in capsys.readouterr().err
    assert main(["init", str(proj), "--yes", "--force", "--commit", "records"]) == 0
    assert "runs/*/*.json" in (proj / "vulniproof" / ".gitignore").read_text(encoding="utf-8")


def test_init_refuses_a_bad_answer(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["init", str(tmp_path), "--yes", "--python", "three"]) == 2
    assert "Python 3 version" in capsys.readouterr().err
    assert not (tmp_path / "vulniproof" / "settings.toml").exists()


def test_init_replaces_the_automatic_settings(saving: None, http: HttpClient, tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text(REQ, encoding="utf-8")
    main(["scan", str(tmp_path), "--no-ai", "--fail-on", "none", "-q"], http=http)
    assert main(["init", str(tmp_path), "--yes", "--python", "3.12"]) == 0
    assert 'python = "3.12"' in (tmp_path / "vulniproof" / "settings.toml").read_text(encoding="utf-8")


def test_settings_are_the_ground_truth_and_recorded(saving: None, http: HttpClient, tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text(REQ, encoding="utf-8")
    main(["init", str(tmp_path), "--yes", "--python", "3.11", "--platform", "linux-x86_64", "--test-command", "make t"])
    main(["scan", str(tmp_path), "--no-ai", "--fail-on", "none", "-q"], http=http)
    gt = record(runs(tmp_path)[0]).ground_truth
    assert (gt.python, gt.platform, gt.test_command, gt.main_branch) == ("3.11", "linux-x86_64", "make t", "main")


def test_project_settings_in_pyproject_are_not_shadowed(saving: None, http: HttpClient, tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text(REQ, encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text('[tool.vulniproof.policy]\nfail_on = "none"\n', encoding="utf-8")
    assert main(["scan", str(tmp_path / "requirements.txt"), "--no-ai", "-q"], http=http) == 0
    assert not (tmp_path / "vulniproof" / "settings.toml").exists()  # no settings.toml over the user's own


def test_old_file_names_are_still_read(tmp_path: Path) -> None:
    old = tmp_path / store.OLD_DECISIONS
    old.write_text('{"schema": "decisions/v1", "decisions": []}', encoding="utf-8")
    assert store.decisions_path(str(tmp_path)) == str(old)
    (tmp_path / store.OLD_MATRIX).write_text("", encoding="utf-8")
    assert store.matrix_path(str(tmp_path)) == str(tmp_path / store.OLD_MATRIX)
    new = tmp_path / "vulniproof"
    new.mkdir()
    (new / "decisions.json").write_text('{"schema": "decisions/v1", "decisions": []}', encoding="utf-8")
    (new / "matrix.toml").write_text("", encoding="utf-8")
    assert store.decisions_path(str(tmp_path)) == str(new / "decisions.json")
    assert store.matrix_path(str(tmp_path)) == str(new / "matrix.toml")


def test_progress_goes_to_stderr_with_a_summary(
    saving: None, http: HttpClient, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "requirements.txt").write_text(REQ, encoding="utf-8")
    code = main(["scan", str(tmp_path), "--no-ai", "--fail-on", "none", "--format", "json"], http=http)
    out, err = capsys.readouterr()
    assert code == 0 and json.loads(out)["findings"]  # stdout is only the report
    for text in ("[1/3] reading files", "requirements.txt", "[2/3] advisories", "Findings: Critical",
                 "Saved:", "scan.md, scan.json, run.json, vulniproof.log", "Next:", "Exit 0:"):  # fmt: skip
        assert text in err, text
    log = (runs(tmp_path)[0] / "vulniproof.log").read_text(encoding="utf-8")
    assert "Findings: Critical" in log and " INFO " in log and " DEBUG " in log  # timestamps + levels, debug detail


def test_quiet_prints_nothing_but_errors(http: HttpClient, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "requirements.txt").write_text(REQ, encoding="utf-8")
    main(["scan", str(tmp_path), "--no-ai", "-q", "-o", str(tmp_path / "r.md")], http=http)
    assert capsys.readouterr().err == ""
    assert main(["scan", str(tmp_path / "missing"), "-q", "-o", str(tmp_path / "s.md")], http=http) == 2
    assert "vulniproof: error:" in capsys.readouterr().err


def test_log_file_option_and_no_secret_anywhere(saving: None, http: HttpClient, tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text(REQ, encoding="utf-8")
    (tmp_path / ".env").write_text(f"API_KEY={SECRET}\n", encoding="utf-8")
    log = tmp_path / "own.log"
    main(["scan", str(tmp_path), "--fail-on", "none", "-v", "--log", str(log), "-o", str(tmp_path / "r.md")], http=http)
    assert "[1/" in log.read_text(encoding="utf-8")
    texts = [log.read_text(encoding="utf-8")] + [p.read_text(encoding="utf-8") for p in runs(tmp_path)[0].iterdir()]
    assert all(SECRET not in t for t in texts)


def test_heartbeat_reports_a_long_wait(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    import time

    monkeypatch.setattr(progress, "HEARTBEAT", 0.05)
    progress.setup("normal")
    try:
        with progress.waiting("a slow step"):
            time.sleep(0.2)
    finally:
        progress.close()
    assert "still working: a slow step" in capsys.readouterr().err


def test_markdown_code_span_shows_a_windows_path_as_written() -> None:
    res = ScanResult(tool_version="0", generated_at="t", root=r"C:\Projects\app")
    text = markdown.render(res)
    assert r"Scanned: `C:\Projects\app`" in text and "&#92;" not in text
    res.root = "a`b"
    assert "Scanned: ``a`b``" in markdown.render(res)


def _fake_venv(path: Path) -> None:
    (path / "Lib" / "site-packages").mkdir(parents=True)
    (path / "pyvenv.cfg").write_text("home = x\nversion = 3.12.6\n", encoding="utf-8")


def test_init_pairs_environments_with_their_requirement_files(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """BR-15: which requirement files belong to which environment, asked once and kept in settings.toml."""
    _fake_venv(tmp_path / ".venv")
    _fake_venv(tmp_path / ".venv-hybrid")
    (tmp_path / "hybrid").mkdir()
    for name in ("requirements.txt", "hybrid/requirements.txt", "hybrid/requirements-dev.txt"):
        (tmp_path / name).write_text("requests==2.32.5\n", encoding="utf-8")
    pair = ".venv-hybrid=hybrid/requirements.txt,hybrid\\requirements-dev.txt"
    assert main(["init", str(tmp_path), "--yes", "--pair", pair]) == 0
    out = capsys.readouterr().out
    assert ".venv-hybrid: hybrid/requirements-dev.txt, hybrid/requirements.txt" in out
    assert "checked against every requirement file: .venv" in out
    from vulniproof.config import load

    cfg, _ = load(str(tmp_path))
    assert cfg.environments == {".venv-hybrid": ["hybrid/requirements-dev.txt", "hybrid/requirements.txt"]}
    # --force keeps the pairing unless it is given again
    assert main(["init", str(tmp_path), "--yes", "--force", "--pair", ".venv=requirements.txt"]) == 0
    assert load(str(tmp_path))[0].environments == {
        ".venv": ["requirements.txt"],
        ".venv-hybrid": ["hybrid/requirements-dev.txt", "hybrid/requirements.txt"],
    }


@pytest.mark.parametrize(
    ("pair", "says"),
    [
        (".venv=nope.txt", "no file nope.txt"),
        (".venv-x=requirements.txt", "no environment .venv-x"),
        ("=r.txt", "ENV=FILE"),
    ],
)
def test_init_refuses_a_pairing_that_is_not_in_the_project(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], pair: str, says: str
) -> None:
    _fake_venv(tmp_path / ".venv")
    (tmp_path / "requirements.txt").write_text("requests==2.32.5\n", encoding="utf-8")
    assert main(["init", str(tmp_path), "--yes", "--pair", pair]) == 2
    assert says in capsys.readouterr().err
    assert not (tmp_path / "vulniproof" / "settings.toml").exists()


def test_init_asks_for_the_pairing_on_a_terminal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_venv(tmp_path / ".venv")
    (tmp_path / "requirements.txt").write_text("requests==2.32.5\n", encoding="utf-8")
    (tmp_path / "requirements-dev.txt").write_text("pytest==8.4.2\n", encoding="utf-8")
    answers = iter(["", "", "", "", "", "9, 2", "1, 2"])  # 9 is out of range: asked again
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda _q: next(answers))
    assert main(["init", str(tmp_path)]) == 0
    from vulniproof.config import load

    assert load(str(tmp_path))[0].environments == {".venv": ["requirements-dev.txt", "requirements.txt"]}
