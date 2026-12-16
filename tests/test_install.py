"""Install guard (design §7.1, PK-18 / PK-19): inform, install, record; refuse malicious unless named."""

from __future__ import annotations

import datetime as dt
import json
import os
import zipfile
from pathlib import Path
from typing import Any

import pytest
from recorded import RecordedTransport

from vulniproof import decisions as records
from vulniproof import install, pipargs
from vulniproof.cli import main
from vulniproof.http import HttpClient

TODAY = dt.date(2026, 12, 8)


@pytest.fixture(autouse=True)
def _no_active_venv(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("VIRTUAL_ENV", raising=False)


class GuardTransport(RecordedTransport):
    """Recorded responses, plus name-only OSV queries answered from `names`."""

    def __init__(self, names: dict[str, list[str]] | None = None, fail: set[str] | None = None) -> None:
        super().__init__(fail)
        self.names = names or {}

    def __call__(self, method: str, url: str, body: bytes | None, timeout: float) -> tuple[int, bytes]:
        if url.endswith("/v1/query") and body and "version" not in json.loads(body) and not self.fail:
            self.calls.append(url)
            name = json.loads(body)["package"]["name"]
            return 200, json.dumps({"vulns": [{"id": i} for i in self.names.get(name, [])]}).encode()
        return super().__call__(method, url, body, timeout)


class FakePip:
    def __init__(self, resolved: list[tuple[str, str]], dry_rc: int = 0, real_rc: int = 0) -> None:
        self.resolved, self.dry_rc, self.real_rc = resolved, dry_rc, real_rc
        self.calls: list[list[str]] = []
        self.constraints = ""

    def __call__(self, cmd: list[str]) -> int:
        self.calls.append(cmd)
        if "--dry-run" in cmd:
            report = {"version": "1", "install": [{"metadata": {"name": n, "version": v}} for n, v in self.resolved]}
            Path(cmd[cmd.index("--report") + 1]).write_text(json.dumps(report), encoding="utf-8")
            return self.dry_rc
        self.constraints = Path(cmd[cmd.index("-c") + 1]).read_text(encoding="utf-8")
        return self.real_rc


def guard(tmp_path: Path, args: list[str], pip: FakePip, transport: Any = None, **kw: Any) -> int:
    http = HttpClient(transport or GuardTransport(), sleep=lambda s: None)
    return install.run(args, http=http, root=str(tmp_path), runner=pip, today=TODAY, **kw)


def recorded(tmp_path: Path) -> list[tuple[str, str, str, str]]:
    return [(d.kind, d.package, d.version, d.id) for d in records.load(str(tmp_path / "vulniproof" / "decisions.json"))]


def test_vulnerable_package_is_installed_and_recorded(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    pip = FakePip([("requests", "2.19.0"), ("packaging", "26.4")])
    assert guard(tmp_path, ["requests==2.19.0"], pip) == 0
    dry, real = pip.calls
    assert dry[4:10] == ["install", "--dry-run", "--ignore-installed", "--only-binary", ":all:", "--report"]
    assert real[-1] == "requests==2.19.0" and "--only-binary" in real
    assert pip.constraints == "packaging==26.4\nrequests==2.19.0\n"
    rows = recorded(tmp_path)
    assert (
        rows
        and {r[0] for r in rows} == {"installed_with_known_findings"}
        and ("CVE-2018-18074" in {r[3] for r in rows})
    )
    entry = records.load(str(tmp_path / "vulniproof" / "decisions.json"))[0]
    assert entry.date == "2026-12-08" and "@" not in entry.by
    out = capsys.readouterr()
    assert "CVE-2018-18074" in out.out and "recorded" in out.err


def test_clean_install_records_nothing(tmp_path: Path) -> None:
    assert guard(tmp_path, ["packaging==26.4"], FakePip([("packaging", "26.4")])) == 0
    assert not (tmp_path / "vulniproof-decisions.json").exists()


def test_malicious_name_refused_before_pip_runs(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    pip = FakePip([("aioohttp", "3.9.0")])
    code = guard(tmp_path, ["aioohttp"], pip, GuardTransport({"aioohttp": ["MAL-2023-1580"]}))
    assert code == 3 and pip.calls == []
    assert recorded(tmp_path) == [("malicious_not_installed", "aioohttp", "*", "MAL-2023-1580")]
    assert "Not installed" in capsys.readouterr().err


def test_malicious_dependency_found_after_resolving(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    pip = FakePip([("packaging", "26.4"), ("aioohttp", "3.9.0")])
    assert guard(tmp_path, ["packaging"], pip) == 3
    assert len(pip.calls) == 1  # the dry run only: nothing installed
    assert recorded(tmp_path) == [("malicious_not_installed", "aioohttp", "3.9.0", "MAL-2023-1580")]
    err = capsys.readouterr().err
    assert "--allow-malicious aioohttp" in err and "did you mean aiohttp?" in err  # design §3.2 replacement


def test_allow_malicious_installs_and_records_the_override(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    pip = FakePip([("aioohttp", "3.9.0")])
    transport = GuardTransport({"aioohttp": ["MAL-2023-1580"]})
    assert guard(tmp_path, ["aioohttp==3.9.0"], pip, transport, allow_malicious=["AIOOHTTP"]) == 0
    assert len(pip.calls) == 2
    assert recorded(tmp_path) == [("malicious_installed_by_override", "aioohttp", "3.9.0", "MAL-2023-1580")]
    assert "WARNING" in capsys.readouterr().err


def test_allow_malicious_covers_only_the_named_package(tmp_path: Path) -> None:
    pip = FakePip([("aioohttp", "3.9.0")])
    assert (
        guard(tmp_path, ["aioohttp"], pip, GuardTransport({"aioohttp": ["MAL-2023-1580"]}), allow_malicious=["aiohttp"])
        == 3
    )


def test_pip_cannot_resolve_from_wheels(tmp_path: Path) -> None:
    pip = FakePip([], dry_rc=1)
    assert guard(tmp_path, ["somepkg"], pip) == 2 and len(pip.calls) == 1


def test_real_install_failure_records_nothing(tmp_path: Path) -> None:
    assert guard(tmp_path, ["requests==2.19.0"], FakePip([("requests", "2.19.0")], real_rc=1)) == 2
    assert not (tmp_path / "vulniproof-decisions.json").exists()


def test_osv_down_installs_nothing(tmp_path: Path) -> None:
    pip = FakePip([("requests", "2.19.0")])
    assert guard(tmp_path, ["requests"], pip, GuardTransport(fail={"api.osv.dev"})) == 2
    assert pip.calls == []


def test_own_options_are_refused(tmp_path: Path) -> None:
    assert guard(tmp_path, ["--dry-run", "requests"], FakePip([])) == 2
    assert guard(tmp_path, ["--report=x.json", "requests"], FakePip([])) == 2


def test_requested_names() -> None:
    args = ["-r", "req.txt", "-i", "https://x/simple", "requests==1.0", "--upgrade", "Flask>=2", "git+https://x/y.git"]
    assert [r.name for r in pipargs.requested(args)] == ["requests", "Flask"]


def test_cli_passes_pip_options_through(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    def fake_run(pip_args: list[str], **kw: Any) -> int:
        seen.update(args=pip_args, **kw)
        return 0

    monkeypatch.setattr(install, "run", fake_run)
    assert main(["install", "-r", "req.txt", "--allow-malicious", "x", "--upgrade", "--python", "py"]) == 0
    assert seen["args"] == ["-r", "req.txt", "--upgrade", "--python", "py"] and seen["allow_malicious"] == ["x"]


@pytest.mark.parametrize("name", ["*", "a,b", ""])
def test_allow_malicious_takes_one_name(name: str) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["install", "--allow-malicious", name, "requests"])
    assert exc.value.code == 2


class EmptyOsv:
    def __init__(self) -> None:
        self.calls: list[str] = []

    def __call__(self, method: str, url: str, body: bytes | None, timeout: float) -> tuple[int, bytes]:
        self.calls.append(url)
        if url.endswith("/v1/querybatch") and body:
            return 200, json.dumps({"results": [{} for _ in json.loads(body)["queries"]]}).encode()
        if url.endswith("/v1/query"):
            return 200, b"{}"
        if url.startswith("https://pypi.org/pypi/"):
            return 404, b"{}"  # vpdemo is not on PyPI: an A1 warning, never a reason not to install
        raise AssertionError(f"unexpected request {url}")


def test_real_pip_with_a_local_wheel(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The real pip command lines work: dry run + report, then the pinned install (into --target)."""
    monkeypatch.setenv("PIP_DISABLE_PIP_VERSION_CHECK", "1")
    wheels, target = tmp_path / "wheels", tmp_path / "target"
    wheels.mkdir()
    with zipfile.ZipFile(wheels / "vpdemo-1.0-py3-none-any.whl", "w") as whl:
        files = {
            "vpdemo/__init__.py": "VALUE = 1\n",
            "vpdemo-1.0.dist-info/METADATA": "Metadata-Version: 2.1\nName: vpdemo\nVersion: 1.0\n",
            "vpdemo-1.0.dist-info/WHEEL": (
                "Wheel-Version: 1.0\nGenerator: test\nRoot-Is-Purelib: true\nTag: py3-none-any\n"
            ),
        }
        for name, text in files.items():
            whl.writestr(name, text)
        whl.writestr(
            "vpdemo-1.0.dist-info/RECORD", "".join(f"{n},,\n" for n in [*files, "vpdemo-1.0.dist-info/RECORD"])
        )
    transport = EmptyOsv()
    args = ["--no-index", "--find-links", str(wheels), "--target", str(target), "vpdemo==1.0"]
    code = install.run(args, http=HttpClient(transport), root=str(tmp_path))
    assert code == 0
    assert (target / "vpdemo" / "__init__.py").read_text() == "VALUE = 1\n"
    assert any(u.endswith("/v1/querybatch") for u in transport.calls)
    assert any(u.startswith("https://pypi.org/pypi/vpdemo") for u in transport.calls)
    assert not (tmp_path / "vulniproof-decisions.json").exists()


def test_pip_aims_at_the_activated_venv(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    venv = tmp_path / "venv"
    exe = venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    exe.parent.mkdir(parents=True)
    exe.write_text("")
    monkeypatch.setenv("VIRTUAL_ENV", str(venv))
    assert install.pip_command(["requests"])[4:] == ["--python", str(exe)]
    assert install.pip_command(["--python", "other", "requests"])[4:] == []  # the user's own --python wins
    monkeypatch.setenv("VIRTUAL_ENV", str(tmp_path / "missing"))
    assert install.pip_command(["requests"])[4:] == []


def test_unresolvable_lookalike_gets_a_suggestion(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert guard(tmp_path, ["reqeusts==2.31.0"], FakePip([], dry_rc=1)) == 2
    assert "did you mean requests?" in capsys.readouterr().err
