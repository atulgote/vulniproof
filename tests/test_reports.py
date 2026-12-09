"""Several reports from one run (`--report FORMAT=FILE`): the same result in every format, the same exit code
as a single-format run, and clear usage errors. The GitHub Action passes its `reports` input through this
option, so nothing about reports exists only in the Action."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from recorded import MUST_FIND, RecordedTransport

from vulniproof.cli import main
from vulniproof.http import HttpClient

FORMATS = {"json": "r.json", "sarif": "r.sarif", "markdown": "r.md"}


def _same(fmt: str, text: str) -> str:
    """The parts that differ between two runs: the run's own time stamps."""
    if fmt == "json":
        doc = json.loads(text)
        doc["generated_at"] = ""
        for src in doc["sources"]:
            src["fetched_at"] = None
        return json.dumps(doc, sort_keys=True)
    return re.sub(r"^# vulniproof report \(.*\)$", "# vulniproof report ()", text, count=1, flags=re.M)


def test_several_reports_match_single_runs(http: HttpClient, tmp_path: Path) -> None:
    many = tmp_path / "many"
    many.mkdir()
    args = [f"--report={fmt}={many / name}" for fmt, name in FORMATS.items()]
    assert main(["check", *MUST_FIND, *args], http=http) == 1
    for fmt, name in FORMATS.items():
        single = tmp_path / name
        assert main(["check", *MUST_FIND, "--format", fmt, "-o", str(single)], http=http) == 1
        got = (many / name).read_text(encoding="utf-8")
        assert _same(fmt, got) == _same(fmt, single.read_text(encoding="utf-8")), fmt
    assert "MAL-2023-1580" in (many / "r.md").read_text(encoding="utf-8")


def test_report_only_prints_nothing(http: HttpClient, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out = tmp_path / "r.json"
    main(["check", "requests==2.19.0", "--no-ai", "--report", f"json={out}"], http=http)
    assert capsys.readouterr().out == ""
    assert json.loads(out.read_text(encoding="utf-8"))["findings"]


def test_report_to_terminal_and_file(http: HttpClient, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out = tmp_path / "r.sarif"
    main(["check", "requests==2.19.0", "--no-ai", "--report", "markdown=-", "--report", f"sarif={out}"], http=http)
    assert capsys.readouterr().out.startswith("# vulniproof report")
    assert json.loads(out.read_text(encoding="utf-8"))["runs"]


def test_format_and_output_still_work_with_report(http: HttpClient, tmp_path: Path) -> None:
    a, b = tmp_path / "a.json", tmp_path / "b.md"
    args = ["check", "requests==2.19.0", "--no-ai", "--format", "json", "-o", str(a), "--report", f"markdown={b}"]
    main(args, http=http)
    assert json.loads(a.read_text(encoding="utf-8"))["findings"]
    assert b.read_text(encoding="utf-8").startswith("# vulniproof report")


@pytest.mark.parametrize(
    "extra",
    [
        ["--report", "html=r.html"],  # unknown format
        ["--report", "r.json"],  # no FORMAT=
        ["--report", "json="],  # no file
        ["--report", "json=same.out", "--report", "sarif=same.out"],  # the same file twice
        ["--report", "json=-", "--report", "sarif=-"],  # two reports to the terminal
        ["--format", "json", "--report", "sarif=-"],  # --format alone also goes to the terminal
    ],
)
def test_report_usage_errors(
    extra: list[str], http: HttpClient, transport: RecordedTransport, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit) as exc:
        main(["check", "requests==2.19.0", *extra], http=http)
    assert exc.value.code == 2
    assert transport.calls == []  # refused before any look-up
    assert not list(tmp_path.iterdir())  # nothing written
