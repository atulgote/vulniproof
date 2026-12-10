"""The compatibility matrix in force and the support horizon (architecture §4c). Offline: PyPI and endoflife.date
answers are built by hand; the CLI tests run the recorded sample project with a wrapping transport."""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
from typing import Any

import pytest
from recorded import RecordedTransport

from vulniproof import deps, horizon
from vulniproof.cli import main
from vulniproof.http import HttpClient
from vulniproof.model import Finding, Horizon, ScanResult, Severity, TargetInfo
from vulniproof.output import markdown

TODAY = dt.date(2026, 12, 10)
READY = 'finalized = 2026-12-10\nreview_by = 2027-01-10\n\n[groups.web]\npackages = ["Requests", "jinja2"]\n'


def write(tmp_path: Path, text: str, name: str = "m.toml", newline: str = "\n") -> str:
    p = tmp_path / name
    p.write_text(text, encoding="utf-8", newline=newline)
    return str(p)


def rel(*versions: tuple[str, str], yanked: tuple[str, ...] = ()) -> dict[str, Any]:
    """A PyPI JSON document: version -> one file uploaded on that date."""
    return {"releases": {v: [{"upload_time": f"{d}T10:00:00", "yanked": v in yanked}] for v, d in versions}}


def eol_v1(eol: str | None, is_eol: bool = False, latest: str = "3.11.11") -> dict[str, Any]:
    """An endoflife.date API v1 answer for one release cycle (ProductReleaseResponse)."""
    return {
        "schema_version": "1.2.1",
        "generated_at": "2026-12-10T00:00:00+00:00",
        "result": {
            "name": "3.11",
            "isEol": is_eol,
            "eolFrom": eol,
            "isEoas": True,
            "eoasFrom": "2025-04-02",
            "isMaintained": not is_eol,
            "latest": {"name": latest, "date": "2026-10-01", "link": None},
        },
    }


# ---------------------------------------------------------------- load_matrix


def test_matrix_ready(tmp_path: Path) -> None:
    m = horizon.load_matrix(write(tmp_path, READY), TODAY)
    assert m.ready and m.not_ready == []
    assert (m.finalized, m.review_by, m.days_to_review) == ("2026-12-10", "2027-01-10", 31)
    assert m.groups["web"].packages == ["jinja2", "requests"]  # PEP 503 normalised, sorted
    assert m.groups["web"].locations == []
    assert len(m.sha256) == 64


def test_matrix_hash_ignores_line_endings(tmp_path: Path) -> None:
    lf = horizon.load_matrix(write(tmp_path, READY, "lf.toml"), TODAY)
    crlf = horizon.load_matrix(write(tmp_path, READY, "crlf.toml", newline="\r\n"), TODAY)
    assert (tmp_path / "crlf.toml").read_bytes().count(b"\r\n") > 0
    assert lf.sha256 == crlf.sha256
    other = horizon.load_matrix(write(tmp_path, READY.replace("2027-01-10", "2027-01-11"), "o.toml"), TODAY)
    assert other.sha256 != lf.sha256


def test_matrix_not_finalized_and_no_review(tmp_path: Path) -> None:
    m = horizon.load_matrix(write(tmp_path, '[groups.a]\npackages = ["x", "y"]\n'), TODAY)
    assert not m.ready
    assert m.not_ready[0].startswith("not finalized")
    assert m.not_ready[1].startswith("no `review_by` date")
    assert m.days_to_review is None and m.finalized is None


def test_matrix_review_overdue(tmp_path: Path) -> None:
    m = horizon.load_matrix(write(tmp_path, 'finalized = 2026-06-01\nreview_by = "2026-12-09"\n'), TODAY)
    assert not m.ready and m.days_to_review == -1
    assert m.not_ready == ["the review was due 2026-12-09: re-check the groups and the horizon, then move `review_by`"]


def test_matrix_review_due_today_is_still_ready(tmp_path: Path) -> None:
    m = horizon.load_matrix(write(tmp_path, "finalized = 2026-06-01\nreview_by = 2026-12-10\n"), TODAY)
    assert m.ready and m.days_to_review == 0


def test_matrix_datetime_values_are_dates(tmp_path: Path) -> None:
    m = horizon.load_matrix(write(tmp_path, "finalized = 2026-12-01T08:00:00Z\nreview_by = 2027-01-10\n"), TODAY)
    assert m.finalized == "2026-12-01"


def test_matrix_locations(tmp_path: Path) -> None:
    text = READY + '\n[groups.ml]\npackages = ["torch", "sympy"]\nlocations = [".venv"]\n'
    m = horizon.load_matrix(write(tmp_path, text), TODAY)
    assert horizon.group_sets(m, ".venv") == [["jinja2", "requests"], ["sympy", "torch"]]
    assert horizon.group_sets(m, "requirements.txt") == [["jinja2", "requests"]]
    assert horizon.group_sets(None, ".venv") == []


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("finalised = 2026-12-10\n", "unknown key(s) finalised"),
        ('[groups.a]\npackages = ["x"]\n', "groups.a.packages: two or more"),
        ('[groups.a]\npackages = ["x", ""]\n', "groups.a.packages: two or more"),
        ('[groups.a]\npackages = "x, y"\n', "groups.a.packages: two or more"),
        ('[groups.a]\npackages = ["x", "y"]\nlocation = [".venv"]\n', "only 'packages' and 'locations'"),
        ('[groups.a]\npackages = ["x", "y"]\nlocations = ".venv"\n', "groups.a.locations: a list of paths"),
        ('groups = ["x"]\n', "[groups] must be a table"),
        ('finalized = "10.12.2026"\n', "finalized: a date (YYYY-MM-DD)"),
        ("review_by = 20270110\n", "review_by: a date (YYYY-MM-DD)"),
        ("finalized = \n", "m.toml"),  # not TOML
    ],
)
def test_matrix_errors(tmp_path: Path, text: str, message: str) -> None:
    with pytest.raises(horizon.MatrixError, match=None) as exc:
        horizon.load_matrix(write(tmp_path, text), TODAY)
    assert message in str(exc.value)


def test_matrix_missing_file(tmp_path: Path) -> None:
    with pytest.raises(horizon.MatrixError):
        horizon.load_matrix(str(tmp_path / "nope.toml"), TODAY)


# ---------------------------------------------------------------- line_status


def test_line_current() -> None:
    h = horizon.line_status(rel(("4.1.0", "2026-01-01"), ("4.2.0", "2026-11-01")), "4.1.0", TODAY)
    assert (h.line, h.line_last, h.newer, h.status) == ("4.x", "4.2.0 (2026-11-01)", None, "CURRENT")


def test_line_watch_and_stale() -> None:
    doc = rel(("1.9.0", "2026-10-01"), ("2.0.0", "2026-11-01"))
    h = horizon.line_status(doc, "1.8.0", TODAY)
    assert (h.status, h.newer, h.note) == ("WATCH", "2.0.0", "a newer line exists")
    old = rel(("1.9.0", "2025-01-01"), ("2.0.0", "2026-11-01"))
    h = horizon.line_status(old, "1.8.0", TODAY)
    assert (h.status, h.line_last, h.note) == (
        "STALE",
        "1.9.0 (2025-01-01)",
        "the next fix can only come from a line move",
    )
    assert horizon.line_status(old, "1.8.0", TODAY, stale_after=10_000).status == "WATCH"


def test_line_zero_major_is_per_minor() -> None:
    doc = rel(("0.6.3", "2026-11-01"), ("0.7.0", "2026-11-20"))
    h = horizon.line_status(doc, "0.6.1", TODAY)
    assert (h.line, h.line_last, h.newer, h.status) == ("0.6", "0.6.3 (2026-11-01)", "0.7.0", "WATCH")


def test_line_prereleases_and_yanked_do_not_count() -> None:
    doc = rel(("1.0.0", "2026-01-01"), ("2.0.0rc1", "2026-11-01"), ("2.0.0", "2026-11-02"), yanked=("2.0.0",))
    assert horizon.line_status(doc, "1.0.0", TODAY).status == "CURRENT"
    assert horizon.line_status(doc, "1.1.0rc1", TODAY).newer == "2.0.0rc1"  # a pre-release train sees pre-releases


def test_line_unknown_cases() -> None:
    assert horizon.line_status(rel(("1.0", "2026-01-01")), "not-a-version", TODAY).status == "UNKNOWN"
    h = horizon.line_status({"releases": {}}, "1.0", TODAY)
    assert (h.status, h.note) == ("UNKNOWN", "no releases on PyPI")
    assert (
        horizon.line_status({"releases": {"junk": [{"upload_time": "2026-01-01"}]}}, "1.0", TODAY).status == "UNKNOWN"
    )


def test_line_installed_version_not_on_pypi_newer_line_only() -> None:
    """Our line has no release on PyPI at all (a fork or local build): STALE, never CURRENT."""
    h = horizon.line_status(rel(("2.0.0", "2026-11-01")), "1.0.0+local", TODAY)
    assert (h.line_last, h.status) == ("", "STALE")


# ---------------------------------------------------------------- runtimes


@pytest.mark.parametrize(
    ("cfg", "cycle"),
    [
        ("home = /usr/bin\nversion = 3.12.0\n", "3.12"),  # venv
        ("home = C:\\Python311\nversion_info = 3.11.9.final.0\n", "3.11"),  # virtualenv
        ("home = x\n", None),
        ("version = three\n", None),
    ],
)
def test_venv_python(tmp_path: Path, cfg: str, cycle: str | None) -> None:
    (tmp_path / "pyvenv.cfg").write_text(cfg, encoding="utf-8")
    assert horizon.venv_python(str(tmp_path)) == cycle


def test_venv_python_without_cfg(tmp_path: Path) -> None:
    assert horizon.venv_python(str(tmp_path)) is None


@pytest.mark.parametrize(
    ("is_eol", "eol", "status", "plan_by"),
    [
        (False, "2028-10-31", "supported", "2028-08-02"),
        (False, "2027-02-01", "DUE", "2026-11-03"),  # plan_by passed, end of life still ahead
        (False, "2026-12-10", "EOL", "2026-09-11"),  # the date counts even before the site flips isEol
        (True, None, "EOL", None),
        (False, None, "supported", None),
        (False, "not-a-date", "supported", None),
    ],
)
def test_runtime_status(is_eol: bool, eol: str | None, status: str, plan_by: str | None) -> None:
    doc = eol_v1(eol, is_eol=is_eol)
    rt = horizon.runtime(doc, "3.11", ".venv", TODAY)
    assert (rt.status, rt.plan_by, rt.support, rt.latest, rt.version) == (
        status,
        plan_by,
        "2025-04-02",
        "3.11.11",
        "3.11",
    )
    assert rt.note == ("no end-of-life date known" if eol in (None, "not-a-date") and not is_eol else "")


@pytest.mark.parametrize("doc", [{}, {"result": None}, {"eol": "2020-01-01"}, []])
def test_runtime_unexpected_answer_is_not_eol(doc: Any) -> None:
    """A v0-shaped or empty answer has no `result`: shown as no date known, never read as a date."""
    rt = horizon.runtime(doc, "3.11", ".venv", TODAY)
    assert (rt.status, rt.eol, rt.latest, rt.note) == ("supported", None, None, "no end-of-life date known")


# ---------------------------------------------------------------- lookup (fake client)


class FakeWeb:
    def __init__(self, pypi: dict[str, Any], eol: dict[str, Any], down: tuple[str, ...] = ()) -> None:
        self.pypi, self.eol, self.down = pypi, eol, down
        self.calls: list[str] = []

    def __call__(self, method: str, url: str, body: bytes | None, timeout: float) -> tuple[int, bytes]:
        self.calls.append(url)
        if any(d in url for d in self.down):
            return 404, b"{}"
        if url.startswith("https://pypi.org/pypi/"):
            name = url.removeprefix("https://pypi.org/pypi/").removesuffix("/json")
            return (200, json.dumps(self.pypi[name]).encode()) if name in self.pypi else (404, b"{}")
        if url.startswith("https://endoflife.date/api/v1/products/python/releases/"):
            cycle = url.rsplit("/", 1)[1]
            return (200, json.dumps(self.eol[cycle]).encode()) if cycle in self.eol else (404, b"{}")
        raise AssertionError(f"unexpected request {url}")


def result(**kw: Any) -> ScanResult:
    return ScanResult(tool_version="test", generated_at="2026-12-10T00:00:00+00:00", root=".", **kw)


def f(pkg: str, version: str, ecosystem: str = "PyPI", sev: Severity = Severity.HIGH) -> Finding:
    return Finding(id=f"CVE-{pkg}-{version}", package=pkg, version=version, ecosystem=ecosystem, severity=sev)


def test_lookup_sets_horizon_once_per_package(tmp_path: Path) -> None:
    (tmp_path / ".venv").mkdir()
    (tmp_path / ".venv" / "pyvenv.cfg").write_text("version = 3.11.4\n", encoding="utf-8")
    web = FakeWeb(
        {"jinja2": rel(("2.11.3", "2021-01-31"), ("3.1.6", "2026-11-01"))},
        {"3.11": eol_v1("2027-10-31", latest="3.11.14")},
    )
    r = result(
        findings=[f("jinja2", "2.10"), f("jinja2", "2.10"), f("lodash", "4.0.0", ecosystem="npm")],
        targets=[TargetInfo(kind="venv", path=".venv"), TargetInfo(kind="requirements", path="requirements.txt")],
    )
    horizon.lookup(r, HttpClient(web, sleep=lambda s: None), [str(tmp_path)], TODAY)
    assert web.calls == [
        "https://pypi.org/pypi/jinja2/json",
        "https://endoflife.date/api/v1/products/python/releases/3.11",
    ]
    assert [x.horizon.status if x.horizon else None for x in r.findings] == ["STALE", "STALE", None]
    assert [(x.location, x.version, x.status, x.plan_by) for x in r.runtimes] == [
        (".venv", "3.11", "supported", "2027-08-02")
    ]
    assert r.sources[-1].name == "horizon" and r.sources[-1].status == "ok"


def test_lookup_failures_are_unknown_and_reported(tmp_path: Path) -> None:
    (tmp_path / "env").mkdir()
    (tmp_path / "env" / "pyvenv.cfg").write_text("version = 3.9.1\n", encoding="utf-8")
    (tmp_path / "bare").mkdir()
    web = FakeWeb({}, {})
    r = result(
        findings=[f("ghost", "1.0")],
        targets=[TargetInfo(kind="venv", path="env"), TargetInfo(kind="venv", path="bare")],
    )
    horizon.lookup(r, HttpClient(web, retries=1, sleep=lambda s: None), [str(tmp_path)], TODAY)
    h = r.findings[0].horizon
    assert h is not None and (h.status, h.note) == ("UNKNOWN", "PyPI look-up failed")
    assert [(x.location, x.version, x.status, x.note) for x in r.runtimes] == [
        ("env", "3.9", "UNKNOWN", "look-up failed"),
        ("bare", "unknown", "UNKNOWN", "no version in pyvenv.cfg"),
    ]
    src = r.sources[-1]
    assert src.name == "horizon" and src.status == "failed"
    assert "PyPI ghost" in src.detail and "endoflife.date python 3.9" in src.detail


def test_lookup_never_changes_severity_or_deadline(tmp_path: Path) -> None:
    web = FakeWeb({"x": rel(("1.0", "2020-01-01"), ("2.0", "2026-11-01"))}, {})
    finding = f("x", "1.0", sev=Severity.LOW)
    finding.deadline = "2027-03-01"
    r = result(findings=[finding])
    horizon.lookup(r, HttpClient(web, sleep=lambda s: None), [str(tmp_path)], TODAY)
    assert (finding.severity, finding.deadline, finding.horizon and finding.horizon.status) == (
        Severity.LOW,
        "2027-03-01",
        "STALE",
    )


# ---------------------------------------------------------------- fix order with matrix groups


def loc_finding(pkg: str, sev: Severity, where: str) -> Finding:
    x = f(pkg, "1.0", sev=sev)
    x.locations = [where]
    return x


def test_groups_tie_their_findings_into_one_step(tmp_path: Path) -> None:
    m = horizon.load_matrix(write(tmp_path, READY), TODAY)
    fs = [loc_finding("requests", Severity.HIGH, "r.txt"), loc_finding("jinja2", Severity.LOW, "r.txt")]
    alone = deps.order(fs, {})
    assert [s.packages for s in alone] == [["requests"], ["jinja2"]] and all(s.groups == [] for s in alone)
    tied = deps.order(fs, {}, matrix=m)
    assert [(s.packages, s.groups, s.severity) for s in tied] == [(["jinja2", "requests"], ["web"], Severity.HIGH)]


def test_group_locations_limit_where_it_ties(tmp_path: Path) -> None:
    text = "finalized = 2026-12-10\nreview_by = 2027-01-10\n"
    text += '[groups.ml]\npackages = ["torch", "sympy"]\nlocations = [".venv"]\n'
    m = horizon.load_matrix(write(tmp_path, text), TODAY)
    fs = [loc_finding(p, Severity.HIGH, loc) for loc in (".venv", "other") for p in ("torch", "sympy")]
    steps = deps.order(fs, {}, matrix=m)
    assert sorted((s.location, s.packages, s.groups) for s in steps) == [
        (".venv", ["sympy", "torch"], ["ml"]),
        ("other", ["sympy"], []),
        ("other", ["torch"], []),
    ]


def test_a_group_with_one_finding_is_named_on_its_step(tmp_path: Path) -> None:
    m = horizon.load_matrix(write(tmp_path, READY), TODAY)
    steps = deps.order([loc_finding("requests", Severity.HIGH, "r.txt")], {}, matrix=m)
    assert [(s.packages, s.groups) for s in steps] == [(["requests"], ["web"])]


# ---------------------------------------------------------------- Markdown


def test_markdown_matrix_ready_and_horizon(tmp_path: Path) -> None:
    r = result(findings=[loc_finding("requests", Severity.HIGH, "r.txt"), loc_finding("jinja2", Severity.LOW, "r.txt")])
    r.matrix = horizon.load_matrix(write(tmp_path, READY), TODAY)
    r.findings[0].horizon = horizon.line_status(rel(("1.0", "2026-11-01")), "1.0", TODAY)
    r.findings[1].horizon = Horizon(status="UNKNOWN", note="PyPI look-up failed")
    r.runtimes = [horizon.runtime(eol_v1("2027-02-01"), "3.11", ".venv", TODAY)]
    deps.analyze(r)
    md = markdown.render(r)
    assert "## Matrix in force: ready" in md and "not a plan to act on" not in md
    assert (
        f"sha256 `{r.matrix.sha256[:16]}`, finalized 2026-12-10, review by 2027-01-10 (31 days left), 1 group(s)" in md
    )
    assert "| matrix group web; ties not known |" in md  # r.txt has no installed graph
    assert "## Support horizon" in md
    assert md.index("| jinja2 | 1.0 |  |  |  | **UNKNOWN** (PyPI look-up failed) |") < md.index(
        "| requests | 1.0 | 1.x |"
    )
    assert "- .venv: python 3.11, end of life 2027-02-01, plan by 2026-11-03: **DUE**" in md


def test_markdown_matrix_not_ready(tmp_path: Path) -> None:
    r = result(findings=[loc_finding("requests", Severity.HIGH, "r.txt")])
    r.matrix = horizon.load_matrix(write(tmp_path, '[groups.a]\npackages = ["x", "y"]\n'), TODAY)
    deps.analyze(r)
    md = markdown.render(r)
    assert "## Matrix in force: **NOT READY**" in md
    assert "finalized no, review by None" in md
    assert "- not finalized: the owner has not accepted the matrix" in md
    assert "The fix order below is **not a plan to act on**" in md
    assert "## Support horizon" not in md  # --horizon not asked


def test_markdown_without_matrix_or_horizon_is_unchanged() -> None:
    r = result(findings=[loc_finding("requests", Severity.HIGH, "r.txt")])
    deps.analyze(r)
    md = markdown.render(r)
    assert "Matrix in force" not in md and "Support horizon" not in md and "matrix group" not in md


def test_horizon_source_is_credited() -> None:
    assert markdown.CREDIT["horizon"].startswith("Release dates from PyPI; runtime end of life from endoflife.date")


# ---------------------------------------------------------------- CLI


class Wrapped:
    """The recorded sample-project answers, plus PyPI release documents and endoflife.date for `--horizon`."""

    def __init__(self) -> None:
        self.recorded = RecordedTransport()
        self.calls: list[str] = []
        today = dt.datetime.now(dt.UTC).date()
        self.recent = str(today - dt.timedelta(days=10))
        self.eol = str(today + dt.timedelta(days=1000))

    def __call__(self, method: str, url: str, body: bytes | None, timeout: float) -> tuple[int, bytes]:
        if url.startswith("https://pypi.org/pypi/") or url.startswith("https://endoflife.date/"):
            self.calls.append(url)
            if url.startswith("https://endoflife.date/"):
                return 200, json.dumps(eol_v1(self.eol, latest="3.12.9")).encode()
            return 200, json.dumps(rel(("99.0.0", self.recent))).encode()
        return self.recorded(method, url, body, timeout)


def cli_scan(project: Path, tmp_path: Path, *extra: str) -> tuple[int, ScanResult | None, Wrapped]:
    out, web = tmp_path / "r.json", Wrapped()
    code = main(
        ["scan", str(project), "--no-ai", "--format", "json", "-o", str(out), *extra],
        http=HttpClient(web, sleep=lambda s: None),
    )
    res = ScanResult.model_validate_json(out.read_text(encoding="utf-8")) if out.exists() else None
    return code, res, web


def test_cli_bad_matrix_stops_before_any_lookup(
    project: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bad = write(tmp_path, "finalised = 2026-12-10\n")
    code, res, web = cli_scan(project, tmp_path, "--matrix", bad, "--horizon")
    assert code == 2 and res is None
    assert web.calls == [] and web.recorded.calls == []
    assert "unknown key(s) finalised" in capsys.readouterr().err


def test_cli_missing_explicit_matrix_is_an_error(project: Path, tmp_path: Path) -> None:
    code, res, _ = cli_scan(project, tmp_path, "--matrix", str(tmp_path / "nope.toml"))
    assert code == 2 and res is None


def test_cli_finds_the_matrix_in_the_scanned_folder(project: Path, tmp_path: Path) -> None:
    code_plain, plain, _ = cli_scan(project, tmp_path)
    (project / horizon.MATRIX_FILE).write_text(READY.replace("2027-01-10", "2099-01-01"), encoding="utf-8")
    code, res, web = cli_scan(project, tmp_path)
    assert plain is not None and res is not None and plain.matrix is None
    assert code == code_plain  # the matrix never changes the exit code
    assert res.matrix is not None and res.matrix.ready and set(res.matrix.groups) == {"web"}
    tied = [s for s in res.fix_order if s.groups == ["web"]]
    assert any(s.packages == ["jinja2", "requests"] for s in tied), [(s.location, s.packages) for s in res.fix_order]
    assert web.calls == []  # no --horizon: offline
    assert all(x.horizon is None for x in res.findings) and res.runtimes == []
    assert [(f.id, f.severity, f.deadline) for f in res.findings] == [
        (f.id, f.severity, f.deadline) for f in plain.findings
    ]


def test_cli_not_ready_matrix_keeps_the_exit_code(project: Path, tmp_path: Path) -> None:
    code_plain, _, _ = cli_scan(project, tmp_path)
    m = write(tmp_path, '[groups.web]\npackages = ["requests", "jinja2"]\n')
    code, res, _ = cli_scan(project, tmp_path, "--matrix", m)
    assert code == code_plain and res is not None and res.matrix is not None and not res.matrix.ready


def test_cli_horizon_end_to_end(project: Path, tmp_path: Path) -> None:
    code_plain, plain, _ = cli_scan(project, tmp_path)
    code, res, web = cli_scan(project, tmp_path, "--horizon")
    assert plain is not None and res is not None and code == code_plain
    pypi = [c for c in web.calls if c.startswith("https://pypi.org/")]
    assert len(pypi) == len(set(pypi)) == len({x.package for x in res.findings if x.ecosystem == "PyPI"})
    assert all(x.horizon is not None and x.horizon.status == "STALE" for x in res.findings if x.ecosystem == "PyPI")
    assert [(r.location, r.version, r.status) for r in res.runtimes] == [("env1", "3.12", "supported")]
    assert any(s.name == "horizon" and s.status == "ok" for s in res.sources)
    assert [(f.id, f.severity, f.deadline) for f in res.findings] == [
        (f.id, f.severity, f.deadline) for f in plain.findings
    ]


def test_cli_horizon_markdown(project: Path, tmp_path: Path) -> None:
    out = tmp_path / "r.md"
    main(
        ["scan", str(project), "--no-ai", "--horizon", "--format", "markdown", "-o", str(out)],
        http=HttpClient(Wrapped(), sleep=lambda s: None),
    )
    md = out.read_text(encoding="utf-8")
    assert "## Support horizon" in md and "- env1: python 3.12" in md
    assert "Release dates from PyPI; runtime end of life from endoflife.date (MIT)" in md


def test_markdown_runtime_eol_shown_without_findings() -> None:
    """Found in the live smoke test: a clean scan hid the runtime lines, but an end-of-life Python matters anyway."""
    r = result(runtimes=[horizon.runtime(eol_v1("2026-10-31"), "3.10", ".venv", TODAY)])
    md = markdown.render(r)
    assert "No known vulnerabilities" in md
    assert "- .venv: python 3.10, end of life 2026-10-31, plan by 2026-08-02: **EOL**" in md
