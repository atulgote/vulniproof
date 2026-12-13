"""A1: AI-written requirement files (owner decisions 2026-12-08): look-alike names, not on PyPI, new packages,
unknown / yanked / old pins. Warnings only, unless [tool.vulniproof.ai] fail_on names the code."""

from __future__ import annotations

import datetime as dt
import importlib.metadata
import json
from pathlib import Path
from typing import Any

import pytest

from vulniproof.ai.a1 import Entry, check, distance, entries_for, lookalike
from vulniproof.ai.popular import POPULAR
from vulniproof.cli import main
from vulniproof.config import Ai
from vulniproof.http import HttpClient
from vulniproof.model import Component, ScanResult, TargetInfo, Unchecked
from vulniproof.names import normalize

TODAY = dt.date(2026, 12, 8)


def release(day: str, yanked: bool = False) -> list[dict[str, Any]]:
    return [{"upload_time_iso_8601": f"{day}T10:00:00Z", "yanked": yanked}]


PYPI: dict[str, dict[str, Any]] = {
    "oldlib": {
        "info": {"name": "oldlib", "version": "3.0.0"},
        "releases": {
            "1.0.0": release("2019-01-01"),
            "2.0.0": release("2024-06-01", yanked=True),
            "3.0.0": release("2026-01-01"),
        },
    },
    "freshlib": {"info": {"name": "freshlib", "version": "0.1.0"}, "releases": {"0.1.0": release("2026-11-20")}},
    "requests": {"info": {"name": "requests", "version": "2.32.5"}, "releases": {"2.32.5": release("2025-08-18")}},
}


class FakePyPI:
    def __init__(self, down: bool = False) -> None:
        self.down = down
        self.calls: list[str] = []

    def __call__(self, method: str, url: str, body: bytes | None, timeout: float) -> tuple[int, bytes]:
        self.calls.append(url)
        if self.down:
            return 503, b"down"
        name = url.removeprefix("https://pypi.org/pypi/").removesuffix("/json")
        doc = PYPI.get(name)
        return (200, json.dumps(doc).encode()) if doc else (404, b"{}")


def run(entries: list[Entry], cfg: Ai | None = None, down: bool = False) -> dict[tuple[str, str], Any]:
    issues, info = check(entries, HttpClient(FakePyPI(down), sleep=lambda s: None), cfg or Ai(), TODAY)
    assert info.status == ("failed" if down else "ok")
    return {(i.code, i.package): i for i in issues}


def test_distance() -> None:
    assert (distance("reqeusts", "requests"), distance("kitten", "sitting"), distance("", "abc")) == (1, 3, 3)


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("reqeusts", "requests"),
        ("python-requests", "requests"),
        ("requests-py", "requests"),
        ("scikitlearn", "scikit-learn"),
        ("aioohttp", "aiohttp"),
        ("transfomers", "transformers"),
        ("langchian", "langchain"),
        ("Djang0", "django"),
        ("numpyy", "numpy"),
    ],
)
def test_lookalike_found(name: str, expected: str) -> None:
    hit = lookalike(name)
    assert hit is not None and hit[0] == expected


@pytest.mark.parametrize(
    "name",
    ["requests", "pydash", "pytest-env", "torchx", "types-requests", "pyaml", "httpx2", "ruff", "rich", "tensorboardX"],
)
def test_lookalike_not_raised_for_real_names(name: str) -> None:
    assert lookalike(name) is None


def test_allow_names_silences() -> None:
    assert lookalike("reqeusts", ["Reqeusts"]) is None


def test_clean_set_installed_packages_are_never_lookalikes() -> None:
    """Every distribution in the test environment is a real package: none may be flagged."""
    names = {normalize(d.metadata["Name"]) for d in importlib.metadata.distributions()}
    assert len(names) > 20
    assert {n: lookalike(n) for n in names if lookalike(n)} == {}


def test_popular_names_are_normalised() -> None:
    assert all(n == normalize(n) for n in POPULAR)


def test_every_code() -> None:
    found = run(
        [
            Entry("oldlib", "1.0.0", True, "requirements.txt:1"),
            Entry("oldlib", "2.0.0", True, "requirements.txt:2"),
            Entry("oldlib", "9.9.9", True, "requirements.txt:3"),
            Entry("freshlib", "0.1.0", True, "requirements.txt:4"),
            Entry("reqeusts", "2.32.5", True, "requirements.txt:5"),
            Entry("requests", "2.32.5", True, "pyproject.toml"),
        ]
    )
    assert set(found) == {
        ("old-pin", "oldlib"),
        ("yanked-pin", "oldlib"),
        ("unknown-version", "oldlib"),
        ("new-package", "freshlib"),
        ("lookalike", "reqeusts"),
        ("not-on-pypi", "reqeusts"),
    }
    assert found[("old-pin", "oldlib")].level == "note" and "7.0 years" in found[("old-pin", "oldlib")].message
    assert found[("not-on-pypi", "reqeusts")].suggestion == "did you mean requests?"
    assert found[("unknown-version", "oldlib")].suggestion == "use a released version such as 3.0.0"
    assert found[("new-package", "freshlib")].message.endswith("(18 days ago)")


def test_unpinned_name_is_checked_for_existence_only() -> None:
    found = run([Entry("oldlib", "1.0.0", False, "requirements.txt:1"), Entry("nosuchpkg", None, False, "r.txt:2")])
    assert set(found) == {("not-on-pypi", "nosuchpkg")}


def test_locations_are_merged() -> None:
    found = run([Entry("freshlib", None, False, "a.txt:1"), Entry("freshlib", None, False, "b.txt:3")])
    assert found[("new-package", "freshlib")].locations == ["a.txt:1", "b.txt:3"]


def test_thresholds_are_configurable() -> None:
    found = run(
        [Entry("freshlib", "0.1.0", True, "r"), Entry("oldlib", "1.0.0", True, "r")],
        Ai(new_package_days=10, old_pin_years=8),
    )
    assert found == {}


def test_pypi_down_keeps_local_lookalikes_and_says_so() -> None:
    found = run([Entry("reqeusts", None, False, "r"), Entry("freshlib", None, False, "r")], down=True)
    assert set(found) == {("lookalike", "reqeusts")}


def test_entries_skip_venvs_and_urls() -> None:
    res = ScanResult(tool_version="0", generated_at="t", root="r")
    res.targets = [TargetInfo(kind="venv", path=".venv"), TargetInfo(kind="requirements", path="requirements.txt")]
    res.components = [
        Component(name="a", version="1", location=".venv"),
        Component(name="b", version="2", location="requirements.txt", line=3),
    ]
    res.unchecked = [
        Unchecked(name="c", location="requirements.txt", line=4, reason="no version pinned or lower bound"),
        Unchecked(name="d", location="requirements.txt", line=5, reason="direct URL, no version to check"),
    ]
    assert [(e.name, e.where) for e in entries_for(res)] == [("b", "requirements.txt:3"), ("c", "requirements.txt:4")]


def scan(tmp_path: Path, *extra: str, toml: str = "") -> tuple[int, ScanResult, FakePyPI]:
    (tmp_path / "requirements.txt").write_text("freshlib==0.1.0\nreqeusts\n")
    if toml:
        (tmp_path / "vulniproof.toml").write_text(toml)
    out, fake = tmp_path / "r.json", FakePyPI()

    def transport(method: str, url: str, body: bytes | None, timeout: float) -> tuple[int, bytes]:
        if url.endswith("/v1/querybatch") and body:
            return 200, json.dumps({"results": [{} for _ in json.loads(body)["queries"]]}).encode()
        return fake(method, url, body, timeout)

    code = main(["scan", str(tmp_path), "--format", "json", "-o", str(out), *extra], http=HttpClient(transport))
    return code, ScanResult.model_validate_json(out.read_text(encoding="utf-8")), fake


def test_scan_warns_but_does_not_fail_by_default(tmp_path: Path) -> None:
    code, res, _ = scan(tmp_path)
    assert code == 0 and {(i.code, i.package) for i in res.issues} == {
        ("new-package", "freshlib"),
        ("lookalike", "reqeusts"),
        ("not-on-pypi", "reqeusts"),
    }


def test_fail_on_is_opt_in(tmp_path: Path) -> None:
    code, res, _ = scan(tmp_path, toml='[ai]\nfail_on = ["lookalike"]\n')
    assert code == 1 and res.policy is not None and res.policy.reasons[0].startswith("A1 lookalike: reqeusts")


def test_no_ai_and_config_switch_skip_pypi(tmp_path: Path) -> None:
    assert scan(tmp_path, "--no-ai")[2].calls == []
    assert scan(tmp_path, toml="[ai]\nlookalike_check = false\n")[2].calls == []


def test_bad_ai_config_is_an_error(tmp_path: Path) -> None:
    (tmp_path / "vulniproof.toml").write_text('[ai]\nfail_on = ["typo"]\n')
    (tmp_path / "requirements.txt").write_text("freshlib==0.1.0\n")
    assert main(["scan", str(tmp_path)]) == 2


def test_markdown_and_sarif_show_issues(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "requirements.txt").write_text("reqeusts\n")
    fake = FakePyPI()
    main(["scan", str(tmp_path)], http=HttpClient(fake))
    assert "## Checks" in capsys.readouterr().out
    out = tmp_path / "r.sarif"
    main(["scan", str(tmp_path), "--format", "sarif", "-o", str(out)], http=HttpClient(fake))
    results = json.loads(out.read_text(encoding="utf-8"))["runs"][0]["results"]
    hit = next(r for r in results if r["ruleId"] == "vulniproof/A1/lookalike")
    loc = hit["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "requirements.txt" and loc["region"]["startLine"] == 1
