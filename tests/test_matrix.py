"""The generated dependency matrix (BRD BR-10..BR-16). Step 1: the inventory (BR-15)."""

from __future__ import annotations

from pathlib import Path

from vulniproof import matrix
from vulniproof.model import Component, ScanResult, TargetInfo, Unchecked
from vulniproof.scan import collect


def scan(targets: dict[str, str], comps: list[Component], unchecked: list[Unchecked] = ()) -> ScanResult:
    r = ScanResult(tool_version="t", generated_at="t", root=".")
    r.targets = [TargetInfo(kind=kind, path=path) for path, kind in targets.items()]
    r.components = list(comps)
    r.unchecked = list(unchecked)
    return r


def by_name(rows: list[matrix.InventoryRow]) -> dict[str, matrix.InventoryRow]:
    return {r.package: r for r in rows}


def test_each_package_gets_the_flag_of_where_it_was_found() -> None:
    """BR-15: the environment is what runs, the requirement file what is declared; both are kept, and a package
    only in the environment is marked 'installed, not declared'."""
    r = scan(
        {".venv": "venv", "requirements.txt": "requirements"},
        [
            Component(name="requests", version="2.32.5", location=".venv"),
            Component(name="requests", version="2.32.5", location="requirements.txt", line=1),
            Component(name="urllib3", version="2.5.0", location=".venv"),
            Component(name="flask", version="3.1.0", location="requirements.txt", line=2),
        ],
    )
    rows = by_name(matrix.inventory(r))
    assert rows["requests"].status == matrix.DECLARED_AND_INSTALLED
    assert rows["urllib3"].status == matrix.INSTALLED_NOT_DECLARED
    assert rows["flask"].status == matrix.DECLARED_NOT_INSTALLED
    assert [i.environment for i in rows["requests"].installed] == [".venv"]
    assert [(d.file, d.line, d.version, d.pinned) for d in rows["requests"].declared] == [
        ("requirements.txt", 1, "2.32.5", True)
    ]


def test_several_environments_and_requirement_files_are_kept_apart() -> None:
    """BR-15: a project like CIP has several requirement files and environments; each place is named."""
    r = scan(
        {".venv": "venv", ".venv-hybrid": "venv", "requirements.txt": "requirements", "hybrid/req.txt": "requirements"},
        [
            Component(name="pydantic", version="2.11.7", location=".venv"),
            Component(name="pydantic", version="2.12.0", location=".venv-hybrid"),
            Component(name="pydantic", version="2.11.7", location="requirements.txt", line=3),
            Component(name="pydantic", version="2.12.0", location="hybrid/req.txt", line=9),
        ],
    )
    row = by_name(matrix.inventory(r))["pydantic"]
    assert [(i.environment, i.version) for i in row.installed] == [(".venv", "2.11.7"), (".venv-hybrid", "2.12.0")]
    assert [d.file for d in row.declared] == ["hybrid/req.txt", "requirements.txt"]
    assert row.status == matrix.DECLARED_AND_INSTALLED and row.version_differs is False


def test_a_pin_that_no_environment_has_is_marked() -> None:
    r = scan(
        {".venv": "venv", "requirements.txt": "requirements"},
        [
            Component(name="numpy", version="2.3.1", location=".venv"),
            Component(name="numpy", version="1.26.4", location="requirements.txt", line=1),
        ],
    )
    assert by_name(matrix.inventory(r))["numpy"].version_differs is True


def test_a_range_is_not_reported_as_a_different_version() -> None:
    r = scan(
        {".venv": "venv", "requirements.txt": "requirements"},
        [
            Component(name="numpy", version="2.3.1", location=".venv"),
            Component(name="numpy", version="1.26", location="requirements.txt", line=1, pinned=False),
        ],
    )
    assert by_name(matrix.inventory(r))["numpy"].version_differs is False


def test_a_requirement_without_a_version_is_still_declared() -> None:
    r = scan(
        {".venv": "venv", "requirements.txt": "requirements"},
        [Component(name="pandas", version="2.3.0", location=".venv")],
        [Unchecked(name="pandas", location="requirements.txt", line=4, reason="no version pinned or lower bound")],
    )
    row = by_name(matrix.inventory(r))["pandas"]
    assert row.status == matrix.DECLARED_AND_INSTALLED
    assert row.declared[0].version is None and row.declared[0].note == "no version pinned or lower bound"


def test_requirement_files_only_say_no_environment_was_scanned() -> None:
    """Mind2Web (T2): requirement files only; 'not installed' would be wrong, nothing was looked at."""
    r = scan(
        {"requirements.txt": "requirements"}, [Component(name="torch", version="2.0.1", location="requirements.txt")]
    )
    assert matrix.inventory(r)[0].status == matrix.DECLARED_NO_ENVIRONMENT


def test_an_unparsable_line_is_not_a_package() -> None:
    r = scan(
        {"requirements.txt": "requirements"},
        [],
        [Unchecked(name="git+https://x/y.git@main#egg", location="requirements.txt", line=1, reason="could not parse")],
    )
    assert matrix.inventory(r) == []


def test_inventory_from_a_real_scan_of_a_venv_and_a_requirement_file(tmp_path: Path) -> None:
    """End to end on disk: a fake environment with installed metadata and a requirement file."""
    sp = tmp_path / ".venv" / "Lib" / "site-packages"
    sp.mkdir(parents=True)
    (tmp_path / ".venv" / "pyvenv.cfg").write_text("home = x\nversion = 3.12.6\n", encoding="utf-8")
    for name, version in (("requests", "2.32.5"), ("idna", "3.10")):
        d = sp / f"{name}-{version}.dist-info"
        d.mkdir()
        (d / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("requests==2.32.5\nflask>=3.0\n", encoding="utf-8")
    rows = by_name(matrix.inventory(collect([str(tmp_path)])))
    assert rows["requests"].status == matrix.DECLARED_AND_INSTALLED
    assert rows["idna"].status == matrix.INSTALLED_NOT_DECLARED
    assert rows["flask"].status == matrix.DECLARED_NOT_INSTALLED
    assert rows["flask"].declared[0].pinned is False
