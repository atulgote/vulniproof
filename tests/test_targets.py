from __future__ import annotations

from pathlib import Path

import pytest

from vulniproof.model import Component, Unchecked
from vulniproof.targets import TargetError, discover, lockfile, pyproject, requirements, venv
from vulniproof.targets.spec import from_requirement


def pairs(components: list[Component]) -> set[tuple[str, str, bool]]:
    return {(c.name, c.version, c.pinned) for c in components}


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Requests==2.19.0", ("requests", "2.19.0", True)),
        ("jinja2 === 2.10", ("jinja2", "2.10", True)),
        ("flask>=2.0,<3", ("flask", "2.0", False)),
        ("numpy~=1.26.0", ("numpy", "1.26.0", False)),
        ('aioohttp==3.9.0 ; python_version >= "3.8"', ("aioohttp", "3.9.0", True)),
        ("Zope.Interface[extra]==6.0", ("zope-interface", "6.0", True)),
        ("pkg==1.*", ("pkg", "1", False)),  # a wildcard is a range: its lowest version is checked
    ],
)
def test_requirement_strings(text: str, expected: tuple[str, str, bool]) -> None:
    item = from_requirement(text, "r.txt", 1)
    assert isinstance(item, Component)
    assert (item.name, item.version, item.pinned) == expected


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ("numpy", "no version"),
        ("thing @ https://example.com/x.whl", "direct URL"),
        ("not a == valid ==== spec", "could not parse"),
    ],
)
def test_requirement_strings_not_checked(text: str, reason: str) -> None:
    item = from_requirement(text, "r.txt", 3)
    assert isinstance(item, Unchecked)
    assert reason in item.reason


def test_requirements_file_includes_hashes_comments_and_lines(project: Path) -> None:
    inv = requirements.inventory(str(project / "requirements.txt"), str(project))
    assert pairs(inv.components) == {
        ("aioohttp", "3.9.0", True),
        ("requests", "2.19.0", True),
        ("jinja2", "2.10", True),
    }
    lines = {c.name: (c.location, c.line) for c in inv.components}
    assert lines["requests"] == ("requirements.txt", 2)
    assert lines["jinja2"] == ("requirements.txt", 4)
    assert lines["aioohttp"] == ("requirements/dev.txt", 1)
    assert [u.name for u in inv.unchecked] == ["numpy"]


def test_requirements_include_loop_is_an_error(tmp_path: Path) -> None:
    (tmp_path / "a.txt").write_text("-r b.txt\n")
    (tmp_path / "b.txt").write_text("-r a.txt\n")
    with pytest.raises(TargetError, match="loop"):
        requirements.inventory(str(tmp_path / "a.txt"), str(tmp_path))


def test_not_utf8_is_an_error(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_bytes(b"requests==2.19.0\n\xff\xfe\n")
    with pytest.raises(TargetError, match="UTF-8"):
        requirements.inventory(str(tmp_path / "requirements.txt"), str(tmp_path))


def test_too_large_file_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import vulniproof.targets as t

    monkeypatch.setattr(t, "MAX_FILE_BYTES", 10)
    (tmp_path / "requirements.txt").write_text("requests==2.19.0\n")
    with pytest.raises(TargetError, match="limit"):
        requirements.inventory(str(tmp_path / "requirements.txt"), str(tmp_path))


def test_pyproject_reads_deps_extras_groups_and_build(project: Path) -> None:
    inv = pyproject.inventory(str(project / "pyproject.toml"), str(project))
    assert pairs(inv.components) == {
        ("flask", "2.0", False),
        ("pydantic", "2.14.4", True),
        ("langflow", "1.2.0", True),
        ("packaging", "26.4", True),
    }
    assert [u.name for u in inv.unchecked] == ["hatchling"]


def test_bad_toml_is_an_error(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text("[project\n")
    with pytest.raises(TargetError, match="TOML"):
        pyproject.inventory(str(tmp_path / "pyproject.toml"), str(tmp_path))


def test_uv_lock_skips_the_project_itself(project: Path) -> None:
    inv = lockfile.inventory(str(project / "uv.lock"), str(project))
    assert pairs(inv.components) == {("jinja2", "2.10", True)}


def test_pylock_skips_local_directories(project: Path) -> None:
    inv = lockfile.inventory(str(project / "pylock.toml"), str(project))
    assert pairs(inv.components) == {("requests", "2.19.0", True)}


def test_venv_read_from_metadata(project: Path) -> None:
    assert venv.is_venv(str(project / "env1"))
    inv = venv.inventory(str(project / "env1"), str(project))
    assert pairs(inv.components) == {("requests", "2.19.0", True), ("packaging", "26.4", True)}
    assert {c.location for c in inv.components} == {"env1"}


def test_discover_finds_everything_and_skips_node_modules(project: Path) -> None:
    found = [(k, Path(p).relative_to(project).as_posix()) for k, p in discover.discover(str(project))]
    assert sorted(found) == sorted(
        [
            ("venv", "env1"),
            ("lockfile", "pylock.toml"),
            ("pyproject", "pyproject.toml"),
            ("requirements", "requirements.txt"),
            ("lockfile", "uv.lock"),
            ("requirements", "requirements/dev.txt"),
        ]
    )
