from __future__ import annotations

from pathlib import Path

import pytest

from vulniproof.cli import main
from vulniproof.config import ConfigError, load
from vulniproof.http import HttpClient


def test_defaults_without_a_file(tmp_path: Path) -> None:
    cfg, path = load(str(tmp_path))
    assert path is None and cfg.exclude == [] and cfg.policy.fail_on == "deadline" and cfg.enrich


def test_pyproject_table(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[tool.vulniproof]\nexclude = ["a"]\n[tool.vulniproof.policy]\nfail_on = "high"\n'
    )
    cfg, path = load(str(tmp_path))
    assert cfg.exclude == ["a"] and cfg.policy.fail_on == "high" and path and path.endswith("pyproject.toml")


def test_unknown_key_is_an_error_not_ignored(tmp_path: Path) -> None:
    (tmp_path / "vulniproof.toml").write_text('fail_onn = "high"\n')
    with pytest.raises(ConfigError, match="fail_onn"):
        load(str(tmp_path))


def test_bad_value_is_an_error(tmp_path: Path) -> None:
    (tmp_path / "vulniproof.toml").write_text('[policy]\nfail_on = "sometimes"\n')
    with pytest.raises(ConfigError):
        load(str(tmp_path))


def test_config_error_exits_2(tmp_path: Path, http: HttpClient) -> None:
    (tmp_path / "vulniproof.toml").write_text("nonsense = 1\n")
    (tmp_path / "requirements.txt").write_text("packaging==26.4\n")
    assert main(["scan", str(tmp_path)], http=http) == 2


def test_exclude_from_config_and_cli(tmp_path: Path, http: HttpClient) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[tool.vulniproof]\nexclude = ["vendored"]\n[tool.vulniproof.policy]\nfail_on = "any"\n'
    )
    (tmp_path / "vendored").mkdir()
    (tmp_path / "vendored" / "requirements.txt").write_text("requests==2.19.0\n")
    (tmp_path / "other").mkdir()
    (tmp_path / "other" / "requirements.txt").write_text("requests==2.19.0\n")
    (tmp_path / "requirements.txt").write_text("packaging==26.4\n")
    assert main(["scan", str(tmp_path)], http=http) == 1  # other/ still has requests 2.19.0
    assert main(["scan", str(tmp_path), "--exclude", "other"], http=http) == 0


def test_environment_pairing_is_read_and_normalised(tmp_path: Path) -> None:
    (tmp_path / "vulniproof").mkdir()
    (tmp_path / "vulniproof" / "settings.toml").write_text(
        '[environments]\n"./.venv-hybrid/" = ["hybrid\\\\requirements.txt", "./hybrid/requirements-dev.txt"]\n',
        encoding="utf-8",
    )
    cfg, _ = load(str(tmp_path))
    assert cfg.environments == {".venv-hybrid": ["hybrid/requirements-dev.txt", "hybrid/requirements.txt"]}


@pytest.mark.parametrize("bad", ['"../other" = ["r.txt"]', '".venv" = ["../r.txt"]', '"" = ["r.txt"]'])
def test_environment_pairing_outside_the_project_is_an_error(tmp_path: Path, bad: str) -> None:
    (tmp_path / "vulniproof").mkdir()
    (tmp_path / "vulniproof" / "settings.toml").write_text(f"[environments]\n{bad}\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        load(str(tmp_path))
