import subprocess
import sys

import pytest

from vulniproof import __version__
from vulniproof.cli import main


def test_version_flag(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out.strip() == f"vulniproof {__version__}"


def test_no_arguments_prints_help(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == 0
    assert "usage: vulniproof" in capsys.readouterr().out


def test_module_entry_point() -> None:
    out = subprocess.run(
        [sys.executable, "-m", "vulniproof", "--version"], capture_output=True, text=True, check=True
    )
    assert out.stdout.strip() == f"vulniproof {__version__}"
