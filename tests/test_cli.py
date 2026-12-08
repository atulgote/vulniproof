import json
import os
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
    out = subprocess.run([sys.executable, "-m", "vulniproof", "--version"], capture_output=True, text=True, check=True)
    assert out.stdout.strip() == f"vulniproof {__version__}"


def test_piped_output_is_utf8_whatever_the_code_page() -> None:
    """`vulniproof scan --format json > out.json` on Windows: the pipe's code page (cp1252) must not decide the
    encoding of a JSON / SARIF / CycloneDX document (found by the pip-audit / OSV-Scanner cross-check)."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHONIO") and k != "PYTHONUTF8"}
    env["PYTHONIOENCODING"] = "cp1252"
    text = "— é 中"
    code = f"from vulniproof import cli; cli._write({json.dumps({'root': text})!r}, None)"
    out = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, check=True).stdout
    assert json.loads(out.decode("utf-8"))["root"] == text
