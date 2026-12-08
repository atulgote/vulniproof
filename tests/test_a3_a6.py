"""A3-A6 (owner decisions 2026-12-08): model files that run code, unsafe loading, unpinned models, notebook
installs, .env files and open services. Every planted file is written to a temporary folder by the test: no
malicious pickle and no secret is committed to the repository. Nothing planted is ever loaded."""

from __future__ import annotations

import bz2
import gzip
import io
import json
import lzma
import os
import pickle
import shutil
import subprocess
import zipfile
from pathlib import Path
from typing import Any

import pytest

from vulniproof.ai import code, local, pickles
from vulniproof.cli import main
from vulniproof.config import Ai
from vulniproof.http import HttpClient
from vulniproof.model import ScanResult
from vulniproof.targets import notebook

SECRET = "pl4nted-S3CRET-value-7f3a9c"  # noqa: S105 - planted; must never appear in any output


class RunsCode:
    """Pickling this records os.system; it is only ever dumped, never loaded."""

    def __reduce__(self) -> tuple[Any, tuple[str]]:
        return (os.system, ("echo planted",))


def evil_bytes() -> bytes:
    return pickle.dumps({"weights": [1, 2, 3], "x": RunsCode()}, protocol=4)


def unknown_bytes() -> bytes:
    # GLOBAL 'mypkg.model Net' then EMPTY_TUPLE REDUCE STOP: an import from an unknown module
    return b"\x80\x02cmypkg.model\nNet\n)R."


def no_network(method: str, url: str, body: bytes | None, timeout: float) -> tuple[int, bytes]:
    raise AssertionError(f"no network expected, got {url}")


def scan(path: Path, *extra: str, fmt: str = "json") -> tuple[int, str]:
    out = path.parent / f"out.{fmt}"
    rc = main(["scan", str(path), "--format", fmt, "-o", str(out), *extra], http=HttpClient(no_network))
    return rc, out.read_text(encoding="utf-8")


def codes(issues: list[Any]) -> set[str]:
    return {i.code for i in issues}


# ---------------------------------------------------------------- A3 model files


def test_pickle_formats(tmp_path: Path) -> None:
    evil = evil_bytes()
    (tmp_path / "evil.pkl").write_bytes(evil)
    with zipfile.ZipFile(tmp_path / "model.pt", "w") as zf:
        zf.writestr("archive/data.pkl", evil)
        zf.writestr("archive/data/0", b"\0" * 64)
    (tmp_path / "m.joblib").write_bytes(gzip.compress(evil))
    (tmp_path / "m2.joblib").write_bytes(bz2.compress(evil))
    (tmp_path / "m3.joblib").write_bytes(lzma.compress(evil, format=lzma.FORMAT_ALONE))  # joblib compress="lzma"
    (tmp_path / "m4.joblib").write_bytes(lzma.compress(evil))
    (tmp_path / "two.pt").write_bytes(pickle.dumps(1, protocol=2) + evil)  # payload in the second pickle
    for name in ("evil.pkl", "model.pt", "m.joblib", "m2.joblib", "m3.joblib", "m4.joblib", "two.pt"):
        report = pickles.inspect(str(tmp_path / name))
        assert any(d.endswith(".system") for d in report.dangerous()), name


def test_model_file_results(tmp_path: Path) -> None:
    (tmp_path / "evil.pkl").write_bytes(evil_bytes())
    (tmp_path / "ok.pkl").write_bytes(pickle.dumps({"a": [1.0, 2.0], "b": (1, "x")}))
    (tmp_path / "custom.pkl").write_bytes(unknown_bytes())
    (tmp_path / "junk.pkl").write_bytes(b"\x80\x04 this is not a pickle")
    (tmp_path / "tokenizer.bin").write_bytes(b"\x00\x01binary vocabulary, not a pickle")
    got = {f: codes(local.model_file(str(tmp_path / f), f)) for f in os.listdir(tmp_path)}
    assert got["evil.pkl"] == {"pickle-runs-code"}
    assert got["ok.pkl"] == {"pickle-format"}
    assert got["custom.pkl"] == {"pickle-unknown-import"}
    assert got["junk.pkl"] == {"pickle-not-checked"}
    assert got["tokenizer.bin"] == set()
    evil = local.model_file(str(tmp_path / "evil.pkl"), "evil.pkl")[0]
    assert evil.level == "error" and "system" in evil.message


def x(text: str) -> bytes:
    data = text.encode()
    return b"X" + len(data).to_bytes(4, "little") + data


def joblib_bytes(dtype: str = "f8", payload_after: bool = True) -> bytes:
    """A joblib file as joblib >= 0.12 writes it: the array bytes sit inside the stream, after the
    NumpyArrayWrapper's BUILD. Bytes that look like opcodes are put in the array on purpose."""
    flags = b"K\x3f" if dtype == "O8" else b"K\x00"  # numpy's dtype flags: bit 0 = holds Python objects
    state = b"(K\x03" + x("<") + b"NNNJ\xff\xff\xff\xffJ\xff\xff\xff\xff" + flags + b"t"
    head = (
        b"\x80\x02cjoblib.numpy_pickle\nNumpyArrayWrapper\n)\x81}("
        + x("shape") + b"K\x03\x85"
        + x("dtype") + b"cnumpy\ndtype\n" + x(dtype) + b"\x89\x88\x87R" + state + b"b"
        + x("numpy_array_alignment_bytes") + b"K\x10"
        + b"ub"
    )  # fmt: skip
    if dtype == "O8":
        body = pickle.dumps(["a", "b", "c"], protocol=2)
    else:
        body = b"\x03" + b"\xff" * 3 + b"\x80.cR(" * 4 + b"\x00" * 4  # padding length, padding, 24 array bytes
    tail = (b"cnt\nsystem\n" + x("echo") + b"\x85R\x86.") if payload_after else b"."
    return head + body + tail


def test_joblib_arrays_inside_the_stream_are_stepped_over(tmp_path: Path) -> None:
    for name, data in {
        "f.joblib": joblib_bytes(),
        "o.joblib": joblib_bytes("O8"),
        "gz.joblib": gzip.compress(joblib_bytes()),
    }.items():
        (tmp_path / name).write_bytes(data)
        report = pickles.inspect(str(tmp_path / name))
        assert report.error is None and report.dangerous() == ["nt.system"], name
    (tmp_path / "clean.joblib").write_bytes(joblib_bytes(payload_after=False))
    report = pickles.inspect(str(tmp_path / "clean.joblib"))
    assert report.error is None and report.dangerous() == [] and report.unknown() == []


@pytest.mark.parametrize(
    ("data", "why"),
    [
        (b"\x80\x02" + x("a") + b")R.", "REDUCE"),  # calling something that is not a global
        (b"\x80\x04\x95" + (1 << 40).to_bytes(8, "little") + b".", "frame"),  # a 1 TiB frame
        (b"\x80\x04\x8e" + (1 << 40).to_bytes(8, "little") + b"ab", "ends inside"),  # 1 TiB of bytes declared
        (b"\x80\x02\x8b" + (1 << 30).to_bytes(4, "little") + b"\x01.", "LONG4"),
    ],
)
def test_hostile_pickles_fail_fast_and_safely(tmp_path: Path, data: bytes, why: str) -> None:
    (tmp_path / "h.pkl").write_bytes(data)
    report = pickles.inspect(str(tmp_path / "h.pkl"))
    assert report.error and why in report.error


def test_verdicts() -> None:
    assert pickles.verdict("builtins", "eval") == "dangerous"
    assert pickles.verdict("__builtin__", "getattr") == "dangerous"
    assert pickles.verdict("builtins", "set") == "safe"
    assert pickles.verdict("subprocess", "Popen") == "dangerous"
    assert pickles.verdict("torch._utils", "_rebuild_tensor_v2") == "safe"
    assert pickles.verdict("torch.hub", "load") == "dangerous"
    assert pickles.verdict("collections", "OrderedDict") == "safe"
    assert pickles.verdict("mypkg", "Net") == "unknown"


def test_compression_bomb_is_bounded(tmp_path: Path) -> None:
    # many cheap opcodes, highly compressible: refused at MAX_OPS, never fully expanded in memory
    body = b"\x80\x04" + b"N0" * (pickles.MAX_OPS // 2 + 10) + b"N."
    (tmp_path / "bomb.joblib").write_bytes(gzip.compress(body))
    report = pickles.inspect(str(tmp_path / "bomb.joblib"))
    assert report.error and "opcodes" in report.error


# ---------------------------------------------------------------- A3 / A4 / A6 in code

CODE_CASES = [
    ("import pickle\npickle.load(fh)\n", {"pickle-load"}),
    ("from joblib import load\nload('m.joblib')\n", {"pickle-load"}),
    ("import pandas as pd\npd.read_pickle(p)\n", {"pickle-load"}),
    ("import numpy as np\nnp.load(p, allow_pickle=True)\nnp.load(p)\n", {"pickle-load"}),
    ("import torch\ntorch.load(p)\n", {"load-default"}),
    ("import torch\ntorch.load(p, weights_only=False)\n", {"unsafe-load"}),
    ("import torch\ntorch.load(p, weights_only=True)\n", set()),
    ("from transformers import AutoModel\nAutoModel.from_pretrained('org/m', trust_remote_code=True)\n",
     {"trust-remote-code", "unpinned-model"}),
    ("from transformers import AutoModel\nAutoModel.from_pretrained('org/m', revision='" + "a1" * 20 + "')\n", set()),
    ("from transformers import AutoModel\nAutoModel.from_pretrained('org/m', revision='main')\n", {"unpinned-model"}),
    ("from transformers import AutoModel\nAutoModel.from_pretrained('org/m', revision='" + "a" * 41 + "')\n",
     {"unpinned-model"}),  # 41 hex characters: not a commit
    ("from transformers import AutoModel\nAutoModel.from_pretrained(name)\n", set()),
    ("from transformers import AutoModel\nAutoModel.from_pretrained('./checkpoints/m')\n", set()),
    ("from transformers import pipeline\npipeline('sentiment-analysis')\n", {"unpinned-model"}),
    ("from transformers import pipeline\npipeline('text-generation', model='gpt2', revision='" + "0" * 40 + "')\n",
     set()),
    ("from datasets import load_dataset\nload_dataset('csv', data_files='a.csv')\n", set()),
    ("from datasets import load_dataset\nload_dataset('squad')\n", {"unpinned-model"}),
    ("from huggingface_hub import hf_hub_download\nhf_hub_download('org/m', 'w.bin')\n", {"unpinned-model"}),
    ("import gradio as gr\ndemo.launch(share=True)\n", {"open-service"}),
    ("c.ServerApp.token = ''\n", {"open-service"}),
    ("c.ServerApp.token = 'abc'\n", set()),
    ("def broken(:\n", set()),
]  # fmt: skip


@pytest.mark.parametrize(("source", "expected"), CODE_CASES)
def test_code_checks(source: str, expected: set[str]) -> None:
    assert codes(list(code.check(source, "app.py"))) == expected


def test_code_locations_and_levels() -> None:
    found = list(code.check("import torch\n\nx = torch.load(p)\napp.launch(server_name='0.0.0.0')\n", "a/b.py"))
    assert [(i.code, i.level, i.locations) for i in found] == [
        ("load-default", "note", ["a/b.py:3"]),
        ("open-service", "note", ["a/b.py:4"]),
    ]


# ---------------------------------------------------------------- A5 notebooks


def write_notebook(path: Path, *sources: str) -> None:
    cells = [{"cell_type": "code", "source": s.splitlines(keepends=True), "metadata": {}} for s in sources]
    cells.insert(1, {"cell_type": "markdown", "source": ["!pip install not-code==1.0"]})
    path.write_text(json.dumps({"cells": cells, "nbformat": 4, "nbformat_minor": 5}), encoding="utf-8")


def test_install_lines() -> None:
    assert notebook.install_args("!pip install -q requests==2.0.0") == ["-q", "requests==2.0.0"]
    assert notebook.install_args("%pip install torch") == ["torch"]
    assert notebook.install_args("!python -m pip install -U x==1") == ["-U", "x==1"]
    assert notebook.install_args("!uv pip install 'numpy>=1.0'") == ["numpy>=1.0"]
    assert notebook.install_args("!pip3 install a  # comment") == ["a"]
    assert notebook.install_args("!pip list") is None
    assert notebook.install_args("pip install x") is None  # plain Python, not a shell line
    assert notebook.install_args("!pip install 'unbalanced") is None


def test_notebook_inventory_and_code(tmp_path: Path) -> None:
    nb = tmp_path / "train.ipynb"
    write_notebook(
        nb,
        "!pip install -q requests==2.0.0 'numpy>=1.0'\n%pip install torch\n",
        "import torch\nm = torch.load('w.pt', weights_only=False)\n",
    )
    inv = notebook.inventory(str(nb), str(tmp_path))
    assert {(c.name, c.version, c.pinned) for c in inv.components} == {
        ("requests", "2.0.0", True),
        ("numpy", "1.0", False),
    }
    assert [u.name for u in inv.unchecked] == ["torch"]
    assert [i.code for i in inv.issues] == ["notebook-install", "notebook-install"]
    res = ScanResult(tool_version="0", generated_at="t", root="r")
    local.run(res, [str(tmp_path)], Ai())
    hit = next(i for i in res.issues if i.code == "unsafe-load")
    assert hit.locations == ["train.ipynb"] and "(cell 3)" in hit.message


def test_bad_notebook_is_a_target_error_but_an_empty_one_is_not(tmp_path: Path) -> None:
    (tmp_path / "empty.ipynb").write_text("", encoding="utf-8")  # a placeholder, seen in real projects
    assert scan(tmp_path)[0] == 0
    (tmp_path / "x.ipynb").write_text("{not json", encoding="utf-8")
    rc, text = scan(tmp_path)
    assert rc == 2 and ScanResult.model_validate_json(text).errors == [
        "x.ipynb: not a notebook (Expecting property name enclosed in double quotes)"
    ]


# ---------------------------------------------------------------- A6 .env and services


def git(path: Path, *args: str) -> None:
    exe = shutil.which("git")
    assert exe
    subprocess.run([exe, "-C", str(path), *args], check=True, capture_output=True)


needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")


@needs_git
def test_env_files_in_git(tmp_path: Path) -> None:
    git(tmp_path, "init", "-q")
    git(tmp_path, "config", "user.email", "t@example.invalid")
    git(tmp_path, "config", "user.name", "t")
    (tmp_path / ".gitignore").write_text(".env.prod\n")
    (tmp_path / ".env").write_text(f"OPENAI_API_KEY={SECRET}\nTRUST_REMOTE_CODE=1\n")
    git(tmp_path, "add", ".env", ".gitignore")
    (tmp_path / ".env.local").write_text(f"TOKEN={SECRET}\n")
    (tmp_path / ".env.prod").write_text(f"TOKEN={SECRET}\n")
    res = ScanResult(tool_version="0", generated_at="t", root="r")
    local.run(res, [str(tmp_path)], Ai())
    got = {(i.code, i.locations[0]) for i in res.issues}
    assert got == {("env-tracked", ".env"), ("env-not-ignored", ".env.local"), ("trust-remote-code", ".env:2")}


def test_env_outside_git_and_example_values(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text(f"KEY={SECRET}\nJUPYTER_TOKEN=\nGRADIO_SERVER_NAME=0.0.0.0\n")
    (tmp_path / ".env.example").write_text(
        f"OPENAI_API_KEY={SECRET}\nDB_PASSWORD=<your-password>\nHF_TOKEN=\nMAX_TOKENS=4096\nAUTHOR=Jane\n"
        f"DATABASE_URL=postgresql://user:{SECRET}@db/app\nREDIS_URL=redis://localhost:6379\nAPI_KEY=your-api-key\n"
    )
    res = ScanResult(tool_version="0", generated_at="t", root="r")
    local.run(res, [str(tmp_path)], Ai())
    by_code = {i.code: i for i in res.issues if i.code == "example-has-values"}
    assert by_code["example-has-values"].message.endswith("for DATABASE_URL, OPENAI_API_KEY")
    assert {(i.code, i.level) for i in res.issues if i.locations[0].startswith(".env:")} == {
        ("open-service", "warning"),
        ("open-service", "note"),
    }


def test_service_files(tmp_path: Path) -> None:
    (tmp_path / "Dockerfile").write_text(
        "FROM python:3.12\nENV TORCH_FORCE_NO_WEIGHTS_ONLY_LOAD=1\n"
        "CMD jupyter lab --ip=0.0.0.0 --ServerApp.token='' --allow-root\n"
    )
    (tmp_path / "start.sh").write_text(
        "ray start --head --dashboard-host=0.0.0.0\nvllm serve org/m --trust-remote-code\n"
        "mlflow server --host 0.0.0.0\njupyter lab --ip=127.0.0.1\n"
    )
    res = ScanResult(tool_version="0", generated_at="t", root="r")
    local.run(res, [str(tmp_path)], Ai())
    assert sorted((i.locations[0], i.code, i.level) for i in res.issues) == [
        ("Dockerfile:2", "unsafe-load", "warning"),
        ("Dockerfile:3", "open-service", "note"),
        ("Dockerfile:3", "open-service", "warning"),
        ("start.sh:1", "open-service", "warning"),
        ("start.sh:2", "trust-remote-code", "warning"),
        ("start.sh:3", "open-service", "note"),
    ]


def test_planted_secret_never_appears_in_any_output(tmp_path: Path) -> None:
    proj = tmp_path / "p"
    proj.mkdir()
    (proj / ".env").write_text(f"OPENAI_API_KEY={SECRET}\nJUPYTER_TOKEN=\nTRUST_REMOTE_CODE=true\n")
    (proj / ".env.example").write_text(f"OPENAI_API_KEY={SECRET}\n")
    (proj / "prod.env").write_text(f"PASSWORD={SECRET}\n")
    (proj / "app.py").write_text(f"KEY = '{SECRET}'\nimport torch\ntorch.load('m.pt')\n")
    (proj / "Dockerfile").write_text(f"ENV TOKEN={SECRET}\nCMD jupyter lab --ServerApp.token=''\n")
    seen = 0
    for fmt in ("markdown", "json", "sarif", "cyclonedx"):
        _, text = scan(proj, fmt=fmt)
        assert SECRET not in text, fmt
        seen += "OPENAI_API_KEY" in text
    assert seen >= 2  # the key name is reported (markdown, json, sarif), its value never


# ---------------------------------------------------------------- policy and command line


def project_with_evil_model(tmp_path: Path, toml: str = "") -> Path:
    proj = tmp_path / "p"
    (proj / "models").mkdir(parents=True)
    (proj / "models" / "evil.pkl").write_bytes(evil_bytes())
    (proj / "train.py").write_text("from transformers import AutoModel\nAutoModel.from_pretrained('org/m')\n")
    if toml:
        (proj / "vulniproof.toml").write_text(toml)
    return proj


def test_pickle_runs_code_breaks_the_policy_by_default(tmp_path: Path) -> None:
    rc, text = scan(project_with_evil_model(tmp_path))
    res = ScanResult.model_validate_json(text)
    assert rc == 1 and res.policy is not None
    assert res.policy.reasons[0].startswith("A3 pickle-runs-code: models/evil.pkl")
    assert {"pickle-runs-code", "unpinned-model"} <= codes(res.issues)


def test_settings(tmp_path: Path) -> None:
    def run(toml: str, *extra: str) -> tuple[int, set[str]]:
        root = tmp_path / str(len(list(tmp_path.iterdir())))
        root.mkdir()
        rc, text = scan(project_with_evil_model(root, toml), *extra)
        return rc, codes(ScanResult.model_validate_json(text).issues)

    assert run("[ai]\nfail_on = []\n") == (0, {"pickle-runs-code", "unpinned-model"})
    assert run('[ai]\nfail_on = []\nmodel_pinning = "required"\n')[0] == 1
    assert run('[ai]\nfail_on = []\nmodel_pinning = "off"\n') == (0, {"pickle-runs-code"})
    assert run('[ai]\nallow_files = ["models/*"]\n') == (0, {"unpinned-model"})
    assert run("[ai]\nfile_checks = false\n")[0] == 2  # only AI files: nothing to scan without the checks
    assert run("", "--no-ai")[0] == 2
    assert run("", "--fail-on", "none")[0] == 0


def test_folder_with_only_code_is_scanned(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("print('hello')\n")
    rc, text = scan(tmp_path)
    assert rc == 0 and ScanResult.model_validate_json(text).issues == []


def test_sarif_levels_and_fingerprints(tmp_path: Path) -> None:
    proj = project_with_evil_model(tmp_path)
    (proj / "eval.py").write_text("from transformers import AutoModel\nAutoModel.from_pretrained('org/m')\n")
    _, text = scan(proj, fmt="sarif")
    results = json.loads(text)["runs"][0]["results"]
    assert {r["level"] for r in results if r["ruleId"] == "vulniproof/A3/pickle-runs-code"} == {"error"}
    prints = [r["partialFingerprints"]["vulniproof/v1"] for r in results]
    assert len(prints) == len(set(prints))  # the same model in two files is two results


def test_clean_set_own_source_has_no_warnings() -> None:
    src = Path(__file__).parents[1] / "src"
    res = ScanResult(tool_version="0", generated_at="t", root="r")
    local.run(res, [str(src)], Ai())
    assert [i for i in res.issues if i.level != "note"] == []


def test_symlinked_and_excluded_files_are_skipped(tmp_path: Path) -> None:
    (tmp_path / "skip").mkdir()
    (tmp_path / "skip" / "evil.pkl").write_bytes(evil_bytes())
    (tmp_path / ".ipynb_checkpoints").mkdir()
    (tmp_path / ".ipynb_checkpoints" / "evil.pkl").write_bytes(evil_bytes())
    res = ScanResult(tool_version="0", generated_at="t", root="r")
    local.run(res, [str(tmp_path)], Ai(), exclude=["skip"])
    assert res.issues == []


def test_reading_never_unpickles(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*a: object, **k: object) -> None:
        raise AssertionError("pickle.load called")

    monkeypatch.setattr(pickle, "load", refuse)
    monkeypatch.setattr(pickle, "loads", refuse)
    monkeypatch.setattr(pickle, "Unpickler", refuse)
    (tmp_path / "evil.pkl").write_bytes(io.BytesIO(evil_bytes()).getvalue())
    assert pickles.inspect(str(tmp_path / "evil.pkl")).dangerous()


def test_many_distinct_globals_are_refused(tmp_path: Path) -> None:
    body = b"".join(b"cm%d\nf\n0" % n for n in range(pickles.MAX_GLOBALS + 1))  # GLOBAL then POP
    (tmp_path / "g.pkl").write_bytes(b"\x80\x02" + body + b"N.")
    report = pickles.inspect(str(tmp_path / "g.pkl"))
    assert report.error and "different globals" in report.error
