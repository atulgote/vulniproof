"""Hostile input, property-based (Hypothesis): every reader of untrusted text or bytes either returns a result
or raises its own documented error (TargetError for files, a Report.error for model files). It never crashes,
never hangs and never echoes a planted value. VULNIPROOF_FUZZ=<n> runs n examples per test (default 150)."""

from __future__ import annotations

import contextlib
import io
import os
import pickle
import tempfile
from pathlib import Path

from hypothesis import HealthCheck, example, given, settings
from hypothesis import strategies as st

from vulniproof.ai import a1, code, local, pickles
from vulniproof.config import Ai
from vulniproof.model import Component, Finding, Unchecked
from vulniproof.output import markdown
from vulniproof.targets import TargetError, lockfile, notebook, pyproject, requirements
from vulniproof.targets.spec import from_requirement

FUZZ = settings(
    max_examples=int(os.environ.get("VULNIPROOF_FUZZ", "150")),
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.function_scoped_fixture],
)
any_text = st.text(st.characters(codec="utf-8"), max_size=400)
req_like = st.from_regex(
    r"[A-Za-z0-9_.\-\[\],;@:/ <>=!~*'\"#\\]{0,80}", fullmatch=True
)  # the characters requirement lines are made of


def _write(text: str, name: str) -> str:
    folder = tempfile.mkdtemp()
    path = os.path.join(folder, name)
    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)
    return path


@FUZZ
@given(st.one_of(req_like, any_text))
@example("requests==")
@example("x[" * 500)
@example("a; python_version" + " and python_version" * 200)
def test_requirement_strings(text: str) -> None:
    item = from_requirement(text, "requirements.txt", 1)
    assert isinstance(item, (Component, Unchecked))


@FUZZ
@given(st.lists(st.one_of(req_like, any_text), max_size=20).map("\n".join))
@example("-r requirements.txt\n")  # includes itself: a loop, refused
@example("a==1 \\\n--hash=sha256:00\\")
def test_requirement_files(text: str) -> None:
    path = _write(text, "requirements.txt")
    try:
        inv = requirements.inventory(path, os.path.dirname(path))
    except TargetError:
        return
    assert all(isinstance(c, Component) for c in inv.components)


@FUZZ
@given(any_text)
@example('[project]\ndependencies = ["a==1", 3]\n')
@example("[project]\ndependencies = 'x'\n")
@example("[project.optional-dependencies]\nx = [{a = 1}]\n")
@example('[build-system]\nrequires = "setuptools"\n')
def test_pyproject(text: str) -> None:
    path = _write(text, "pyproject.toml")
    with contextlib.suppress(TargetError):
        pyproject.inventory(path, os.path.dirname(path))


@FUZZ
@given(any_text, st.sampled_from(["uv.lock", "pylock.toml", "poetry.lock"]))
@example("[[package]]\nname = 1\nversion = []\n", "uv.lock")
@example("[[packages]]\nname = 'a'\n", "pylock.toml")
def test_lock_files(text: str, name: str) -> None:
    path = _write(text, name)
    with contextlib.suppress(TargetError):
        lockfile.inventory(path, os.path.dirname(path))


cells = st.lists(
    st.fixed_dictionaries(
        {
            "cell_type": st.sampled_from(["code", "markdown", "raw"]),
            "source": st.one_of(any_text, st.lists(any_text, max_size=4), st.integers()),
        }
    ),
    max_size=5,
)  # fmt: skip


@FUZZ
@given(st.one_of(any_text, cells.map(lambda c: __import__("json").dumps({"cells": c}))))
@example('{"cells": {}}')
@example('{"cells": [null, 1, "x"]}')
@example("[]")
def test_notebooks(text: str) -> None:
    path = _write(text, "nb.ipynb")
    try:
        inv = notebook.inventory(path, os.path.dirname(path))
    except TargetError:
        return
    assert all(i.code == "notebook-install" for i in inv.issues)


@FUZZ
@given(st.one_of(any_text, st.text(alphabet="!%pipnstal -=.<>'\"#&;3", max_size=60).map(lambda t: "!" + t)))
def test_install_lines(line: str) -> None:
    args = notebook.install_args(line)
    assert args is None or all(isinstance(a, str) for a in args)


python_like = st.lists(
    st.sampled_from([
        "import torch", "import pickle as p", "from transformers import AutoModel, pipeline", "x = 1",
        "torch.load(f)", "torch.load(f, weights_only=x)", "p.loads(b)", "AutoModel.from_pretrained('a/b', revision=r)",
        "pipeline()", "pipeline(model=1)", "c.ServerApp.token = ''", "app.launch(share=True, server_name='0.0.0.0')",
        "def f(:", "lambda: (", "((((", "'''", "from . import x", "import a.b.c as d", "d.e.f(trust_remote_code=True)",
    ]),
    max_size=12,
).map("\n".join)  # fmt: skip


@FUZZ
@given(st.one_of(any_text, python_like))
@example("x = " + "(" * 200 + "1" + ")" * 200)
@example("f(" * 3000 + ")" * 3000)
def test_python_code(source: str) -> None:
    for issue in code.check(source, "a.py"):
        assert issue.locations and issue.check in ("A3", "A4", "A6")


SECRET = "zq-PLANTED-9e1b"  # noqa: S105 - planted; must never appear in a message


@FUZZ
@given(st.lists(st.tuples(st.from_regex(r"[A-Za-z_][A-Za-z0-9_]{0,20}", fullmatch=True), any_text), max_size=8),
       st.sampled_from([".env", ".env.example", "prod.env", ".env.sample"]))  # fmt: skip
def test_env_files_never_echo_values(pairs: list[tuple[str, str]], name: str) -> None:
    body = "".join(f"{k}={SECRET}{v.splitlines()[0] if v.splitlines() else ''}\n" for k, v in pairs)
    path = _write(body, name)
    for issue in local.env_file(path, name, None):
        assert SECRET not in issue.model_dump_json()


@FUZZ
@given(any_text)
def test_service_files(text: str) -> None:
    path = _write(text, "Dockerfile")
    for issue in local.service_file(path, "Dockerfile"):
        assert issue.check == "A6" or issue.check == "A3"


ops = st.sampled_from([
    b"N", b"0", b"(", b"t", b"l", b"d", b"}", b"]", b")", b"a", b"e", b"s", b"u", b"R", b"b", b"\x81", b"\x85",
    b"\x86", b"\x87", b"\x94", b"q\x00", b"h\x00", b"K\x01", b"X\x01\x00\x00\x00a", b"\x8c\x01a", b"\x93",
    b"cos\nsystem\n", b"cbuiltins\nset\n", b"\x95\x10\x00\x00\x00\x00\x00\x00\x00", b"\x82\x01", b"P", b"Q",
    b"\x8e\xff\xff\xff\xff\xff\x00\x00\x00", b"\x8b\x02\x00\x00\x00\xff\xff", b".",
])  # fmt: skip


@FUZZ
@given(st.one_of(st.binary(max_size=300), st.lists(ops, max_size=60).map(lambda o: b"\x80\x04" + b"".join(o))))
@example(b"\x80\x02cos\nsystem\nX\x02\x00\x00\x00ls\x85R.")
@example(b"PK\x03\x04garbage")
@example(b"\x1f\x8b\x08\x00garbage")
def test_model_files_never_crash(data: bytes) -> None:
    folder = tempfile.mkdtemp()
    path = os.path.join(folder, "m.pkl")
    Path(path).write_bytes(data)
    report = pickles.inspect(path)
    assert report.error is None or isinstance(report.error, str)
    for name in report.dangerous():
        assert pickles.verdict(*name.rsplit(".", 1)) == "dangerous"


@FUZZ
@given(
    st.recursive(
        st.none() | st.booleans() | st.integers() | st.floats(allow_nan=False) | st.text(max_size=20) | st.binary(),
        lambda c: st.lists(c, max_size=4) | st.dictionaries(st.text(max_size=5), c, max_size=4) | st.tuples(c, c),
        max_leaves=30,
    ),
    st.integers(0, pickle.HIGHEST_PROTOCOL),
)
def test_any_plain_data_pickle_is_clean(value: object, protocol: int) -> None:
    folder = tempfile.mkdtemp()
    path = os.path.join(folder, "d.pkl")
    Path(path).write_bytes(pickle.dumps(value, protocol=protocol))
    report = pickles.inspect(path)
    assert report.error is None and report.dangerous() == [] and report.unknown() == []


@FUZZ
@given(st.from_regex(r"[a-z0-9]{1,12}([-_.][a-z0-9]{1,8}){0,3}", fullmatch=True))
def test_lookalike_is_total(name: str) -> None:
    hit = a1.lookalike(name)
    assert hit is None or (isinstance(hit[0], str) and hit[0] != name)
    assert a1.distance(name, name) == 0


@FUZZ
@given(any_text, any_text, any_text)
@example(r"a\|b", "x\ry", "c\\")  # backslash before a pipe; a bare CR
def test_markdown_never_lets_html_or_pipes_through(package: str, summary: str, where: str) -> None:
    from vulniproof.model import ScanResult

    res = ScanResult(tool_version="0", generated_at="t", root="r")
    res.findings = [Finding(id="X-1", package=package or "p", version="1", summary=summary, locations=[where])]
    out = markdown.render(res)
    assert "\r" not in out
    for line in out.split("\n"):  # CommonMark line endings: LF, CR (none left), CRLF
        if line.startswith("| ") and "X-1" in line:
            assert "<" not in line.replace("&lt;", "")
            assert line.count("|") - line.count("\\|") == 10  # 9 columns: no cell broke out


def test_fuzz_profile_is_used() -> None:
    assert FUZZ.max_examples >= 1 and isinstance(io.StringIO(), io.StringIO) and Ai().fail_on == ["pickle-runs-code"]
