"""A3-A6 on the files of a scanned folder; no network, nothing imported, loaded or run.

A3: model files (pickle, PyTorch, joblib) are read opcode by opcode to list what they import; Python code and
    notebook cells are checked for unsafe loading (see ai/code.py).
A4: Hugging Face model loads without a pinned commit (ai/code.py).
A6: .env files committed or not ignored by git, example env files holding values, risky settings by key name,
    services started open. Values from .env files are never put in a message: only key names and fixed text.
Git is asked read-only (ls-files, check-ignore) with core.fsmonitor off, so a repository's config cannot make
it run a program."""

from __future__ import annotations

import fnmatch
import os
import re
import shutil
import subprocess
from collections.abc import Iterable

from vulniproof.ai import code, files, pickles
from vulniproof.config import Ai
from vulniproof.model import Issue, ScanResult
from vulniproof.targets import TargetError, read_text
from vulniproof.targets.notebook import cells, python_source

EXAMPLE_ENV = re.compile(r"(?:^|[._-])(?:example|sample|template|dist|defaults?)(?:$|[._-])", re.IGNORECASE)
SECRET_KEY = re.compile(
    r"(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|PWD|CREDENTIALS?|PRIVATE|AUTH(?!OR)|DSN|CONN(?:ECTION)?_?STRING|"
    r"DATABASE_URL|_URI$|_URL$)",
    re.IGNORECASE,
)
PLACEHOLDER = re.compile(
    r"^(?:|<[^>]*>|\$\{[^}]*\}|\$[A-Z_]+|\.{3}|x{3,}|\*{3,}|-+|changeme|change[_-]?me|replace[_-]?me|todo|tbd|none|null|"
    r"false|true|example\S*|sample\S*|dummy\S*|placeholder\S*|your[_\-\s]\S*|my[_-]\S*|insert\S*|fill[_-]?in\S*|"
    r"sk-\.\.\.|sk-x+|secret|password|token|test|\d+|https?://(?:localhost|127\.0\.0\.1)(?::\d+)?/?)$",
    re.IGNORECASE,
)
_URL_CRED = re.compile(r"://[^/:@\s]+:([^@\s]+)@")
_ENV_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.]*)\s*=\s*(.*)$")
TRUTHY = {"1", "true", "yes", "on"}
AMBIGUOUS = (".bin", ".pth", ".ckpt")  # also used for files that are not pickles: checked only with a pickle header
ANY_HOST = "0.0.0.0"  # noqa: S104 - looked for, never bound

# Service command lines (Dockerfile, compose, scripts). Fixed messages: no value is ever repeated.
SERVICE_RULES: list[tuple[re.Pattern[str], str, str, str, str]] = [
    (re.compile(r"jupyter.*--(?:ServerApp|NotebookApp|IdentityProvider)\.(?:token|password)\s*=\s*(?:''|\"\"|\s|$)"),
     "open-service", "warning", "Jupyter is started with an empty token or password: anyone who reaches it runs code",
     "set a token, or keep the server on localhost"),
    (re.compile(r"jupyter.*--ip[= ]['\"]?(?:0\.0\.0\.0|\*)"), "open-service", "note",
     "Jupyter listens on every network interface", "fine in a container behind a proxy; otherwise use 127.0.0.1"),
    (re.compile(r"mlflow\s+(?:server|ui)\b.*(?:--host|-h)[= ]['\"]?0\.0\.0\.0"), "open-service", "note",
     "MLflow listens on every network interface (it has no login by default)", "put it behind authentication"),
    (re.compile(r"ray\s+start\b.*--dashboard-host[= ]['\"]?0\.0\.0\.0"), "open-service", "warning",
     "the Ray dashboard is open on every network interface; it can submit jobs that run code",
     "keep --dashboard-host on 127.0.0.1"),
    (re.compile(r"--trust-remote-code\b"), "trust-remote-code", "warning",
     "a model server is started with --trust-remote-code: it runs Python code downloaded with the model",
     "drop the flag, or pin the model revision and review its code"),
    (re.compile(r"TORCH_FORCE_NO_WEIGHTS_ONLY_LOAD\s*[= ]\s*['\"]?(?:1|true|yes|on)\b", re.IGNORECASE), "unsafe-load",
     "warning", "TORCH_FORCE_NO_WEIGHTS_ONLY_LOAD turns off torch.load's safe default everywhere",
     "remove it and pass weights_only=False only where a file is trusted"),
]  # fmt: skip
# Settings in .env files, judged by key name; the value is read only to compare it, never reported.
ENV_RULES: dict[str, tuple[str, str, str, str]] = {
    "TRUST_REMOTE_CODE": ("trust-remote-code", "truthy", "warning", "runs Python code downloaded with a model"),
    "HF_TRUST_REMOTE_CODE": ("trust-remote-code", "truthy", "warning", "runs Python code downloaded with a model"),
    "TORCH_FORCE_NO_WEIGHTS_ONLY_LOAD": ("unsafe-load", "truthy", "warning", "turns off torch.load's safe default"),
    "GRADIO_SHARE": ("open-service", "truthy", "warning", "publishes the Gradio app on a public share link"),
    "JUPYTER_TOKEN": ("open-service", "empty", "warning", "an empty Jupyter token lets anyone who reaches it run code"),
    "GRADIO_SERVER_NAME": ("open-service", "any-host", "note", "the Gradio app listens on every network interface"),
}


def _issue(check: str, code_: str, level: str, subject: str, where: str, message: str, suggestion: str | None) -> Issue:
    return Issue(check=check, code=code_, level=level, package=subject, locations=[where], message=message,
                 suggestion=suggestion)  # fmt: skip


def _git(root: str, *args: str, stdin: str | None = None) -> subprocess.CompletedProcess[str] | None:
    exe = shutil.which("git")
    if exe is None:
        return None
    try:
        return subprocess.run(  # noqa: S603 - fixed argument list, no shell
            [exe, "-c", "core.fsmonitor=false", "-C", root, *args],
            input=stdin, capture_output=True, text=True, timeout=60, check=False,
        )  # fmt: skip
    except (OSError, subprocess.TimeoutExpired):
        return None


def git_state(root: str, rels: list[str]) -> tuple[set[str], set[str]] | None:
    """(tracked, ignored) among `rels`, or None when `root` is not in a git work tree or git is missing."""
    if not rels:
        return set(), set()
    probe = _git(root, "rev-parse", "--is-inside-work-tree")
    if probe is None or probe.returncode != 0 or probe.stdout.strip() != "true":
        return None
    listed = _git(root, "ls-files", "-z", "--", *rels)
    ignored = _git(root, "check-ignore", "-z", "--stdin", stdin="\0".join(rels) + "\0")
    if listed is None or listed.returncode != 0 or ignored is None or ignored.returncode not in (0, 1):
        return None
    return set(filter(None, listed.stdout.split("\0"))), set(filter(None, ignored.stdout.split("\0")))


def _env_pairs(text: str) -> Iterable[tuple[int, str, str]]:
    for no, raw in enumerate(text.splitlines(), 1):
        m = _ENV_LINE.match(raw)
        if not m:
            continue
        value = m.group(2).strip()
        if value[:1] in ("'", '"') and value[-1:] == value[:1] and len(value) > 1:
            value = value[1:-1]
        else:
            value = value.split(" #", 1)[0].strip()
        yield no, m.group(1), value


def _is_value(key: str, value: str) -> bool:
    """Does an example file hold what looks like a real secret value for this key?"""
    if not SECRET_KEY.search(key):
        return False
    m = _URL_CRED.search(value)
    if m:
        return not PLACEHOLDER.match(m.group(1))
    if "://" in value:
        return False  # a URL without a password in it
    return not PLACEHOLDER.match(value.strip())


def env_file(full: str, rel: str, git: tuple[set[str], set[str]] | None) -> list[Issue]:
    out: list[Issue] = []
    try:
        text = read_text(full)
    except (TargetError, OSError):
        return out
    name = os.path.basename(rel)
    if EXAMPLE_ENV.search(name):
        keys = sorted({k for _, k, v in _env_pairs(text) if _is_value(k, v)})
        if keys:
            out.append(_issue("A6", "example-has-values", "warning", rel, rel,
                              f"an example env file holds values for {', '.join(keys)}",
                              "use placeholders such as <your-key>; if a value is real, revoke it"))  # fmt: skip
        return out
    if git is not None:
        tracked, ignored = git
        if rel in tracked:
            out.append(_issue("A6", "env-tracked", "warning", rel, rel,
                              "the env file is committed to git: whatever it held is in the history",
                              "git rm --cached it, add it to .gitignore and revoke the secrets it held"))  # fmt: skip
        elif rel not in ignored:
            out.append(_issue("A6", "env-not-ignored", "warning", rel, rel,
                              "the env file is not ignored by git: one 'git add .' commits it",
                              "add it to .gitignore"))  # fmt: skip
    for no, key, value in _env_pairs(text):
        rule = ENV_RULES.get(key.upper())
        if rule is None:
            continue
        code_, test, level, why = rule
        hit = {"truthy": value.lower() in TRUTHY, "empty": value == "", "any-host": value == ANY_HOST}[test]
        if hit:
            out.append(_issue("A6", code_, level, key, f"{rel}:{no}", f"{key}: {why}", None))
    return out


def service_file(full: str, rel: str) -> list[Issue]:
    try:
        text = read_text(full)
    except (TargetError, OSError):
        return []
    out = []
    for no, line in enumerate(text.splitlines(), 1):
        for pattern, code_, level, message, suggestion in SERVICE_RULES:
            if pattern.search(line):
                out.append(_issue("A6", code_, level, os.path.basename(rel), f"{rel}:{no}", message, suggestion))
    return out


def model_file(full: str, rel: str) -> list[Issue]:
    if full.lower().endswith(AMBIGUOUS) and not pickles.is_pickle_like(full):
        return []  # e.g. a site-packages .pth path file, a tokenizer .bin, a TensorFlow .ckpt
    report = pickles.inspect(full)
    dangerous, unknown = report.dangerous(), report.unknown()
    out = []
    if dangerous:
        out.append(_issue("A3", "pickle-runs-code", "error", rel, rel,
                          f"loading this file runs code: its pickle imports {', '.join(dangerous[:8])}",
                          "do not load it; get the model from a trusted source as safetensors"))  # fmt: skip
    if unknown:
        out.append(_issue("A3", "pickle-unknown-import", "warning", rel, rel,
                          f"its pickle imports {', '.join(unknown[:8])}, not from a known model library",
                          "check where the file came from before loading it"))  # fmt: skip
    if report.error or report.skipped:
        why = report.skipped or f"could not be read to the end ({report.error})"
        out.append(_issue("A3", "pickle-not-checked", "warning", rel, rel, f"not checked: {why}",
                          "load it only if you trust where it came from"))  # fmt: skip
    if not out:
        out.append(_issue("A3", "pickle-format", "note", rel, rel,
                          "pickle format: nothing dangerous imported, but loading a pickle can run code",
                          "save weights as safetensors"))  # fmt: skip
    return out


def _allowed(issue: Issue, allow: list[str]) -> bool:
    paths = [loc.rsplit(":", 1)[0] if loc.rsplit(":", 1)[-1].isdigit() else loc for loc in issue.locations]
    return any(fnmatch.fnmatch(p, pat) for p in paths for pat in allow)


def run(result: ScanResult, paths: list[str], cfg: Ai, exclude: list[str] | None = None) -> None:
    found: list[Issue] = []
    for path in paths:
        if not os.path.exists(path):
            continue
        root = path if os.path.isdir(path) else os.path.dirname(os.path.abspath(path))
        items = list(files.walk(path, exclude))
        envs = [rel for kind, _, rel in items if kind == "env" and not EXAMPLE_ENV.search(os.path.basename(rel))]
        git = git_state(root, envs) if envs else None
        for kind, full, rel in items:
            if kind == "env":
                found += env_file(full, rel, git)
            elif kind == "service":
                found += service_file(full, rel)
            elif kind == "model":
                found += model_file(full, rel)
            elif kind == "python":
                try:
                    found += code.check(read_text(full), rel)
                except (TargetError, OSError):
                    continue
            elif kind == "notebook":
                try:
                    for n, source in cells(read_text(full)):
                        found += code.check(python_source(source), rel, cell=n)
                except (TargetError, OSError):
                    continue  # the notebook target already reports an unreadable notebook
    if cfg.model_pinning == "off":
        found = [i for i in found if i.code != "unpinned-model"]
    result.issues += found
    if cfg.allow_files:
        result.issues = [i for i in result.issues if i.check == "A1" or not _allowed(i, cfg.allow_files)]
