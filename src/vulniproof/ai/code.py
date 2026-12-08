"""Python code (files and notebook cells), parsed with `ast` only: never imported or run.

A3: pickle.load / joblib.load / pandas.read_pickle / numpy.load(allow_pickle=True) (warning), torch.load
    with weights_only=False (warning) or without it (note: safe only on torch >= 2.6), trust_remote_code=True.
A4: Hugging Face loads without a pinned commit (from_pretrained, pipeline, snapshot_download, hf_hub_download,
    load_dataset, SentenceTransformer). Pinned = revision is a 40-hex commit. Names held in variables are not
    reported (they cannot be resolved without running the code).
A6: services started open: Gradio launch(share=True), Jupyter token / password set to empty, servers bound to
    0.0.0.0 (a note: normal inside a container). Values are never put in a message.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator

from vulniproof.model import Issue

_HEX40 = re.compile(r"[0-9a-f]{40}")
_LOCAL = re.compile(r"^(?:\.{1,2}[\\/]|[\\/~]|[A-Za-z]:[\\/])")
PICKLE_LOADS = {
    "pickle.load", "pickle.loads", "_pickle.load", "_pickle.loads", "cPickle.load", "cPickle.loads", "dill.load",
    "dill.loads", "cloudpickle.load", "cloudpickle.loads", "joblib.load", "pandas.read_pickle",
    "sklearn.externals.joblib.load",
}  # fmt: skip
HF_LOADERS = {
    "transformers.pipeline": ("model", 1),
    "huggingface_hub.snapshot_download": ("repo_id", 0),
    "huggingface_hub.hf_hub_download": ("repo_id", 0),
    "datasets.load_dataset": ("path", 0),
    "sentence_transformers.SentenceTransformer": ("model_name_or_path", 0),
}
DATASET_BUILDERS = {"csv", "json", "parquet", "text", "imagefolder", "audiofolder", "videofolder", "arrow", "pandas",
                    "webdataset", "sql", "generator", "xml"}  # fmt: skip
# A file is parsed only if it mentions one of these: most code in a large tree never does, and parsing is slow.
TRIGGERS = re.compile(
    r"pickle|Pickle|joblib|dill|torch|allow_pickle|trust_remote_code|from_pretrained|pipeline|snapshot_download|"
    r"hf_hub_download|load_dataset|SentenceTransformer|launch|\.token|\.password"
)
JUPYTER_SECRETS = re.compile(
    r"(?:ServerApp|NotebookApp|IdentityProvider|PasswordIdentityProvider)\.(?:token|password)$"
)


def _const(node: ast.AST | None) -> object:
    return node.value if isinstance(node, ast.Constant) else ...


def _kw(call: ast.Call, name: str) -> ast.AST | None:
    return next((k.value for k in call.keywords if k.arg == name), None)


def _aliases(nodes: list[ast.AST]) -> dict[str, str]:
    """Local name -> imported dotted name."""
    names: dict[str, str] = {}
    for node in nodes:
        if isinstance(node, ast.Import):
            for a in node.names:
                names[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for a in node.names:
                names[a.asname or a.name] = f"{node.module}.{a.name}"
    return names


def _dotted(node: ast.AST, aliases: dict[str, str]) -> str | None:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return None
    parts.append(aliases.get(node.id, node.id))
    return ".".join(reversed(parts))


def _canonical(name: str) -> str:
    """transformers.pipelines.pipeline -> transformers.pipeline; huggingface_hub.file_download.x -> ..."""
    for full in (*HF_LOADERS, "torch.load", "numpy.load"):
        mod, _, fn = full.rpartition(".")
        if name == full or (name.startswith(mod + ".") and name.endswith("." + fn)):
            return full
    return name


def check(source: str, where: str, cell: int | None = None) -> Iterator[Issue]:
    if not TRIGGERS.search(source):
        return
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return  # not Python, or nested deeper than the parser allows: nothing to report
    # one iterative pass (ast.walk): deeply nested code cannot exhaust the stack
    nodes: list[ast.AST] = [
        n for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom, ast.Assign, ast.Call))
    ]
    aliases = _aliases(nodes)
    in_cell = f" (cell {cell})" if cell else ""

    def issue(check: str, code: str, subject: str, line: int, message: str, suggestion: str | None = None,
              level: str = "warning") -> Issue:  # fmt: skip
        loc = where if cell else f"{where}:{line}"
        return Issue(check=check, code=code, level=level, package=subject, locations=[loc],
                     message=message + in_cell, suggestion=suggestion)  # fmt: skip

    for node in nodes:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                name = _dotted(target, {})
                if name and JUPYTER_SECRETS.search(name) and _const(node.value) == "":
                    yield issue("A6", "open-service", name.split(".", 1)[-1], node.lineno,
                                "Jupyter is configured with an empty token or password: anyone who reaches it can "
                                "run code", "set a token or password, or keep the server on localhost")  # fmt: skip
        if not isinstance(node, ast.Call):
            continue
        raw = _dotted(node.func, aliases) or ""
        name = _canonical(raw)
        line = node.lineno
        if _const(_kw(node, "trust_remote_code")) is True:
            yield issue("A3", "trust-remote-code", raw or "call", line,
                        "trust_remote_code=True runs Python code downloaded with the model",
                        "use a model that needs no remote code, or pin its revision and review the code")  # fmt: skip
        if name in PICKLE_LOADS or (name == "numpy.load" and _const(_kw(node, "allow_pickle")) is True):
            yield issue("A3", "pickle-load", name, line, f"{name} reads pickle data, which can run code when loaded",
                        "load only files you created; prefer safetensors or another data-only format")  # fmt: skip
        if name == "torch.load":
            weights = _kw(node, "weights_only")
            if weights is None:
                yield issue("A3", "load-default", name, line,
                            "torch.load without weights_only: safe only on torch 2.6 or later (default True)",
                            "pass weights_only=True", level="note")  # fmt: skip
            elif _const(weights) is False:
                yield issue("A3", "unsafe-load", name, line,
                            "torch.load(weights_only=False) unpickles the file, which can run code",
                            "use weights_only=True, or safetensors")  # fmt: skip
        if isinstance(node.func, ast.Attribute) and node.func.attr == "launch":
            if _const(_kw(node, "share")) is True:
                yield issue("A6", "open-service", raw or "launch", line,
                            "launch(share=True) publishes the app on a public share link",
                            "remove share=True, or add authentication")  # fmt: skip
            if _const(_kw(node, "server_name")) == "0.0.0.0":  # noqa: S104 - looking for it, not binding
                yield issue("A6", "open-service", raw or "launch", line,
                            "the app listens on every network interface", "use 127.0.0.1 unless it runs in a "
                            "container behind a proxy", level="note")  # fmt: skip
        hf = None
        if isinstance(node.func, ast.Attribute) and node.func.attr == "from_pretrained":
            hf = ("pretrained_model_name_or_path", 0)
        elif name in HF_LOADERS:
            hf = HF_LOADERS[name]
        if hf is None:
            continue
        kw, pos = hf
        model_node = _kw(node, kw) or (node.args[pos] if len(node.args) > pos else None)
        model = _const(model_node)
        if model_node is not None and not isinstance(model, str):
            continue  # a variable or expression: cannot be resolved statically
        if isinstance(model, str) and (
            _LOCAL.match(model) or (name == "datasets.load_dataset" and model in DATASET_BUILDERS)
        ):
            continue
        revision = _kw(node, "revision")
        rev = _const(revision)
        if revision is not None and not isinstance(rev, str):
            continue
        if isinstance(rev, str) and _HEX40.fullmatch(rev):
            continue
        subject = model if isinstance(model, str) else f"{name} default model"
        why = (
            "no model given: the task's default model is downloaded, whatever it is today"
            if model is None
            else "loaded without revision="
            if rev is ...
            else f"revision '{rev}' is a branch or tag, which can be moved"
        )
        yield issue("A4", "unpinned-model", subject, line, why,
                    "pin revision='<40-character commit hash>' from the model page")  # fmt: skip
