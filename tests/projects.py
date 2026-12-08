"""The sample project of the tests, written into a temporary folder when a test needs it.

It is deliberately vulnerable (the must-find set). It is not kept as files in the repository, so dependency
tools (Dependabot, the dependency graph, other scanners) never mistake it for the project's own manifests.
"""

from __future__ import annotations

from pathlib import Path

SITE = "env1/Lib/site-packages"

APP: dict[str, str] = {
    "requirements.txt": (
        "-r requirements/dev.txt\n"
        "requests==2.19.0 \\\n"
        "    --hash=sha256:" + "0" * 64 + "\n"
        "jinja2==2.10  # template engine\n"
        "# a comment line\n"
        "numpy\n"
    ),
    "requirements/dev.txt": 'aioohttp==3.9.0 ; python_version >= "3.8"\n',
    "pyproject.toml": (
        "[project]\n"
        'name = "sample-app"\n'
        'version = "0.1.0"\n'
        'dependencies = ["flask>=2.0", "pydantic==2.14.4"]\n'
        "\n"
        "[project.optional-dependencies]\n"
        'ai = ["langflow==1.2.0"]\n'
        "\n"
        "[dependency-groups]\n"
        'test = ["packaging==26.4", {include-group = "other"}]\n'
        "\n"
        "[build-system]\n"
        'requires = ["hatchling"]\n'
    ),
    "uv.lock": (
        "version = 1\n\n"
        '[[package]]\nname = "sample-app"\nversion = "0.1.0"\nsource = { editable = "." }\n\n'
        '[[package]]\nname = "Jinja2"\nversion = "2.10"\nsource = { registry = "https://pypi.org/simple" }\n'
    ),
    "pylock.toml": (
        'lock-version = "1.0"\ncreated-by = "pip"\n\n'
        '[[packages]]\nname = "requests"\nversion = "2.19.0"\n\n'
        '[[packages]]\nname = "local-thing"\ndirectory = { path = "./local" }\n'
    ),
    "env1/pyvenv.cfg": "home = /usr/bin\nversion = 3.12.0\n",
    f"{SITE}/requests-2.19.0.dist-info/METADATA": "Metadata-Version: 2.1\nName: requests\nVersion: 2.19.0\n",
    f"{SITE}/packaging-26.4.dist-info/METADATA": "Metadata-Version: 2.4\nName: packaging\nVersion: 26.4\n",
    "node_modules/pkg/requirements.txt": "should-not-be-read==1.0\n",
}


def make_app(root: Path) -> Path:
    app = root / "app"
    for rel, text in APP.items():
        path = app / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    return app
