"""The generated dependency matrix (BRD BR-10..BR-16). Step 1: the inventory (BR-15)."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

import pytest

from vulniproof import matrix
from vulniproof.model import Advice, AlsoMove, Component, MatrixGroup, MatrixInfo, ScanResult, TargetInfo, Unchecked
from vulniproof.scan import collect


def scan(targets: dict[str, str], comps: list[Component], unchecked: Sequence[Unchecked] = ()) -> ScanResult:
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


CIP_LIKE = {
    ".venv": "venv",
    ".venv-hybrid": "venv",
    "requirements.txt": "requirements",
    "hybrid/requirements.txt": "requirements",
}
CIP_PAIRS = {".venv": ["requirements.txt"], ".venv-hybrid": ["hybrid/requirements.txt"]}


def test_a_paired_environment_is_checked_against_its_own_files_only() -> None:
    """BR-15 with settings.toml [environments]: declared for one environment does not count for another."""
    r = scan(
        CIP_LIKE,
        [
            Component(name="httpx", version="0.28.1", location=".venv"),
            Component(name="httpx", version="0.28.1", location=".venv-hybrid"),
            Component(name="httpx", version="0.28.1", location="hybrid/requirements.txt", line=4),
        ],
    )
    project_wide = by_name(matrix.inventory(r))["httpx"]
    assert project_wide.status == matrix.DECLARED_AND_INSTALLED  # no pairing: any file counts
    paired = by_name(matrix.inventory(r, CIP_PAIRS))["httpx"]
    assert paired.status == matrix.INSTALLED_NOT_DECLARED
    assert [(i.environment, i.declared_here) for i in paired.installed] == [(".venv", False), (".venv-hybrid", True)]


def test_a_paired_file_names_the_environment_that_lacks_the_package() -> None:
    r = scan(
        CIP_LIKE,
        [
            Component(name="boto3", version="1.40.0", location=".venv"),
            Component(name="boto3", version="1.40.0", location="requirements.txt", line=2),
            Component(name="boto3", version="1.40.0", location="hybrid/requirements.txt", line=7),
        ],
    )
    row = by_name(matrix.inventory(r, CIP_PAIRS))["boto3"]
    assert row.status == matrix.DECLARED_NOT_INSTALLED
    assert {d.file: d.not_installed_in for d in row.declared} == {
        "hybrid/requirements.txt": [".venv-hybrid"],
        "requirements.txt": [],
    }


def test_a_pin_is_compared_with_its_own_environment_when_paired() -> None:
    r = scan(
        CIP_LIKE,
        [
            Component(name="pydantic", version="2.12.0", location=".venv"),
            Component(name="pydantic", version="2.11.7", location=".venv-hybrid"),
            Component(name="pydantic", version="2.11.7", location="requirements.txt", line=3),
            Component(name="pydantic", version="2.12.0", location="hybrid/requirements.txt", line=9),
        ],
    )
    assert by_name(matrix.inventory(r))["pydantic"].version_differs is False  # each pin runs somewhere
    assert by_name(matrix.inventory(r, CIP_PAIRS))["pydantic"].version_differs is True  # but crossed over


def test_an_unnamed_environment_still_counts_every_file() -> None:
    r = scan(
        CIP_LIKE,
        [
            Component(name="rich", version="14.0.0", location=".venv"),
            Component(name="rich", version="14.0.0", location="hybrid/requirements.txt", line=1),
        ],
    )
    row = by_name(matrix.inventory(r, {".venv-hybrid": ["hybrid/requirements.txt"]}))["rich"]
    assert row.installed[0].declared_here is True
    assert row.status == matrix.DECLARED_NOT_INSTALLED  # hybrid's own file says rich, .venv-hybrid lacks it


# ---------------------------------------------------------------- ties and groups (BR-10)


@pytest.mark.parametrize(
    ("spec", "is_tight"),
    [
        ("==2.5.1", True),
        ("~=4.4.0", True),
        ("==2.5.*", True),
        ("===1.0", True),
        ("~=3.0", False),
        ("==2.*", False),
        (">=0.21,<0.22", True),
        (">=4.41.0,<4.42", True),
        (">=2.0,<3", False),
        (">=1.26", False),
        ("<0.22", False),
        ("", False),
    ],
)
def test_tight_is_an_exact_pin_or_one_release_series(spec: str, is_tight: bool) -> None:
    assert matrix.tight(spec) is is_tight


def env_scan(graph: dict[str, dict[str, tuple[str, list[str]]]]) -> ScanResult:
    r = scan({env: "venv" for env in graph}, [
        Component(name=n, version=v, location=env) for env, pkgs in graph.items() for n, (v, _) in pkgs.items()
    ])  # fmt: skip
    r._graph.update(
        {env: {n: {"version": v, "requires": req} for n, (v, req) in pkgs.items()} for env, pkgs in graph.items()}
    )
    return r


TORCH = {
    "torch": ("2.5.1", ["triton==3.1.0", "filelock", "sympy>=1.13; python_version >= '3.9'"]),
    "triton": ("3.1.0", []),
    "torchvision": ("0.20.1", ["torch==2.5.1", "numpy"]),
    "filelock": ("3.16.1", []),
    "sympy": ("1.13.1", []),
    "numpy": ("2.1.3", []),
    "transformers": ("4.46.3", ["tokenizers<0.21,>=0.20", "numpy>=1.17"]),
    "tokenizers": ("0.21.0", []),
    "pip": ("24.3", []),
    "setuptools": ("75.0", ["pip==24.3"]),
}


def test_ties_come_from_the_environments_metadata_with_whether_they_hold() -> None:
    m = matrix.build(env_scan({".venv": TORCH}))
    ties = {(t.package, t.requires): t for t in m.ties}
    assert ties[("torchvision", "torch")].limit == "==2.5.1" and ties[("torchvision", "torch")].holds is True
    assert ties[("torch", "filelock")].limit == "any version" and ties[("torch", "filelock")].tight is False
    broken = ties[("transformers", "tokenizers")]  # installed 0.21.0, transformers needs <0.21
    assert broken.holds is False and broken.tight is True and broken.source == "installed"
    assert all(t.where == ".venv" for t in m.ties)


def test_tight_ties_form_move_together_groups_and_tooling_never_does() -> None:
    m = matrix.build(env_scan({".venv": TORCH}))
    sets = {tuple(g.packages) for g in m.groups}
    assert ("torch", "torchvision", "triton") in sets
    assert ("tokenizers", "transformers") in sets
    assert not any("numpy" in g.packages or "pip" in g.packages for g in m.groups)  # loose ties and tooling
    torch = next(g for g in m.groups if "torch" in g.packages)
    assert torch.name == "tied-torch" and torch.places == [".venv"]
    assert "torchvision requires torch ==2.5.1" in torch.reasons


def test_the_same_group_in_two_environments_is_one_group_with_both_places() -> None:
    m = matrix.build(env_scan({".venv": TORCH, ".venv-hybrid": TORCH}))
    torch = [g for g in m.groups if "torch" in g.packages]
    assert len(torch) == 1 and torch[0].places == [".venv", ".venv-hybrid"]


def test_advise_also_move_and_team_groups_are_in_the_matrix() -> None:
    r = env_scan({".venv": TORCH})
    also = [AlsoMove(package="filelock", version="3.16.1", to="3.17.0", reason="r")]
    r.advice = [Advice(location=".venv", package="numpy", version="2.1.3", status="RECOMMENDED", recommended="2.2.0",
                       also_move=also)]  # fmt: skip
    r.matrix = MatrixInfo(path="vulniproof/matrix.toml", sha256="x", ready=True,
                          groups={"cuda-stack": MatrixGroup(packages=["torch", "nvidia-cudnn-cu12"])})  # fmt: skip
    groups = {g.name: g for g in matrix.build(r).groups}
    assert groups["tied-filelock"].packages == ["filelock", "numpy"]
    assert groups["tied-filelock"].reasons == ["advise: numpy 2.2.0 moves filelock to 3.17.0"]
    assert groups["cuda-stack"].places == [] and groups["cuda-stack"].reasons == ["team rule (vulniproof/matrix.toml)"]


def test_requirement_only_packages_get_their_ties_from_pypi() -> None:
    """D4: no environment scanned (Mind2Web): ties of declared packages come from PyPI, marked so."""
    r = scan(
        {"requirements.txt": "requirements"},
        [
            Component(name="accelerate", version="0.20.3", location="requirements.txt", line=1),
            Component(name="torch", version="2.0.1", location="requirements.txt", line=2),
            Component(name="transformers", version="4.30.2", location="requirements.txt", line=3, pinned=False),
        ],
    )
    asked: list[tuple[str, str]] = []

    def lookup(name: str, version: str) -> list[str] | None:
        asked.append((name, version))
        return {
            "accelerate": ["torch>=1.6.0", "numpy>=1.17", "pytest; extra == 'test'"],
            "torch": ["filelock"],
        }.get(name)

    m = matrix.build(r, lookup=lookup)
    assert sorted(asked) == [("accelerate", "0.20.3"), ("torch", "2.0.1"), ("transformers", "4.30.2")]
    assert [(t.package, t.requires, t.limit, t.where, t.source, t.holds) for t in m.ties] == [
        ("accelerate", "torch", ">=1.6.0", "requirements.txt", "pypi", True)
    ]
    assert m.lookups_failed == ["PyPI transformers 4.30.2"]
    assert matrix.build(r).ties == []  # offline: none, nothing asked


def test_ties_from_a_real_scan_of_installed_metadata(tmp_path: Path) -> None:
    sp = tmp_path / ".venv" / "Lib" / "site-packages"
    sp.mkdir(parents=True)
    (tmp_path / ".venv" / "pyvenv.cfg").write_text("home = x\nversion = 3.12.6\n", encoding="utf-8")
    for name, version, requires in (("torchvision", "0.20.1", ["torch==2.5.1"]), ("torch", "2.5.1", [])):
        d = sp / f"{name}-{version}.dist-info"
        d.mkdir()
        head = f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n"
        (d / "METADATA").write_text(head + "".join(f"Requires-Dist: {x}\n" for x in requires), encoding="utf-8")
    m = matrix.build(collect([str(tmp_path)]))
    assert [(t.package, t.requires, t.holds) for t in m.ties] == [("torchvision", "torch", True)]
    assert [g.packages for g in m.groups] == [["torch", "torchvision"]]


def test_a_local_version_label_is_not_a_different_version() -> None:
    """CIP: torch 2.6.0+cpu installed, torch==2.6.0 pinned: pip accepts it, so the matrix does too."""
    r = scan(
        {".venv": "venv", "requirements-ai.txt": "requirements"},
        [
            Component(name="torch", version="2.6.0+cpu", location=".venv"),
            Component(name="torch", version="2.6.0", location="requirements-ai.txt", line=4),
            Component(name="pyyaml", version="6.0.3", location=".venv"),
            Component(name="pyyaml", version="6.0.2", location="requirements-ai.txt", line=5),
        ],
    )
    rows = by_name(matrix.inventory(r))
    assert rows["torch"].version_differs is False and rows["pyyaml"].version_differs is True


def test_an_undeclared_package_is_pulled_in_or_on_its_own() -> None:
    """Owner 2026-12-13: split 'installed, not declared' into pulled in by a declared package (directly or through
    others) and installed on its own (nothing declared needs it: an outside install, BR-12)."""
    r = env_scan(
        {
            ".venv": {
                "fastapi": ("0.115.0", ["starlette<0.39,>=0.37"]),
                "starlette": ("0.38.6", ["anyio>=3.4"]),
                "anyio": ("4.6.0", []),
                "ipython": ("8.29.0", []),
            }
        }
    )
    r.targets.append(TargetInfo(kind="requirements", path="requirements.txt"))
    r.components.append(Component(name="fastapi", version="0.115.0", location="requirements.txt", line=1))
    rows = by_name(matrix.inventory(r))
    assert rows["fastapi"].status == matrix.DECLARED_AND_INSTALLED
    assert rows["starlette"].status == matrix.INSTALLED_PULLED_IN
    assert rows["anyio"].installed[0].pulled_in_by == ["fastapi"]  # through starlette
    assert rows["ipython"].status == matrix.INSTALLED_NOT_DECLARED and rows["ipython"].installed[0].pulled_in_by == []


def test_pulled_in_counts_only_what_is_declared_for_that_environment() -> None:
    pkgs = {"fastapi": ("0.115.0", ["starlette>=0.37"]), "starlette": ("0.38.6", [])}
    r = env_scan({".venv": pkgs, ".venv-hybrid": pkgs})
    r.targets.append(TargetInfo(kind="requirements", path="hybrid/requirements.txt"))
    r.components.append(Component(name="fastapi", version="0.115.0", location="hybrid/requirements.txt", line=1))
    row = by_name(matrix.inventory(r, {".venv": [], ".venv-hybrid": ["hybrid/requirements.txt"]}))["starlette"]
    assert [(i.environment, i.pulled_in_by) for i in row.installed] == [(".venv", []), (".venv-hybrid", ["fastapi"])]
    assert row.status == matrix.INSTALLED_NOT_DECLARED  # in .venv nothing declared needs it


def test_a_package_pulled_in_through_an_extra_is_pulled_in() -> None:
    """CIP: jupyter-events needs jsonschema[format-nongpl]; that extra needs webcolors. An extra nobody asks for
    pulls in nothing."""
    r = env_scan(
        {
            ".venv": {
                "jupyter-events": ("0.12.0", ["jsonschema[format-nongpl]>=4.18.0"]),
                "jsonschema": (
                    "4.25.1",
                    ["attrs>=22.2.0", "webcolors>=24.6.0; extra == 'format-nongpl'", "rfc3987; extra == 'format'"],
                ),
                "attrs": ("25.4.0", []),
                "webcolors": ("25.10.0", []),
                "rfc3987": ("1.3.8", []),
            }
        }
    )
    r.targets.append(TargetInfo(kind="requirements", path="requirements.txt"))
    r.components.append(Component(name="jupyter-events", version="0.12.0", location="requirements.txt", line=1))
    rows = by_name(matrix.inventory(r))
    assert rows["webcolors"].installed[0].pulled_in_by == ["jupyter-events"]
    assert rows["attrs"].status == matrix.INSTALLED_PULLED_IN
    assert rows["rfc3987"].status == matrix.INSTALLED_NOT_DECLARED
