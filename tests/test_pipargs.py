"""What pip says when a set does not resolve: the packages that clash, not lines of a temporary file."""

from __future__ import annotations

from vulniproof import pipargs

# pip 26.3, --dry-run of torch==2.13.0 + torchvision==0.15.2 (2026-12-15), shortened
REAL = """Collecting torch==2.13.0 (from -r C:\\Temp\\set.txt (line 1))
  Using cached torch-2.13.0-cp311-cp311-win_amd64.whl.metadata (39 kB)
INFO: pip is looking at multiple versions of torchvision to determine which version is compatible with other requirements.

The conflict is caused by:
    The user requested torch==2.13.0
    torchvision 0.15.2 depends on torch==2.0.1

Additionally, some packages in these conflicts have no matching distributions available for your environment:
    torch

To fix this you could try to:
1. loosen the range of package versions you've specified
ERROR: Cannot install -r C:\\Temp\\set.txt (line 2) and torch==2.13.0 because these package versions have conflicts.
ERROR: ResolutionImpossible: for help visit https://pip.pypa.io/
"""  # noqa: E501


def test_the_clash_is_named_from_pips_own_words() -> None:
    want = "conflict: the set asks for torch==2.13.0 | torchvision 0.15.2 depends on torch==2.0.1"
    assert pipargs.conflict(REAL) == want == pipargs.conflict(REAL.replace("\n", "\r\n"))
    assert pipargs.conflict("ERROR: No matching distribution found for x") == ""


def test_a_long_list_of_causes_is_cut_and_counted_and_a_cause_is_named_once() -> None:
    out = "The conflict is caused by:\n" + "".join(f"    app{n} 1 depends on lib<{n}\n" for n in (0, 0, *range(1, 9)))
    said = pipargs.conflict(out)
    assert said.count("app0 ") == 1 and said.endswith("app5 1 depends on lib<5 | and 3 more")


def test_of_many_causes_only_those_that_contradict_a_pin_are_named() -> None:
    """CIP, 2026-12-15: 128 causes for one clash."""
    fine = "".join(f"    app{n} 1 depends on aiohttp<4 and >=3.{n}\n" for n in range(10))
    extra = '    fsspec[http] 2026.6.0 depends on aiohttp!=4.0.0a0; extra == "http"\n'
    out = (
        f"The conflict is caused by:\n    The user requested aiohttp==3.14.3\n    The user requested yarl==1.0\n{fine}"
        f"{extra}    instructor 1.18.0 depends on aiohttp<4.0.0 and >=3.14.5\n    app 1 depends on not a name\n"
    )
    assert pipargs.conflict(out) == (
        "conflict: the set asks for aiohttp==3.14.3 | instructor 1.18.0 depends on aiohttp<4.0.0 and >=3.14.5"
    )


def test_progress_lines_are_not_reasons() -> None:
    kept = pipargs.without_progress(REAL)
    assert not [ln for ln in kept if "Collecting" in ln or "Using cached" in ln or ln.startswith("INFO")]
    assert any(ln.startswith("ERROR: Cannot install") for ln in kept)
