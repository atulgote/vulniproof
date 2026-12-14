"""The planted-bug list (plan R18) stays usable: every mutant's text occurs exactly once in its file. Before this
test a change to output/markdown.py (4a74e2c) made mutant 27 ambiguous and a full run stopped there unnoticed."""

from __future__ import annotations

from pathlib import Path

from mutants import MUTANTS

SRC = Path(__file__).parents[1] / "src" / "vulniproof"


def test_every_planted_bug_applies_exactly_once() -> None:
    wrong = [
        f"{n} {file}: {what} ({(SRC / file).read_text(encoding='utf-8').count(old)} matches)"
        for n, (file, old, _new, what) in enumerate(MUTANTS, 1)
        if (SRC / file).read_text(encoding="utf-8").count(old) != 1
    ]
    assert not wrong, "planted bugs whose text is not found exactly once:\n" + "\n".join(wrong)
