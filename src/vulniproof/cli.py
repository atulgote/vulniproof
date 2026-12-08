"""Command line entry point. Commands are added milestone by milestone (design note §6.4)."""

from __future__ import annotations

import argparse
from collections.abc import Sequence

from vulniproof import __version__


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vulniproof",
        description="Find, prove, fix and roll back vulnerable dependencies in Python AI/ML projects.",
    )
    parser.add_argument("--version", action="version", version=f"vulniproof {__version__}")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    parser.parse_args(argv)
    parser.print_help()
    return 0
