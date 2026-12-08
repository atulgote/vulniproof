"""Command line (design note §6.4). Exit codes: 0 nothing breaks the policy, 1 findings break it,
2 tool or usage error (nothing was decided)."""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Sequence

from vulniproof import __version__
from vulniproof.config import ConfigError
from vulniproof.config import load as load_config
from vulniproof.http import HttpClient
from vulniproof.model import ScanResult, Severity
from vulniproof.output import jsonout, markdown, sarif
from vulniproof.scan import collect, collect_specs, evaluate

EXIT_OK, EXIT_POLICY, EXIT_ERROR = 0, 1, 2
FAIL_ON = ["none", "malicious", "kev", "critical", "high", "medium", "low", "any"]
RENDER = {"markdown": markdown.render, "json": jsonout.render, "sarif": sarif.render}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vulniproof",
        description="Find, prove, fix and roll back vulnerable dependencies in Python AI/ML projects.",
    )
    parser.add_argument("--version", action="version", version=f"vulniproof {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    def common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--format", choices=sorted(RENDER), default="markdown", help="report format (default: markdown)")
        p.add_argument("--output", "-o", metavar="FILE", help="write the report to FILE instead of the terminal")
        p.add_argument(
            "--fail-on",
            choices=FAIL_ON,
            default=None,
            help="exit 1 when a finding is at least this bad (default: [tool.vulniproof] fail_on, else none). "
            "'malicious' and 'kev' fail only on those; a severity also fails on every malicious or KEV finding",
        )
        p.add_argument("--no-enrich", action="store_true", help="skip CISA KEV and FIRST EPSS")
        p.add_argument("--exclude", action="append", default=[], metavar="PATH", help="skip PATH (repeatable)")

    scan = sub.add_parser("scan", help="scan a project folder, a requirement / lock file or a virtual environment")
    scan.add_argument("paths", nargs="*", default=["."], metavar="PATH")
    common(scan)
    check = sub.add_parser(
        "check", help="check requirement files or 'name==version' strings before anything is installed"
    )
    check.add_argument("items", nargs="+", metavar="FILE_OR_SPEC")
    common(check)
    return parser


def breaks_policy(result: ScanResult, fail_on: str) -> bool:
    if fail_on == "none":
        return False
    if any(f.malicious for f in result.findings):
        return True
    if fail_on == "malicious":
        return False
    if any(f.kev for f in result.findings):
        return True
    if fail_on == "kev":
        return False
    if fail_on == "any":
        return bool(result.findings)
    floor = Severity(fail_on.upper()).rank
    return any(f.severity.rank >= floor for f in result.findings)


def _is_spec(item: str) -> bool:
    return any(op in item for op in ("==", ">=", "<=", "~=", "!=", "===")) or ("@" in item and "://" in item)


def main(argv: Sequence[str] | None = None, http: HttpClient | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):  # advisory text can hold characters a cp1252 console cannot show
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return EXIT_OK
    try:
        cfg, _ = load_config(args.paths[0] if args.command == "scan" and os.path.isdir(args.paths[0]) else ".")
    except ConfigError as exc:
        print(f"vulniproof: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    fail_on = args.fail_on or cfg.fail_on
    if args.command == "scan":
        result = collect(list(args.paths), [*cfg.exclude, *args.exclude])
    else:
        files = [i for i in args.items if not _is_spec(i)]
        specs = [i for i in args.items if _is_spec(i)]
        result = collect(files) if files else collect_specs([])
        if files and specs:
            extra = collect_specs(specs)
            result.components += extra.components
            result.unchecked += extra.unchecked
            result.targets += extra.targets
        elif specs:
            result = collect_specs(specs)
        result.root = " ".join(args.items)
    if result.components:
        evaluate(result, http or HttpClient(), enrich=cfg.enrich and not args.no_enrich)
    text = RENDER[args.format](result)
    if args.output:
        with open(args.output, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
    else:
        sys.stdout.write(text)
    for err in result.errors:
        print(f"vulniproof: error: {err}", file=sys.stderr)
    for src in result.sources:
        if src.status == "failed":
            print(f"vulniproof: warning: source {src.name} failed: {src.detail}", file=sys.stderr)
    if result.errors:
        return EXIT_ERROR
    return EXIT_POLICY if breaks_policy(result, fail_on) else EXIT_OK
