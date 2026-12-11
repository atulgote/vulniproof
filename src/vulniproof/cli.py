"""Command line (design note §6.4). Exit codes: 0 nothing breaks the policy, 1 findings break it,
2 tool or usage error (nothing was decided), 3 install refused: a package is reported malicious."""

from __future__ import annotations

import argparse
import datetime as dt
import os
import re
import sys
from collections.abc import Sequence

from vulniproof import __version__, advise, compat, deps, horizon, install
from vulniproof import decisions as records
from vulniproof import policy as policy_engine
from vulniproof.ai import a1, local
from vulniproof.config import DECISIONS_FILE, ConfigError
from vulniproof.config import load as load_config
from vulniproof.http import HttpClient
from vulniproof.output import cyclonedx, jsonout, markdown, sarif
from vulniproof.scan import collect, collect_specs, evaluate
from vulniproof.sources import nvd

EXIT_OK, EXIT_POLICY, EXIT_ERROR = 0, 1, 2
FAIL_ON = ["deadline", "none", "malicious", "kev", "critical", "high", "medium", "low", "any"]
RENDER = {"markdown": markdown.render, "json": jsonout.render, "sarif": sarif.render, "cyclonedx": cyclonedx.render}


def _report_arg(value: str) -> tuple[str, str]:
    fmt, sep, path = value.partition("=")
    fmt = fmt.strip().lower()
    if not sep or fmt not in RENDER or not path.strip():
        raise argparse.ArgumentTypeError(
            f"expected FORMAT=FILE with FORMAT one of {', '.join(sorted(RENDER))} (FILE '-' = the terminal), "
            f"got {value!r}"
        )
    return fmt, path.strip()


def _reports(args: argparse.Namespace, parser: argparse.ArgumentParser) -> list[tuple[str, str | None]]:
    """Every report this run writes: --format / --output (the default: Markdown to the terminal) plus each
    --report. All are rendered from the same result, so they can never disagree."""
    out: list[tuple[str, str | None]] = [(f, None if p == "-" else p) for f, p in args.report]
    if not out or args.format or args.output:
        out.insert(0, (args.format or "markdown", args.output))
    files = [os.path.normcase(os.path.abspath(p)) for _, p in out if p]
    if len(files) != len(set(files)):
        parser.error("two reports would write the same file")
    if sum(p is None for _, p in out) > 1:
        parser.error("only one report can go to the terminal")
    return out


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vulniproof",
        description="Find, prove, fix and roll back vulnerable dependencies in Python AI/ML projects.",
    )
    parser.add_argument("--version", action="version", version=f"vulniproof {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    def output(p: argparse.ArgumentParser) -> None:
        p.add_argument("--output", "-o", metavar="FILE", help="write the report to FILE instead of the terminal")
        p.add_argument("--exclude", action="append", default=[], metavar="PATH", help="skip PATH (repeatable)")

    def common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--format", choices=sorted(RENDER), default=None, help="report format (default: markdown)")
        output(p)
        p.add_argument(
            "--report",
            action="append",
            default=[],
            type=_report_arg,
            metavar="FORMAT=FILE",
            help="also write the same result as FORMAT to FILE, from this one run (repeatable; FILE '-' = the "
            f"terminal; FORMAT one of {', '.join(sorted(RENDER))}). With only --report options nothing else is printed",
        )
        p.add_argument(
            "--fail-on",
            choices=FAIL_ON,
            default=None,
            help="exit 1 when the policy breaks (default: [tool.vulniproof.policy] fail_on, else 'deadline': a "
            "finding past its deadline, a malicious package or an expired exception). A severity fails on "
            "findings at least that bad; every malicious or KEV finding fails too. 'none' never fails",
        )
        p.add_argument("--no-enrich", action="store_true", help="skip CISA KEV and FIRST EPSS")
        p.add_argument(
            "--nvd",
            action="store_true",
            help="ask NIST NVD for the severity of findings that have none (rate-limited: about 6.5 s per CVE, 0.7 s "
            "with your own NVD_API_KEY, which also turns this on). This product uses the NVD API but is not "
            "endorsed or certified by the NVD",
        )
        p.add_argument(
            "--matrix",
            metavar="FILE",
            default=None,
            help=f"the compatibility matrix: packages that move together, finalized / review_by dates (default: "
            f"{horizon.MATRIX_FILE} in the scanned folder, if there is one). Groups tie their findings into one fix "
            "step; an unfinished or overdue matrix is marked NOT READY in the report",
        )
        p.add_argument(
            "--horizon",
            action="store_true",
            help="look up the support horizon: each finding's release line on PyPI (CURRENT / WATCH / STALE) and the "
            "end of life of each scanned environment's Python (endoflife.date). Online; changes no result",
        )
        p.add_argument(
            "--no-ai",
            action="store_true",
            help="skip the AI checks: A1 package names (PyPI look-ups) and, on scan, A3-A6 on code, notebooks, model "
            "files, .env files and service scripts",
        )

    scan = sub.add_parser("scan", help="scan a project folder, a requirement / lock file or a virtual environment")
    scan.add_argument("paths", nargs="*", default=["."], metavar="PATH")
    common(scan)
    adv = sub.add_parser(
        "advise",
        help="scan, then recommend the version to move each vulnerable package to (online)",
        description="Scans like 'scan', then recommends for each vulnerable package the smallest safe step: the lowest "
        "version above the installed one that supports the project's Python, has a wheel for its platform, has no "
        "known advisory, stays in the matrix holds, and fits what needs it and what it needs (else it names what must "
        "move with it). The newest safe version is the alternative. pip's resolver then proves each place's whole "
        "set installs together (nothing is installed). Also: each newer supported Python checked against every "
        "package, the matrix resources (end of life, next version that fits the others' needs), and a draft matrix. "
        "It proves the versions are declared compatible and install together, not that the application behaves the "
        "same: run the project's tests on the new set.",
    )
    adv.add_argument("paths", nargs="*", default=["."], metavar="PATH")
    common(adv)
    adv.add_argument(
        "--python",
        metavar="X.Y[.Z]",
        default=None,
        help="the Python the project runs on (default: a virtual environment's pyvenv.cfg, else vulniproof's own)",
    )
    adv.add_argument(
        "--platform",
        default=None,
        metavar="NAME",
        help=f"the platform the project runs on, for the wheel rule and the proof: {', '.join(compat.NAMED)}, or an "
        "exact manylinux_2_N_<arch> tag (default: this machine)",
    )
    adv.add_argument(
        "--no-resolve", action="store_true", help="skip pip's proof that each place's set installs together"
    )
    adv.add_argument(
        "--write-matrix",
        metavar="FILE",
        default=None,
        help="write a draft compatibility matrix (the groups found + the matrix in force) to FILE, which must not "
        "exist yet; it is not finalized: check it, then set finalized and review_by",
    )
    check = sub.add_parser(
        "check", help="check requirement files or 'name==version' strings before anything is installed"
    )
    check.add_argument("items", nargs="+", metavar="FILE_OR_SPEC")
    common(check)
    sbom = sub.add_parser("sbom", help="write a CycloneDX 1.6 SBOM of what a scan finds (no network)")
    sbom.add_argument("paths", nargs="*", default=["."], metavar="PATH")
    output(sbom)
    inst = sub.add_parser(
        "install",
        help="pip install with a check first: shows findings, installs, records them; refuses malicious packages",
        description="Same arguments as 'pip install'. Resolves with pip (wheels only, nothing installed), checks "
        "every package, shows the findings, then installs exactly the checked versions. It never refuses a "
        "package for a vulnerability; it refuses a package reported malicious (exit 3) unless you name it with "
        "--allow-malicious. Findings are recorded in vulniproof-decisions.json.",
    )
    inst.add_argument(
        "--allow-malicious",
        action="append",
        default=[],
        metavar="NAME",
        help="install this one package even though it is reported malicious (one name per flag, no wildcard)",
    )
    return parser


def install_parser() -> argparse.ArgumentParser:
    """Only vulniproof's own option; everything else goes to pip unchanged (abbreviations off, so a pip
    option is never mistaken for ours)."""
    p = argparse.ArgumentParser(prog="vulniproof install", add_help=False, allow_abbrev=False)
    p.add_argument("--allow-malicious", action="append", default=[], metavar="NAME")
    return p


# A bare project name (no path, not a requirement or lock file name): `check requests` means a package.
_NAME = re.compile(r"^(?!.*\.(?:txt|in|toml|lock|cfg)$)[A-Za-z0-9][A-Za-z0-9._-]*(\[[A-Za-z0-9,._-]*\])?$")


def _is_spec(item: str) -> bool:
    return any(op in item for op in ("==", ">=", "<=", "~=", "!=", "===")) or ("@" in item and "://" in item)


def _write(text: str, path: str | None) -> None:
    if path:
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
    elif sys.stdout.isatty() or not hasattr(sys.stdout, "buffer"):
        sys.stdout.write(text)  # a console: its own encoding, characters it cannot show are replaced
    else:  # a pipe or a file (`> report.json`): always UTF-8, whatever the system code page is
        sys.stdout.flush()
        sys.stdout.buffer.write(text.encode("utf-8"))
        sys.stdout.buffer.flush()


def main(argv: Sequence[str] | None = None, http: HttpClient | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):  # advisory text can hold characters a cp1252 console cannot show
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    parser = build_parser()
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["install"] and not ({"-h", "--help"} & set(argv[1:2])):
        own, pip_args = install_parser().parse_known_args(argv[1:])
        pip_args = [a for a in pip_args if a != "--"]
        if not pip_args:
            parser.error("install: give what to install, as for pip install")
        if any(not n or "*" in n or "," in n for n in own.allow_malicious):
            parser.error("--allow-malicious takes one package name (no wildcard, no list)")
        try:
            cfg, _ = load_config(".")
        except ConfigError as exc:
            print(f"vulniproof: error: {exc}", file=sys.stderr)
            return EXIT_ERROR
        return install.run(pip_args, http=http or HttpClient(), allow_malicious=own.allow_malicious, ai=cfg.ai)
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return EXIT_OK
    paths = getattr(args, "paths", None)
    root = paths[0] if paths and os.path.isdir(paths[0]) else "."
    try:
        cfg, _ = load_config(root)
        decisions_path = os.path.join(root, DECISIONS_FILE)
        known = records.load(decisions_path)
    except (ConfigError, records.DecisionsError) as exc:
        print(f"vulniproof: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    if args.command == "sbom":
        result = collect(list(args.paths), [*cfg.exclude, *args.exclude])
        _write(cyclonedx.render(result), args.output)
        for err in result.errors:
            print(f"vulniproof: error: {err}", file=sys.stderr)
        return EXIT_ERROR if result.errors else EXIT_OK
    reports = _reports(args, parser)  # usage errors before any look-up
    if args.command == "advise":
        if args.python is not None and not re.fullmatch(r"3\.\d{1,2}(\.\d{1,3})?", args.python):
            parser.error(f"--python {args.python!r}: give a Python 3 version as X.Y or X.Y.Z, e.g. 3.11")
        try:
            compat.platform(args.platform)
        except compat.PlatformError as exc:
            parser.error(str(exc))
        if args.write_matrix and os.path.exists(args.write_matrix):
            parser.error(f"--write-matrix {args.write_matrix}: the file exists (vulniproof never overwrites a matrix)")
    today = dt.datetime.now(dt.UTC).date()
    matrix_path = args.matrix or os.path.join(root, horizon.MATRIX_FILE)
    matrix = None
    if args.matrix or os.path.isfile(matrix_path):
        try:
            matrix = horizon.load_matrix(matrix_path, today)
        except horizon.MatrixError as exc:
            print(f"vulniproof: error: {exc}", file=sys.stderr)
            return EXIT_ERROR
    fail_on = args.fail_on or cfg.policy.fail_on
    ai_files = args.command in ("scan", "advise") and cfg.ai.file_checks and not args.no_ai
    if args.command in ("scan", "advise"):
        result = collect(list(args.paths), [*cfg.exclude, *args.exclude], ai=ai_files)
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
        hint = " (to check a package, give a version: name==1.2.3)"
        result.errors = [
            e + hint if e.endswith(": does not exist") and _NAME.match(e.removesuffix(": does not exist")) else e
            for e in result.errors
        ]
    client = http or HttpClient()
    if result.components:
        key = os.environ.get(nvd.KEY_ENV, "").strip() or None
        nvd_on = args.nvd or (cfg.nvd if cfg.nvd is not None else key is not None)
        evaluate(result, client, enrich=cfg.enrich and not args.no_enrich, nvd_on=nvd_on, nvd_key=key)
    if cfg.ai.lookalike_check and not args.no_ai and not result.errors:
        a1.run(result, client, cfg.ai)
    if ai_files and not result.errors:
        local.run(result, list(args.paths), cfg.ai, [*cfg.exclude, *args.exclude])
    pol = policy_engine.apply(
        result,
        cfg,
        fail_on=fail_on,
        decisions=known,
        decisions_file=DECISIONS_FILE if os.path.isfile(decisions_path) else None,
    )
    if args.horizon and not result.errors:
        horizon.lookup(result, client, list(getattr(args, "paths", None) or ["."]), today)
    result.matrix = matrix
    deps.analyze(result)  # dependency context + fix order (+ matrix groups); changes no finding or policy result
    if args.command == "advise" and not result.errors:
        opts = advise.Options(
            today=today, python=args.python, platform=args.platform, resolve=not args.no_resolve, roots=list(args.paths)
        )
        advise.run(result, client, opts)
        if args.write_matrix:
            _write(advise.draft_matrix(result, today), args.write_matrix)
    for fmt, path in reports:
        _write(RENDER[fmt](result), path)
    for err in result.errors:
        print(f"vulniproof: error: {err}", file=sys.stderr)
    for src in result.sources:
        if src.status == "failed":
            print(f"vulniproof: warning: source {src.name} failed: {src.detail}", file=sys.stderr)
    if result.errors:
        return EXIT_ERROR
    return EXIT_POLICY if pol.breaks else EXIT_OK
