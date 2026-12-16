"""Command line (design note §6.4). Exit codes: 0 nothing breaks the policy, 1 findings break it,
2 tool or usage error (nothing was decided), 3 install refused: a package is reported malicious."""

from __future__ import annotations

import argparse
import datetime as dt
import os
import re
import sys
from collections.abc import Sequence

from vulniproof import (
    __version__,
    advise,
    compat,
    deps,
    fix,
    fixrun,
    fixverify,
    horizon,
    install,
    progress,
    register,
    store,
)
from vulniproof import decisions as records
from vulniproof import matrix as dep_matrix
from vulniproof import policy as policy_engine
from vulniproof.ai import a1, local
from vulniproof.config import Config, ConfigError, Project, rel_path
from vulniproof.config import load as load_config
from vulniproof.http import HttpClient
from vulniproof.model import PolicyResult, ScanResult
from vulniproof.output import cyclonedx, jsonout, markdown, sarif
from vulniproof.progress import LOG
from vulniproof.scan import collect, collect_specs, evaluate
from vulniproof.sources import nvd
from vulniproof.targets.discover import discover

EXIT_OK, EXIT_POLICY, EXIT_ERROR = 0, 1, 2
FAIL_ON = ["deadline", "none", "malicious", "kev", "critical", "high", "medium", "low", "any"]
RENDER = {"markdown": markdown.render, "json": jsonout.render, "sarif": sarif.render, "cyclonedx": cyclonedx.render}
EXIT_MEANING = {
    EXIT_OK: "nothing breaks the policy",
    EXIT_POLICY: "findings break the policy (see the report)",
    EXIT_ERROR: "the run failed or was not complete: nothing was decided",
}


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
            f"{store.FOLDER}/{store.MATRIX} in the project, else {horizon.MATRIX_FILE} in the scanned folder). Groups "
            "tie their findings into one fix "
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
        talk = p.add_mutually_exclusive_group()
        talk.add_argument("-v", "--verbose", action="store_true", help="show file-level detail while it runs")
        talk.add_argument("-q", "--quiet", action="store_true", help="show only errors while it runs")
        p.add_argument("--log", metavar="FILE", default=None, help="also write the detailed run log to FILE")

    def saved(p: argparse.ArgumentParser) -> None:
        p.add_argument(
            "--no-store",
            action="store_true",
            help=f"do not save this run in the project folder {store.FOLDER}/ (a read-only audit, a repository you "
            f"do not own; same as setting {store.NO_STORE_ENV}=1)",
        )
        p.add_argument(
            "--store",
            metavar="DIR",
            default=None,
            help=f"the project root that holds {store.FOLDER}/ (default: the git top level of the first PATH)",
        )
        p.add_argument(
            "--fail-incompatible",
            action="store_true",
            help="off the main branch: exit 1 when the branch is not compatible with the dependency matrix on main "
            "(for a pre-commit hook or a CI job; default: the check is reported and recorded only)",
        )

    scan = sub.add_parser(
        "scan",
        help="scan a project folder, a requirement / lock file or a virtual environment",
        description=f"Scans and saves the run in the project folder {store.FOLDER}/ (runs/<date-time>_scan_<branch>_"
        "<commit>/: scan.md, scan.json, run.json, vulniproof.log). Progress goes to stderr.",
    )
    scan.add_argument("paths", nargs="*", default=["."], metavar="PATH")
    common(scan)
    saved(scan)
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
    saved(adv)
    adv.add_argument(
        "--python",
        metavar="X.Y[.Z]",
        default=None,
        help="the Python the project runs on (default: python in vulniproof/settings.toml, else a virtual "
        "environment's pyvenv.cfg, else vulniproof's own)",
    )
    adv.add_argument(
        "--platform",
        default=None,
        metavar="NAME",
        help=f"the platform the project runs on, for the wheel rule and the proof: {', '.join(compat.NAMED)}, or an "
        "exact manylinux_2_N_<arch> tag (default: platform in vulniproof/settings.toml, else this machine)",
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
        "--allow-malicious. Findings are recorded in vulniproof/decisions.json in the project.",
    )
    inst.add_argument(
        "--allow-malicious",
        action="append",
        default=[],
        metavar="NAME",
        help="install this one package even though it is reported malicious (one name per flag, no wildcard)",
    )
    fx = sub.add_parser(
        "fix",
        help="fix records VR-### from the matrix, and their fix branches (never pushes or merges)",
        description="plan: groups the open vulnerabilities of the matrix on main into fix records (VR-###), one per "
        "set of packages that move together, in order; writes vulniproof/fixes/plan.json and plan.md on the main "
        "branch (commit them). start VR-###: on main with a clean tree and the plan committed, creates the branch "
        "fix/vuln-VR-###-<slug> and vulniproof/fixes/VR-###/ (record + dependency record); nothing is committed. "
        "dry-run VR-###: on the fix branch, resolves the fixed set with pip's report and re-checks it (GO / STOP); "
        "a candidate environment only with --build-env, the project's tests only with --run-tests. apply VR-###: "
        "after GO on the same commit, changes the pins and makes the final commit on the fix branch.",
    )
    fx_sub = fx.add_subparsers(dest="fix_command", metavar="STEP", required=True)
    fx_sub.add_parser("plan", help="fix records from the matrix and the register (offline)")
    fx_start = fx_sub.add_parser("start", help="create the fix branch and folder of one fix record")
    fx_start.add_argument("vr", metavar="VR-###")
    fx_dry = fx_sub.add_parser(
        "dry-run",
        help="GO / STOP for one fix record: resolve + re-scan; environment and tests only when asked",
        description="Runs on the record's branch. Default: pip --dry-run --report of every place of the record with "
        "the targets applied, then a re-scan (the record's ids gone, no new id), and the download size; nothing is "
        "downloaded or changed. --build-env: a virtual environment outside the project, installed with hashes, "
        "pip check; only within the download limit (download_limit_mb in settings.toml, default 200 MB). "
        "--run-tests: also runs the project's test_command in it. Writes vulniproof/fixes/VR-###/dry-run.json + .md.",
    )
    fx_dry.add_argument("vr", metavar="VR-###")
    fx_dry.add_argument("--build-env", action="store_true", help="build a candidate environment and run pip check")
    fx_dry.add_argument(
        "--run-tests", action="store_true", help="run the project's test_command in it (implies --build-env)"
    )
    fx_dry.add_argument(
        "--download-limit-mb", type=int, default=None, metavar="MB",
        help="most to download for a candidate environment, this run only (settings: download_limit_mb; 0: never)",
    )  # fmt: skip
    fx_dry.add_argument("--env-dir", metavar="DIR", help="where candidate environments go (outside the project)")
    fx_dry.add_argument("--keep-env", action="store_true", help="keep the candidate environment afterwards")
    fx_apply = fx_sub.add_parser(
        "apply",
        help="after a GO: change the pins and make the final commit on the fix branch (never pushes)",
        description="Needs the dry run's GO on this very commit. Rewrites name==old to name==new in the record's "
        "requirement files (a package the file does not declare gets a pin line), moves an environment only with "
        "--install (its pip freeze is kept outside the project first: the restore point), then commits the files "
        "and vulniproof/fixes/VR-###/ on the fix branch. Never pushes or merges.",
    )
    fx_apply.add_argument("vr", metavar="VR-###")
    fx_apply.add_argument("--install", action="store_true", help="also install the checked set into the environment")
    fx_apply.add_argument("--env-dir", metavar="DIR", help="where restore points go (outside the project)")
    fx_verify = fx_sub.add_parser(
        "verify",
        help="on main after the merge: scan and say KEEP or ROLLBACK recommended (commits nothing)",
        description="On the main branch, after the fix's pull request is merged: checks that the fix commit is in "
        "main's history, runs a normal full scan (it also updates the matrix and the register) and says KEEP when "
        "the record's ids are gone and no new id appeared in the packages it moved, else ROLLBACK recommended, "
        "naming each id. Writes vulniproof/fixes/VR-###/verify.json + .md; commits nothing.",
    )
    fx_verify.add_argument("vr", metavar="VR-###")
    fx_restore = fx_sub.add_parser(
        "restore",
        help="on main: a revert branch that undoes the fix, for you to push and merge (never pushes)",
        description="On the main branch: creates revert/vuln-VR-### with a git revert of the fix (its merge commit, "
        "or the fix commit), keeps vulniproof/fixes/VR-###/ as evidence, writes restore.json and commits. Push the "
        "branch and merge it as any pull request. --install also puts each environment the fix moved back from its "
        "restore point. No git tags are created.",
    )
    fx_restore.add_argument("vr", metavar="VR-###")
    fx_restore.add_argument("--install", action="store_true", help="also put moved environments back")
    fx_restore.add_argument("--env-dir", metavar="DIR", help="where the restore points are (as given to apply)")
    ini = sub.add_parser(
        "init",
        help=f"set up the project folder {store.FOLDER}/: asks for the main branch, Python, platform, test command "
        "and what is committed",
        description=f"Creates {store.FOLDER}/ at the project root with settings.toml (your answers: the ground truth "
        "for every run), README.md and .gitignore (from the commit choice; the project's own .gitignore is not "
        "touched). Asks on a terminal; the flags answer instead (with --yes nothing is asked).",
    )
    ini.add_argument("path", nargs="?", default=".", metavar="PATH", help="a folder of the project (default: here)")
    ini.add_argument("--main-branch", default=None, metavar="NAME", help="the branch that holds the baseline")
    ini.add_argument("--python", default=None, metavar="X.Y[.Z]", help="the Python the project runs on")
    ini.add_argument("--platform", default=None, metavar="NAME", help=f"where it runs: {', '.join(compat.NAMED)}")
    ini.add_argument("--test-command", default=None, metavar="CMD", help="how the project's tests run (recorded only)")
    ini.add_argument(
        "--commit",
        choices=["records", "all", "none"],
        default=None,
        help="records (default: readable reports + run.json committed, raw JSON and logs not), all, or none",
    )
    ini.add_argument(
        "--pair",
        action="append",
        default=[],
        metavar="ENV=FILE[,FILE]",
        help="the requirement files of one environment, for the dependency matrix (repeat per environment), "
        "e.g. .venv-hybrid=hybrid/requirements.txt,hybrid/requirements-dev.txt",
    )
    ini.add_argument("--yes", "-y", action="store_true", help="ask nothing: flags, else the defaults")
    ini.add_argument("--force", action="store_true", help="write settings.toml again even if you edited it")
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
            cfg, _ = load_config(".", store.project_root(["."]))
        except ConfigError as exc:
            print(f"vulniproof: error: {exc}", file=sys.stderr)
            return EXIT_ERROR
        client = http or HttpClient()
        root = store.project_root(["."])
        return install.run(
            pip_args, http=client, allow_malicious=own.allow_malicious, ai=cfg.ai, root=root,
            after=lambda: _matrix_after_install(root, cfg, client),
        )  # fmt: skip
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return EXIT_OK
    if args.command == "init":
        return _init(args)
    if args.command == "fix":
        return _fix(args, http)
    level = "quiet" if getattr(args, "quiet", False) else "verbose" if getattr(args, "verbose", False) else "normal"
    progress.setup(level)
    try:
        return _command(args, parser, argv, http)
    finally:
        progress.close()


def _command(
    args: argparse.Namespace, parser: argparse.ArgumentParser, argv: list[str], http: HttpClient | None
) -> int:
    paths = getattr(args, "paths", None)
    root = paths[0] if paths and os.path.isdir(paths[0]) else "."
    scanned = store.project_root(list(paths or ["."]))  # branch and commit of a saved run always come from here
    proj = os.path.abspath(args.store) if getattr(args, "store", None) else scanned
    try:
        cfg, cfg_file = load_config(root, proj)
        decisions_path = store.decisions_path(proj, root)
        known = records.load(decisions_path)
    except (ConfigError, records.DecisionsError) as exc:
        LOG.error("%s", exc)
        return EXIT_ERROR
    if args.command == "sbom":
        result = collect(list(args.paths), [*cfg.exclude, *args.exclude])
        _write(cyclonedx.render(result), args.output)
        for err in result.errors:
            LOG.error("%s", err)
        return EXIT_ERROR if result.errors else EXIT_OK
    reports = _reports(args, parser)  # usage errors before any look-up
    # the ground truth (settings.toml [project], AD-24); advise's flags override it for one run
    python, platform = cfg.project.python or None, cfg.project.platform or None
    if platform:
        try:
            compat.platform(platform)
        except compat.PlatformError as exc:
            LOG.error("%s: [project] platform: %s", cfg_file, exc)
            return EXIT_ERROR
    if args.command == "advise":
        if args.python is not None and not re.fullmatch(r"3\.\d{1,2}(\.\d{1,3})?", args.python):
            parser.error(f"--python {args.python!r}: give a Python 3 version as X.Y or X.Y.Z, e.g. 3.11")
        try:
            compat.platform(args.platform)
        except compat.PlatformError as exc:
            parser.error(str(exc))
        if args.write_matrix and os.path.exists(args.write_matrix):
            parser.error(f"--write-matrix {args.write_matrix}: the file exists (vulniproof never overwrites a matrix)")
        python, platform = args.python or python, args.platform or platform
    today = dt.datetime.now(dt.UTC).date()
    run: store.Run | None = None
    if args.command in ("scan", "advise") and not args.no_store and not store.disabled_by_env():
        ground = store.GroundTruth(
            main_branch=cfg.project.main_branch,
            python=python,
            platform=platform,
            test_command=cfg.project.test_command or None,
        )
        settings = None
        if cfg_file is None:  # no settings anywhere yet: write the defaults the user can edit (never over a file)
            settings = store.settings_text(main_branch=store.default_main_branch(scanned), automatic=True)
        try:
            run = store.start(proj, args.command, argv, ground, cfg.store.commit, settings, scanned)
            progress.log_to(run.file("vulniproof.log"))
        except (store.StoreError, OSError) as exc:
            LOG.error("project folder: %s (use --no-store to run without saving)", exc)
            return EXIT_ERROR
    if args.log:
        try:
            progress.log_to(args.log)
        except OSError as exc:
            LOG.error("--log %s: %s", args.log, exc)
            return EXIT_ERROR
    LOG.info("vulniproof %s  %s  %s", __version__, args.command, " ".join(paths or getattr(args, "items", [])))
    if run is not None:
        _log_run_start(run, cfg_file)
    matrix_path = args.matrix or store.matrix_path(proj, root)
    matrix = None
    if matrix_path:
        try:
            matrix = horizon.load_matrix(matrix_path, today)
        except horizon.MatrixError as exc:
            LOG.error("%s", exc)
            return _finish(run, ScanResult(tool_version=__version__, generated_at="", root=root), EXIT_ERROR)
    fail_on = args.fail_on or cfg.policy.fail_on
    ai_files = args.command in ("scan", "advise") and cfg.ai.file_checks and not args.no_ai
    lookalike = cfg.ai.lookalike_check and not args.no_ai
    steps = _Steps(
        ["reading files", "advisories"]
        + (["package names (A1)"] if lookalike else [])
        + (["file checks (A3-A6)"] if ai_files else [])
        + ["policy"]
        + (["support horizon"] if args.horizon else [])
        + (["recommended versions"] if args.command == "advise" else [])
    )
    steps.next()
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
    _log_places(result)
    client = http or HttpClient()
    steps.next()
    if result.components:
        key = os.environ.get(nvd.KEY_ENV, "").strip() or None
        nvd_on = args.nvd or (cfg.nvd if cfg.nvd is not None else key is not None)
        with progress.waiting(f"looking up {len(result.components)} package versions"):
            evaluate(result, client, enrich=cfg.enrich and not args.no_enrich, nvd_on=nvd_on, nvd_key=key)
        LOG.info("      %d finding(s)", len(result.findings))
        for src in result.sources:
            LOG.debug("      source %s: %s %s", src.name, src.status, src.detail)
    else:
        LOG.info("      nothing to look up")
    if lookalike:
        steps.next()
        if not result.errors:
            before = len(result.issues)
            with progress.waiting("checking package names on PyPI"):
                a1.run(result, client, cfg.ai)
            LOG.info("      %d result(s)", len(result.issues) - before)
    if ai_files:
        steps.next()
        if not result.errors:
            before = len(result.issues)
            local.run(result, list(args.paths), cfg.ai, [*cfg.exclude, *args.exclude])
            LOG.info("      code, notebooks, model files, .env files: %d result(s)", len(result.issues) - before)
    steps.next()
    pol = policy_engine.apply(
        result,
        cfg,
        fail_on=fail_on,
        decisions=known,
        decisions_file=_shown(decisions_path, proj) if os.path.isfile(decisions_path) else None,
    )
    LOG.info("      %s", _policy_line(result, pol))
    if args.horizon:
        steps.next()
        if not result.errors:
            with progress.waiting("release lines on PyPI and Python end of life"):
                horizon.lookup(result, client, list(getattr(args, "paths", None) or ["."]), today)
    result.matrix = matrix
    deps.analyze(result)  # dependency context + fix order (+ matrix groups); changes no finding or policy result
    if args.command == "advise":
        steps.next()
        if not result.errors:
            opts = advise.Options(
                today=today, python=python, platform=platform, resolve=not args.no_resolve, roots=list(args.paths)
            )
            advise.run(result, client, opts)
            if args.write_matrix:
                _write(advise.draft_matrix(result, today), args.write_matrix)
                LOG.info("      draft matrix written: %s (check it, then set finalized)", args.write_matrix)
    branch: dep_matrix.BranchCheck | None = None
    if run is not None:
        run.matrix = _matrix(run, list(args.paths), result, cfg.environments, client, cfg.project.main_branch)
        branch = run.branch_check
    elif args.command in ("scan", "advise"):  # --no-store (a hook, a CI job): checked and shown, not saved
        g = store.git_facts(scanned, cfg.project.main_branch)
        if g is not None and not g.is_main and not result.errors and _whole(list(args.paths), scanned):
            branch, said = _branch_check(scanned, result, cfg.environments, client, cfg.project.main_branch)
            LOG.info("dependency matrix: %s", said)
    for fmt, path in reports:
        _write(RENDER[fmt](result), path)
    if run is not None:
        for fmt in ("markdown", "json"):
            _write(RENDER[fmt](result), run.file(f"{args.command}.{'md' if fmt == 'markdown' else 'json'}"))
    for err in result.errors:
        LOG.error("%s", err)
    for src in result.sources:
        if src.status == "failed":
            LOG.warning("source %s failed: %s", src.name, src.detail)
    incompatible = bool(getattr(args, "fail_incompatible", False) and branch is not None and branch.reasons)
    code = EXIT_ERROR if result.errors else EXIT_POLICY if pol.breaks or incompatible else EXIT_OK
    _summary(args.command, result, pol, code, run, [(f, p) for f, p in reports if p])
    if incompatible:
        LOG.info("exit 1: the branch is not compatible with the dependency matrix on main (--fail-incompatible)")
    return _finish(run, result, code)


def _matrix(
    run: store.Run, paths: list[str], result: ScanResult, pairs: dict[str, list[str]], http: HttpClient, main: str
) -> str:
    """The dependency matrix (BR-10, BR-14, AD-27): written on the main branch only, from a scan of the whole
    project; a feature branch never changes it. Returns what was done, for the log and run.json."""
    scanned = run.scanned or run.root
    g = run.git
    if result.errors:
        note = "not written: the run is not complete"
    elif not _whole(paths, scanned):
        note = "not written: the scan does not cover the whole project (scan its root)"
    elif g is not None and not g.is_main:
        note = f"not written: branch {g.branch} is not the main branch {g.main_branch} (written on main only)"
        run.branch_check, said = _branch_check(scanned, result, pairs, http, main)
        note += f"; {said}"
    else:
        note = _write_matrix(run.root, scanned, g, result, pairs, http, main)
        run.register = _write_register(run, scanned, g, result, main)
    if run.register is None:  # the same rules as the matrix (AD-27, AD-28)
        run.register = note.split("; branch check")[0]
    LOG.info("dependency matrix: %s", note)
    LOG.info("vulnerability register: %s", run.register)
    return note


def _write_register(run: store.Run, scanned: str, g: store.GitFacts | None, result: ScanResult, main: str) -> str:
    """BR-21 (AD-28): the register follows the matrix: a complete run of the whole project on main."""
    folder = store.folder(run.root)
    before = register.read(folder)
    gone = {e.id for e in (before.entries if before else []) if e.status != "fixed"}
    seen = register.last_seen(os.path.join(folder, store.RUNS), main, gone, skip=run.name) if gone else {}
    at = register.now()
    commit = g.commit if g else None
    plan = fix.read_plan(os.path.join(folder, fix.FOLDER, fix.PLAN_JSON))
    under_way = fix.under_way(scanned, plan) if g is not None else None
    entries, out = register.update(
        before, result, at=at, run=run.name, commit=commit, dirty=bool(g and g.dirty), last_seen=seen,
        fixes=under_way,
    )  # fmt: skip
    kinds = [("new", out.opened), ("reopened", out.reopened), ("fixed", out.fixed),
             ("now accepted risk", out.accepted), ("now being fixed", out.being_fixed)]  # fmt: skip
    parts = [f"{len(x)} {k}" for k, x in kinds if x]
    if out.not_confirmed:
        parts.append(f"{len(out.not_confirmed)} not found but not marked fixed (uncommitted changes: not evidence)")
    s = register.summary(entries)
    counts = f"{s.open} open, {s.being_fixed} being fixed, {s.accepted_risk} accepted risk, {s.fixed} fixed"
    done = f"this run: {'; '.join(parts)}" if parts else ""
    if register.same(before, entries):
        return f"unchanged ({counts}{'; ' + done if done else ''})"
    doc = register.RegisterDoc(
        project=os.path.basename(scanned),
        updated=register.Updated(
            by=store.git_user(scanned) or "unknown", at=at, run=run.name, branch=g.branch if g else None,
            commit=commit, tool_version=__version__,
        ),
        summary=s,
        entries=entries,
    )  # fmt: skip
    try:
        register.write(folder, doc)
    except OSError as exc:
        LOG.error("vulnerability register not written: %s", exc)
        return f"not written: {exc}"
    for kind, ids in (("new", out.opened), ("reopened", out.reopened), ("fixed", out.fixed)):
        for i in ids[:SHOWN_CHANGES]:
            LOG.info("      %s: %s", kind, i)
    tail = f"commit {store.FOLDER}/register.json and register.md on main"
    return f"written ({counts}; {done or 'details changed'}): {tail}"


def _whole(paths: list[str], scanned: str) -> bool:
    """The run covers the whole project: one path, its root."""
    return len(paths) == 1 and os.path.normcase(os.path.abspath(paths[0])) == os.path.normcase(os.path.abspath(scanned))


def _main_matrix(scanned: str, main: str) -> tuple[dep_matrix.MatrixDoc, str] | None:
    """The matrix as committed on main: origin/<main> first (what the team shares), else the local branch."""
    for ref in (f"origin/{main}", main):
        got = store.git_show(scanned, ref, f"{store.FOLDER}/{dep_matrix.JSON_FILE}")
        if got is None:
            continue
        commit, text = got
        try:
            doc = dep_matrix.MatrixDoc.model_validate_json(text)
        except ValueError:
            continue
        return doc, f"{ref} @ {commit[:7]} (matrix of {doc.generated.at})"
    return None


def _branch_check(
    scanned: str, result: ScanResult, pairs: dict[str, list[str]], http: HttpClient, main: str
) -> tuple[dep_matrix.BranchCheck | None, str]:
    """BR-16: the branch's dependencies against the matrix on main; shown, and recorded in run.json."""
    found = _main_matrix(scanned, main)
    if found is None:
        return None, f"branch check: no matrix on {main} yet (a scan on {main} generates it)"
    doc, against = found
    with progress.waiting("branch check against the matrix on main"):
        m = dep_matrix.build(result, pairs, dep_matrix.pypi_lookup(http), doc.moves, doc.impacts)
    check = dep_matrix.branch_check(doc, m, against)
    LOG.info("branch check against %s: %s", against, check.verdict.upper())
    for r in check.reasons:
        LOG.info("      not compatible: %s", r)
    for w in check.warnings:
        LOG.info("      warning: %s", w)
    LOG.info("      the branch changes %d thing(s) against main (run.json branch_check)", len(check.changes))
    return check, f"branch check: {check.verdict} ({len(check.reasons)} reason(s), {len(check.warnings)} warning(s))"


def _write_matrix(
    root: str,
    scanned: str,
    g: store.GitFacts | None,
    result: ScanResult,
    pairs: dict[str, list[str]],
    http: HttpClient,
    main: str,
) -> str:
    """Builds the matrix of a complete inventory of the whole project and writes it with its change list."""
    folder = store.folder(root)
    before = dep_matrix.read(folder)
    with progress.waiting("dependency matrix"):
        m = dep_matrix.build(
            result,
            pairs,
            dep_matrix.pypi_lookup(http),
            before.moves if before else None,
            before.impacts if before else None,
        )
    generated = dep_matrix.Generated(
        by=store.git_user(scanned) or "unknown",
        at=dt.datetime.now(dt.UTC).strftime("%Y-%m-%d %H:%M UTC"),
        tool_version=__version__,
        branch=g.branch if g else None,
        commit=g.commit if g else None,
        dirty=g.dirty if g else None,
        main_branch=main,
    )
    changes = dep_matrix.changes(before, m)
    doc = dep_matrix.document(m, project=os.path.basename(scanned), generated=generated, changes=changes)
    try:
        changed = dep_matrix.write(folder, doc)
    except OSError as exc:
        LOG.error("dependency matrix not written: %s", exc)
        return f"not written: {exc}"
    s = doc.summary
    own = sum(e.on_its_own for e in s.environments.values())
    counts = f"{len(m.rows)} packages, {own} on their own, {s.version_differs} pins differ, {s.groups} groups"
    if not changed:
        return f"unchanged ({counts})"
    counted = dep_matrix.change_counts(changes) if changes.items else "details only (see matrix.json)"
    since = "first matrix" if changes.since is None else f"since {changes.since}: {counted}"
    _log_changes(changes)
    return f"written ({counts}; {since}): commit {store.FOLDER}/matrix.json and matrix.md on main, that is the approval"


def _fix(args: argparse.Namespace, http: HttpClient | None = None) -> int:
    """BR-42 (AD-29, D6): fix plan / start / dry-run / apply / verify / restore. Never pushes or merges; only apply
    and restore commit."""
    root = store.project_root(["."])
    try:
        cfg, _ = load_config(".", root)
    except ConfigError as exc:
        print(f"vulniproof: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    main_branch = cfg.project.main_branch
    folder = store.folder(root)
    by = store.git_user(root) or "unknown"
    if args.fix_command in ("dry-run", "apply"):
        return _fix_run(args, root, cfg, by, http)
    if args.fix_command in ("verify", "restore"):
        return _fix_after(args, root, main_branch, by, http)
    if args.fix_command == "start":
        try:
            branch, where = fix.start(root, args.vr, main_branch, by)
        except fix.FixError as exc:
            print(f"vulniproof fix start: {exc}", file=sys.stderr)
            return EXIT_ERROR
        print(f"{args.vr}: on the new branch {branch}; record in {_shown(where, root)} (not committed)")
        print(f"Next: 'vulniproof fix dry-run {args.vr}' on this branch (checks the targets in "
              f"{_shown(where, root)}/{fix.DEPENDENCIES}; downloads nothing), then 'vulniproof fix apply {args.vr}' "
              "after GO; push and open the pull request yourself.")  # fmt: skip
        return EXIT_OK
    m = dep_matrix.read(folder)
    if m is None:
        print(f"vulniproof fix plan: no {store.FOLDER}/matrix.json: run 'vulniproof scan .' on {main_branch} first",
              file=sys.stderr)  # fmt: skip
        return EXIT_ERROR
    g = store.git_facts(root, main_branch)
    if g is not None and not g.is_main:
        print(f"vulniproof fix plan: on branch {g.branch}: the plan is made on the main branch {main_branch}",
              file=sys.stderr)  # fmt: skip
        return EXIT_ERROR
    fixes_folder = os.path.join(folder, fix.FOLDER)
    old = fix.read_plan(os.path.join(fixes_folder, fix.PLAN_JSON))
    plan = fix.make_plan(
        m, register.read(folder), old, fixes_folder, project=os.path.basename(root), by=by,
        tool_version=__version__, branch=g.branch if g else None, commit=g.commit if g else None,
    )  # fmt: skip
    for r in plan.fixes:
        kev = " KEV" if r.kev else ""
        print(f"{r.vr}  {r.severity:<8}{kev:<4} {len(r.ids):>3} id(s)  {', '.join(r.packages)}")
    for x in plan.left_out:
        print(f"not planned: {x}")
    if fix.same_plan(old, plan):
        print(f"plan unchanged ({len(plan.fixes)} fix record(s)): {store.FOLDER}/{fix.FOLDER}/{fix.PLAN_MD}")
        return EXIT_OK
    try:
        fix.write_plan(fixes_folder, plan)
    except OSError as exc:
        print(f"vulniproof fix plan: not written: {exc}", file=sys.stderr)
        return EXIT_ERROR
    print(f"plan written ({len(plan.fixes)} fix record(s)): commit {store.FOLDER}/{fix.FOLDER}/{fix.PLAN_JSON} and "
          f"{fix.PLAN_MD} on {main_branch}, then 'vulniproof fix start VR-###'")  # fmt: skip
    return EXIT_OK


def _fix_run(args: argparse.Namespace, root: str, cfg: Config, by: str, http: HttpClient | None) -> int:
    progress.setup("normal")
    where = os.path.join(store.folder(root), fix.FOLDER, args.vr)
    try:
        if os.path.isdir(where) and args.fix_command == "dry-run":  # apply's record is apply.json, in its commit
            progress.log_to(os.path.join(where, f"{args.fix_command}.log"))
        if args.fix_command == "apply":
            done, commit = fixrun.apply(
                root, args.vr, by=by, tool_version=__version__, install=args.install, env_dir=args.env_dir
            )
            for line in done.lines:
                LOG.info("changed %s", line)
            for e in done.environments:
                LOG.info("moved environment %s (restore point %s, outside the project)", e, done.restore_points[e])
            for x in done.not_moved:
                LOG.warning("%s", x)
            print(f"{args.vr}: applied and committed {commit[:7]} on {done.branch}. Push it and open the pull request "
                  "yourself: vulniproof never pushes or merges.")  # fmt: skip
            return EXIT_OK
        limit = cfg.project.download_limit_mb if args.download_limit_mb is None else args.download_limit_mb
        if limit < 0:
            LOG.error("--download-limit-mb: give 0 or more")
            return EXIT_ERROR
        d = fixrun.dry_run(
            root, args.vr, http=http or HttpClient(), by=by, tool_version=__version__,
            python_setting=cfg.project.python, platform_setting=cfg.project.platform,
            test_command=cfg.project.test_command, build_env=args.build_env, run_tests=args.run_tests,
            limit_mb=limit, env_dir=args.env_dir, keep_env=args.keep_env,
        )  # fmt: skip
    except fix.FixError as exc:
        LOG.error("fix %s: %s", args.fix_command, exc)
        return EXIT_ERROR
    finally:
        progress.close()
    for p in d.places:
        for s in p.steps:
            print(f"{p.place}: {s.name}: {s.result}{': ' + s.note if s.note else ''}")
    for x in d.not_run:
        print(f"not run: {x}")
    print(f"{args.vr}: dry run {d.verdict} ({_shown(where, root)}/{fixrun.DRY_MD})")
    if d.verdict == "GO":
        print(f"Next: 'vulniproof fix apply {args.vr}' on this commit (add --install to move the environment too).")
    return EXIT_OK if d.verdict == "GO" else EXIT_POLICY


def _fix_after(args: argparse.Namespace, root: str, main_branch: str, by: str, http: HttpClient | None) -> int:
    """VP-111: verify (scan on main, KEEP / ROLLBACK) and restore (a revert branch). Never pushes or merges."""
    where = f"{store.FOLDER}/{fix.FOLDER}/{args.vr}"
    try:
        if args.fix_command == "verify":
            v = fixverify.verify(root, args.vr, main_branch, by=by, tool_version=__version__,
                                 scan=lambda: main(["scan", "."], http))  # fmt: skip
        else:
            r, commit = fixverify.restore(root, args.vr, main_branch, by=by, tool_version=__version__,
                                          install=args.install, env_dir=args.env_dir)  # fmt: skip
    except fix.FixError as exc:
        print(f"vulniproof fix {args.fix_command}: {exc}", file=sys.stderr)
        return EXIT_ERROR
    if args.fix_command == "restore":
        for f in r.files:
            print(f"put back: {f}")
        for e in r.environments:
            print(f"environment put back: {e}")
        for x in r.not_restored:
            print(f"not put back: {x}")
        print(f"{args.vr}: reverted on the new branch {r.branch} ({commit[:7]}; {where}/{fixverify.RESTORE_JSON}). "
              "Push it and open the pull request yourself: vulniproof never pushes or merges.")  # fmt: skip
        return EXIT_OK
    print(f"{args.vr}: closed {len(v.closed)} of {len(v.closed) + len(v.still_open)} id(s)")
    for x in v.reasons:
        print(f"  {x}")
    for x in v.left_in_environments:
        print(f"  left in an environment the fix did not move (not counted): {x}")
    if v.new_elsewhere:
        print(f"  new in other packages (not counted): {len(v.new_elsewhere)}")
    word = "KEEP" if v.verdict == "KEEP" else "ROLLBACK recommended"
    print(f"{args.vr}: verify {word} ({where}/{fixverify.VERIFY_MD}; nothing committed)")
    if v.verdict != "KEEP":
        print(f"Next: read each id; to roll back 'vulniproof fix restore {args.vr}' on {main_branch}.")
    return EXIT_OK if v.verdict == "KEEP" else EXIT_POLICY


def _matrix_after_install(root: str, cfg: Config, http: HttpClient) -> str:
    """BR-11: an install on the main branch updates the matrix, like a scan (inventory only, no advisories)."""
    if dep_matrix.read(store.folder(root)) is None:
        return f"no matrix yet: run 'vulniproof scan .' on the main branch to generate {store.FOLDER}/matrix.json"
    g = store.git_facts(root, cfg.project.main_branch)
    if g is not None and not g.is_main:
        return f"not written: branch {g.branch} is not the main branch {g.main_branch} (written on main only)"
    result = collect([root], list(cfg.exclude))
    if not result.errors:  # the matrix keeps the open vulnerability ids current (BR-13)
        with progress.waiting("advisories for the matrix"):
            evaluate(result, http)
    if result.errors:
        return "not written: the project could not be read completely: " + "; ".join(result.errors[:3])
    team = store.matrix_path(root, root)
    if team:
        try:
            result.matrix = horizon.load_matrix(team, dt.datetime.now(dt.UTC).date())
        except horizon.MatrixError as exc:
            return f"not written: {exc}"
    return _write_matrix(root, root, g, result, cfg.environments, http, cfg.project.main_branch)


SHOWN_CHANGES = 20


def _log_changes(changes: dep_matrix.Changes) -> None:
    for c in changes.items[:SHOWN_CHANGES]:
        span = " -> ".join(x for x in (c.before, c.after) if x)
        LOG.info("      %s: %s in %s%s", c.kind, c.package, c.where, f" ({span})" if span else "")
    if (more := len(changes.items) - SHOWN_CHANGES) > 0:
        LOG.info("      ... and %d more: see %s/matrix.md", more, store.FOLDER)


def _finish(run: store.Run | None, result: ScanResult, code: int) -> int:
    if run is not None:
        try:
            run.finish(result, code)
        except OSError as exc:
            LOG.error("project folder: run.json not written: %s", exc)
            return EXIT_ERROR
    return code


class _Steps:
    def __init__(self, names: list[str]) -> None:
        self.names, self.n = names, 0

    def next(self) -> None:
        self.n += 1
        LOG.info("[%d/%d] %s", self.n, len(self.names), self.names[self.n - 1])


def _shown(path: str, root: str) -> str:
    """A path inside the project, relative to its root with '/'; else as it is."""
    try:
        rel = os.path.relpath(path, root)
    except ValueError:  # another drive
        return path
    return path if rel.startswith("..") else rel.replace(os.sep, "/")


def _log_run_start(run: store.Run, cfg_file: str | None) -> None:
    LOG.info("project folder: %s", store.folder(run.root))
    if run.scanned and os.path.normcase(run.scanned) != os.path.normcase(run.root):
        LOG.info("scanned project: %s (nothing is written there)", run.scanned)
    for name in run.created:
        LOG.info("      created %s", name)
    LOG.info("settings: %s", _shown(cfg_file, run.root) if cfg_file else f"{store.FOLDER}/{store.SETTINGS} (defaults)")
    g = run.git
    if g is None:
        LOG.info("git: not a git work tree: the run is saved without branch and commit")
    else:
        LOG.info(
            "git: branch %s @ %s, %s; main branch %s%s",
            g.branch,
            g.commit[:7],
            "uncommitted changes (this run is not evidence of a fix)" if g.dirty else "clean",
            g.main_branch,
            " (this is the baseline branch)" if g.is_main else "",
        )
    LOG.info("run: %s/%s/%s", store.FOLDER, store.RUNS, run.name)


def _log_places(result: ScanResult) -> None:
    for t in result.targets:
        if t.error:
            LOG.info("      %-40s %-12s error: %s", t.path, t.kind, t.error)
        else:
            LOG.info("      %-40s %-12s %d package(s)", t.path, t.kind, t.components)
    if result.unchecked:
        LOG.info(
            "      %d line(s) not checked (no version pinned or lower bound): listed in the report",
            len(result.unchecked),
        )
        for u in result.unchecked:
            LOG.debug("      not checked: %s in %s: %s", u.name, u.location, u.reason)
    LOG.info("      %d place(s), %d package version(s)", len(result.targets), len(result.components))


def _policy_line(result: ScanResult, pol: PolicyResult) -> str:
    if result.errors:
        return "policy: not decided, the run is not complete"
    if pol.breaks:
        return f"policy: breaks ({len(pol.reasons)} reason(s); fail_on {pol.fail_on})"
    return f"policy: nothing breaks the policy (fail_on {pol.fail_on})"


def _summary(
    command: str,
    result: ScanResult,
    pol: PolicyResult,
    code: int,
    run: store.Run | None,
    files: list[tuple[str, str | None]],
) -> None:
    c = store.counts(result)
    LOG.info("")
    LOG.info(
        "Findings: Critical %d | High %d | Medium %d | Low %d | Unknown %d | KEV %d | Malicious %d",
        c["critical"], c["high"], c["medium"], c["low"], c["unknown"], c["kev"], c["malicious"],
    )  # fmt: skip
    if result.issues:
        levels = {lv: sum(i.level == lv for i in result.issues) for lv in ("error", "warning", "note")}
        LOG.info("Checks:   %s", ", ".join(f"{n} {lv}(s)" for lv, n in levels.items() if n))
    if result.advice:
        status: dict[str, int] = {}
        for a in result.advice:
            status[a.status] = status.get(a.status, 0) + 1
        LOG.info("Versions: %s", ", ".join(f"{n} {s}" for s, n in sorted(status.items())))
    LOG.info("%s", _policy_line(result, pol).capitalize())
    if run is not None:
        LOG.info("Saved:    %s%s", run.path, os.sep)
        LOG.info("          %s.md, %s.json, run.json, vulniproof.log", command, command)
    for fmt, path in files:
        LOG.info("Report:   %-9s %s", fmt, os.path.abspath(path) if path else "")
    if command == "scan":
        LOG.info(
            "Next:     open %s (VS Code: Ctrl+Shift+V); read Malicious, KEV, Critical and High first; "
            "`vulniproof advise` gives the versions to move to",
            os.path.join(run.path, "scan.md") if run else "the report",
        )
    elif command == "advise":
        LOG.info(
            "Next:     open %s, section 'Recommended versions'; run the project's own tests on the new set before it "
            "goes live",
            os.path.join(run.path, "advise.md") if run else "the report",
        )
    LOG.info("Exit %d:   %s", code, EXIT_MEANING.get(code, ""))


# ---------------------------------------------------------------- init


def _ask(question: str, default: str, check: object = None) -> str:
    for _ in range(3):
        try:
            answer = input(f"{question} [{default}]: ").strip() or default
        except EOFError:
            return default
        problem = check(answer) if callable(check) else None
        if not problem:
            return answer
        print(f"  {problem}")
    return default


def _python_problem(value: str) -> str | None:
    if value and not re.fullmatch(r"3\.\d{1,2}(\.\d{1,3})?", value):
        return "give a Python 3 version as X.Y or X.Y.Z, e.g. 3.11 (empty: not stated)"
    return None


def _platform_problem(value: str) -> str | None:
    if not value:
        return None
    try:
        compat.platform(value)
    except compat.PlatformError as exc:
        return str(exc)
    return None


def _places(root: str) -> tuple[list[str], list[str]]:
    """The environments and requirement files of the project, relative to its root ('/' separators)."""
    found = discover(root)
    rel = [(kind, rel_path(os.path.relpath(p, root))) for kind, p in found]
    return [p for k, p in rel if k == "venv"], [p for k, p in rel if k in ("requirements", "pyproject", "lockfile")]


def _old_pairs(root: str) -> dict[str, list[str]]:
    """init --force keeps the pairing already in settings.toml as the default answer."""
    try:
        cfg, _ = load_config(root)
    except ConfigError:
        return {}
    return dict(cfg.environments)


def _pair_problem(root: str, env: str, envs: list[str]) -> str | None:
    if not env:
        return "give it as ENV=FILE[,FILE], e.g. .venv=requirements.txt"
    if env not in envs and not os.path.isdir(os.path.join(root, env)):
        return f"no environment {env} in the project" + (f" (found: {', '.join(envs)})" if envs else "")
    return None


def _file_problem(root: str, given: str) -> str | None:
    path = rel_path(given)
    if os.path.isabs(path) or ".." in path.split("/") or not os.path.isfile(os.path.join(root, path)):
        return f"no file {path} in the project (give it relative to the project root)"
    return None


def _picked(given: str, files: list[str]) -> str:
    given = given.strip()
    return files[int(given) - 1] if given.isdigit() and 1 <= int(given) <= len(files) else rel_path(given)


def _picks_problem(root: str, answer: str, files: list[str]) -> str | None:
    for given in (g.strip() for g in answer.split(",") if g.strip()):
        if given.isdigit():
            if not 1 <= int(given) <= len(files):
                return f"{given}: give a number from 1 to {len(files)}"
        elif problem := _file_problem(root, given):
            return problem
    return None


def _init(args: argparse.Namespace) -> int:
    root = store.project_root([args.path])
    path = os.path.join(store.folder(root), store.SETTINGS)
    if os.path.isfile(path) and not args.force:
        with open(path, encoding="utf-8") as fh:
            if store.AUTO_MARK not in fh.read():
                print(f"vulniproof: error: {path} exists: edit it, or give --force to answer again", file=sys.stderr)
                return EXIT_ERROR
    venv_python = next((v for d in (".venv", "venv", "env") if (v := horizon.venv_python(os.path.join(root, d)))), None)
    answers = {
        "main_branch": args.main_branch or store.default_main_branch(root),
        "python": args.python if args.python is not None else (venv_python or ""),
        "platform": args.platform if args.platform is not None else "",
        "test_command": args.test_command if args.test_command is not None else "",
        "commit": args.commit or "records",
    }
    for key, check in (("python", _python_problem), ("platform", _platform_problem)):
        if (problem := check(answers[key])) and not sys.stdin.isatty():
            print(f"vulniproof: error: --{key} {answers[key]!r}: {problem}", file=sys.stderr)
            return EXIT_ERROR
    envs, files = _places(root)
    pairs = _old_pairs(root) if args.force else {}
    for given in args.pair:
        env, _, listed = given.partition("=")
        chosen = [f for f in listed.split(",") if f.strip()]
        problem = _pair_problem(root, rel_path(env), envs) or next(
            (p for f in chosen if (p := _file_problem(root, f))), None
        )
        if problem:
            print(f"vulniproof: error: --pair {given!r}: {problem}", file=sys.stderr)
            return EXIT_ERROR
        pairs[rel_path(env)] = sorted({rel_path(f) for f in chosen})
    print(f"Project folder: {store.folder(root)}")
    if sys.stdin.isatty() and not args.yes:
        print("Your answers are the ground truth for every run (Enter keeps the value in brackets).")
        answers["main_branch"] = _ask("Main branch (holds the baseline scan)", answers["main_branch"])
        answers["python"] = _ask("Python the project runs on (e.g. 3.11, empty: not stated)", answers["python"],
                                 _python_problem)  # fmt: skip
        answers["platform"] = _ask(
            f"Platform it runs on ({', '.join(compat.NAMED)}; empty: this machine)", answers["platform"],
            _platform_problem,
        )  # fmt: skip
        answers["test_command"] = _ask(
            "Command that runs the project's tests (run only by 'fix dry-run --run-tests')", answers["test_command"]
        )
        print("What of vulniproof/ is committed? records = readable reports, run.json, settings, matrix and decisions")
        print("  (raw JSON and logs stay here); all = everything; none = nothing (local only).")
        print("  A public repository: committed reports show which known vulnerabilities are still open.")
        answers["commit"] = _ask(
            "Commit choice (records / all / none)", answers["commit"],
            lambda v: None if v in store.GITIGNORE else "records, all or none",
        )  # fmt: skip
        if envs and files:
            print("Which requirement files belong to which environment? The dependency matrix uses this: a package")
            print("  installed in an environment but in none of its files is 'installed, not declared'.")
            print("  Requirement files found: " + ", ".join(f"{n}) {f}" for n, f in enumerate(files, 1)))
            for env in envs:
                picked = _ask(
                    f"Files of {env} (numbers or paths, comma-separated; empty: every file)",
                    ", ".join(pairs.get(env, [])),
                    lambda v: _picks_problem(root, v, files),
                )  # fmt: skip
                chosen = sorted({_picked(f, files) for f in picked.split(",") if f.strip()})
                if chosen:
                    pairs[env] = chosen
                else:
                    pairs.pop(env, None)
    try:
        Project(**{k: v for k, v in answers.items() if k != "commit"})
    except ValueError as exc:
        print(f"vulniproof: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    os.makedirs(store.folder(root), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(
            store.settings_text(
                main_branch=answers["main_branch"],
                python=answers["python"],
                platform=answers["platform"],
                test_command=answers["test_command"],
                commit=answers["commit"],
                environments=pairs,
            )
        )
    with open(os.path.join(store.folder(root), ".gitignore"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(store.GITIGNORE[answers["commit"]])
    store.write_folder(root, answers["commit"])
    print(f"Wrote {store.FOLDER}/{store.SETTINGS}, {store.FOLDER}/.gitignore ({answers['commit']}), "
          f"{store.FOLDER}/{store.README}")  # fmt: skip
    for env, chosen in sorted(pairs.items()):
        print(f"  {env}: {', '.join(chosen)}")
    if unpaired := [e for e in envs if e not in pairs]:
        print(f"  checked against every requirement file: {', '.join(unpaired)}")
    if answers["commit"] != "none":
        print("If this repository is public, committed reports show which known vulnerabilities are still open.")
    print(f"Next: on the main branch ({answers['main_branch']}): vulniproof scan, then vulniproof advise.")
    return EXIT_OK
