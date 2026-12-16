"""Planted bugs (plan R18): can the test suite detect a malfunction? Each mutant changes one line of the code
that decides something (policy, merge, the pickle reader, the code and env checks, report escaping); the
suite must fail on it. Runs on any OS (mutmut needs fork, so not on Windows); not part of the normal suite.

    python tests/mutants.py            # all mutants, prints the score; exit 1 below the 80 % target
    python tests/mutants.py 3 7        # only mutants 3 and 7

Each mutant runs in a temporary copy of src/ and tests/, never in the working tree."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGET = 0.80

# (file under src/vulniproof, exact text, replacement, what the bug would do)
MUTANTS: list[tuple[str, str, str, str]] = [
    ("policy.py", 'f.policy = "overdue" if today > deadline else "due"',
     'f.policy = "overdue" if today >= deadline else "due"', "overdue one day early"),
    ("policy.py", 'if f.malicious or f.policy == "exception-expired":', 'if f.policy == "exception-expired":',
     "malicious package no longer fails"),
    ("policy.py", "return f.severity.rank >= Severity(fail_on.upper()).rank",
     "return f.severity.rank > Severity(fail_on.upper()).rank", "fail_on high ignores high"),
    ("policy.py", "due.append(max(start, added or start) + dt.timedelta(days=days.kev))",
     "due.append(min(start, added or start) + dt.timedelta(days=days.kev))", "KEV clock from the wrong date"),
    ("policy.py", "deadline = min(due)", "deadline = max(due)", "latest deadline wins"),
    ("policy.py", 'f.policy = "excepted" if exc.expires >= today else "exception-expired"',
     'f.policy = "excepted" if exc.expires > today else "exception-expired"', "exception ends a day early"),
    ("policy.py", "    if exc.package is not None and normalize(exc.package) != f.package:\n        return False\n",
     "", "exception for one package covers all"),
    ("policy.py", 'pol.notes.append(f"exception for {exc.id} ignored: {f.package} {f.version} is malicious")\n'
     "                continue", 'pol.notes.append("")', "malicious package can be excepted"),
    ("policy.py", "if issue.code in failing:", "if issue.code not in failing:", "AI fail_on inverted"),
    ("merge.py", 'for prefix in ("CVE-", "GHSA-"):', 'for prefix in ("GHSA-", "CVE-"):', "GHSA id before CVE"),
    ("merge.py", "if sev.rank > f.severity.rank:", "if sev.rank < f.severity.rank:", "lowest severity kept"),
    ("merge.py", 'if vid.startswith("MAL-"):\n                f.malicious = True', "pass", "malicious flag lost"),
    ("merge.py", "if published and (f.published is None or published < f.published):",
     "if published and (f.published is None or published > f.published):", "latest publication date kept"),
    ("ai/pickles.py", "for i in range(len(parts), 0, -1):", "for i in range(len(parts), 1, -1):",
     "top-level dangerous modules (os, nt, subprocess) missed"),
    ("ai/pickles.py", "if not _is_stub(self.stack[-1]) or not isinstance(args, tuple):\n"
     '            raise pickle.UnpicklingError("REDUCE on something that is not an imported global")',
     "pass", "REDUCE may call anything"),
    ("ai/pickles.py", "self.source.skip(count * size)", "self.source.skip(count)", "joblib arrays misread"),
    ("ai/pickles.py", "if self.ops[0] > MAX_OPS:", "if self.ops[0] > MAX_OPS * 1000:", "opcode cap gone"),
    ("ai/pickles.py", 'if name == "NumpyArrayWrapper" and module.endswith("numpy_pickle"):',
     'if name == "NumpyArrayWrapper" and module.endswith("numpy_pickles"):', "joblib arrays not recognised"),
    ("ai/code.py", "if isinstance(rev, str) and _HEX40.fullmatch(rev):",
     "if isinstance(rev, str) and _HEX40.match(rev):", "a revision starting with 40 hex characters counts as pinned"),
    ("ai/code.py", 'if _const(_kw(node, "trust_remote_code")) is True:',
     'if _const(_kw(node, "trust_remote_code")) is False:', "trust_remote_code=True missed"),
    ("ai/code.py", "elif _const(weights) is False:", "elif _const(weights) is True:", "weights_only=False missed"),
    ("ai/code.py", 'if name in PICKLE_LOADS or (name == "numpy.load" and _const(_kw(node, "allow_pickle")) is True):',
     "if name in PICKLE_LOADS:", "numpy.load(allow_pickle=True) missed"),
    ("ai/local.py", "    return not PLACEHOLDER.match(value.strip())", "    return False",
     "real values in .env.example missed"),
    ("ai/local.py", "if rel in tracked:", "if rel not in tracked:", "committed .env missed"),
    ("ai/local.py", 'if cfg.model_pinning == "off":', 'if cfg.model_pinning == "warn":', "model_pinning ignored"),
    ("output/markdown.py", '.replace("|", r"\\|")', "", "pipes break the report table"),
    ("output/markdown.py", '_CONTROL.sub(" ", text).replace(', "text.replace(", "line breaks break the report table"),
    ("ai/a1.py", "limit = 2 if len(b) >= 10 else 1 if len(b) >= 5 else 0",
     "limit = 2 if len(b) >= 10 else 0", "one-letter look-alikes missed"),
    ("ai/a1.py", "if rest_a and rest_b and head_a == head_b:", "if False:", "pytest-env reported as pytest-cov"),
    ("decisions.py", '[git, "config", "user.name"]', '[git, "config", "user.email"]', "e-mail recorded as 'by'"),
    # 0.1.0rc2 (2026-12-12): the code added after rc1 that decides a recommendation or a verdict
    ("advise.py", "or r.yanked or parsed <= cur", "or parsed <= cur", "yanked release offered as a step"),
    ("advise.py", "parsed <= cur or", "parsed < cur or", "the installed version offered as the step"),
    ("advise.py", "(parsed.is_prerelease and not prereleases)", "False", "pre-release offered as a step"),
    ("advise.py", "return max(lows) if lows else None", "return min(lows) if lows else None",
     "floor below the version that fixes every advisory"),
    # Not planted: `if rel.yanked:` in Engine.usable and the `not r.yanked` filters of _candidates / move_dependency
    # are two nets over the same rule; removing one alone changes nothing a test can see (equivalent mutant).
    # Removing the _candidates one is still caught (test_yanked_and_prerelease_versions_are_never_candidates).
    ("advise.py", "if w.python and not compat.python_ok(rel, w.python):", "if False:",
     "release that needs a newer Python recommended"),
    ("advise.py", "if hold and not compat.fits(hold, version):", "if False:", "matrix hold ignored"),
    ("advise.py", "if all(compat.fits(r.specifier, version) for r in limits):",
     "if any(compat.fits(r.specifier, version) for r in limits):", "limit of one installed dependent ignored"),
    ("advise.py", 'c <= cur or r.get("isEol") is True', 'c < cur or r.get("isEol") is True',
     "the running Python offered as an upgrade"),
    ("advise.py", "(eol_day and eol_day <= today)", "(eol_day and eol_day < today)",
     "resource whose end of life is today not marked EOL"),
    ("compat.py", "return SpecifierSet(rel.requires_python).contains(full, prereleases=True)", "return True",
     "Requires-Python ignored"),
    ("compat.py", "if any(t & supported for t in rel.wheels):", "if rel.wheels:",
     "wheel for another platform accepted"),
    ("compat.py", "if ra[0] != rb[0] or (ra[0] == 0 and ra[1] != rb[1]):", "if ra[0] != rb[0]:",
     "0.x minor move not called MAJOR"),
    ("deps.py", "if r.applies and r.fix_fits is False:", "if False:", "BLOCKED BY never reported"),
    ("horizon.py", "elif review_by < today:", "elif review_by <= today:", "matrix NOT READY on its review day"),
    ("horizon.py", "if finalized is None:", "if False:", "matrix not finalized but ready"),
    ("horizon.py", 'out.status = "STALE" if age > stale_after else "WATCH"',
     'out.status = "STALE" if age < stale_after else "WATCH"', "STALE and WATCH swapped"),
    # 0.1.0rc3 (2026-12-13): the project folder, settings as ground truth and the progress log
    ("store.py", '"--", ".", f":(exclude){FOLDER}")', '"--", ".")',
     "the run's own files mark every later run as uncommitted changes"),
    ("store.py", "is_main=branch == main_branch,", "is_main=branch != main_branch,",
     "the main branch not recognised as the baseline"),
    ("store.py", '"runs/*/*.json\\n!runs/*/run.json\\nruns/*/*.log\\n"', '"runs/*/*.json\\nruns/*/*.log\\n"',
     "run.json not committed with the commit choice records"),
    ("store.py", 'value = f"<outside the project>/{os.path.basename(value)}"', "value = value",
     "local folder names written into a committed run.json"),
    ("store.py", 'return os.environ.get(NO_STORE_ENV, "").strip() not in ("", "0")',
     'return os.environ.get(NO_STORE_ENV, "").strip() in ("", "0")', "VULNIPROOF_NO_STORE inverted"),
    ("store.py", "        if not os.path.exists(path):\n            with open(",
     "        if True:\n            with open(", "a settings file or README the user wrote is overwritten"),
    ("store.py", "git = git_facts(scanned, ground.main_branch)", "git = git_facts(root, ground.main_branch)",
     "an audit with --store loses the scanned branch and commit"),
    ("targets/discover.py", "or is_store(full)", "or False", "the project folder's own reports scanned as targets"),
    ("cli.py", "if store.AUTO_MARK not in fh.read():", "if False:", "init overwrites settings a person wrote"),
    ("cli.py", "python, platform = cfg.project.python or None, cfg.project.platform or None",
     "python, platform = None, None", "settings.toml python / platform ignored (ground truth lost)"),
    ("progress.py", "logging.StreamHandler(sys.stderr)", "logging.StreamHandler(sys.stdout)",
     "progress lines mixed into the report on stdout"),
    ("progress.py", "while not stop.wait(HEARTBEAT):", "while not stop.wait(HEARTBEAT * 1000):",
     "no 'still working' line during a long wait"),
    ("output/markdown.py", 'fence = "`" * (longest + 1)', 'fence = "`"', "a backtick in a path breaks the code span"),
    ("register.py", "        if dirty:\n            out.not_confirmed.append(e.id)\n            continue\n", "",
     "a run with uncommitted changes marks ids fixed (not evidence)"),
    ("register.py", 'if all(f.policy == "excepted" for f in found):', 'if any(f.policy == "excepted" for f in found):',
     "an exception in one place makes the id accepted risk everywhere"),
    ("register.py", "if names & {e.id, *e.aliases}:", "if f.id == e.id:",
     "the same id under another name becomes a second entry"),
    ("register.py", 'if key in by_entry or e.status == "fixed":', "if key in by_entry:",
     "a fixed id gets a new 'fixed' event every run"),
    ("register.py", "out.setdefault(i, name)", "out[i] = name", "evidence before = the oldest run, not the newest"),
    ("register.py", "if not isinstance(rec, dict) or (rec.get(\"git\") or {}).get(\"branch\") != main_branch:",
     "if not isinstance(rec, dict):", "a feature-branch run counts as evidence on main"),
    ("cli.py", "    if register.same(before, entries):\n", "    if False:\n",
     "the register is rewritten by every run (noise in every commit)"),
    ('fix.py', '            if a.package == b.package:\n', '            if False:\n',
     'the same package in two places becomes two fixes (one place left vulnerable)'),
    ('fix.py', 'not g.places or (a.place in g.places and b.place in g.places)', 'True',
     'a group joins packages of different environments'),
    ('fix.py', 'ready = [p for p in todo if needs[p] <= set(done)] or todo[:1]', 'ready = todo[:1]',
     'fix order ignores what needs what'),
    ('fix.py', 'records.sort(key=lambda r: (not r.kev, -_rank(r.severity), -len(r.ids), r.packages))',
     'records.sort(key=lambda r: r.packages)',
     'KEV and severity no longer first'),
    ('fix.py', 'if vr is None or vr in used:', 'if True:',
     'a fix record changes its number in every plan'),
    ('fix.py', 'accepted = [i for i in imp.ids if status.get(i) == "accepted risk"]', 'accepted = []',
     'an accepted risk is planned as a fix'),
    ('fix.py', '    if _run_git(root, "status", "--porcelain", "--untracked-files=normal").stdout.strip():\n',
     '    if False:\n',
     'fix start carries uncommitted changes onto the fix branch'),
    ('fix.py', '    if existing := branches(root, vr):\n', '    if existing := []:\n',
     'a fix record can be started twice'),
    ('register.py', '            e.fix = next((fixes[n] for n in (e.id, *e.aliases) if n in fixes), None)\n', '',
     'the register never shows an id as being fixed'),
    # VP-110 fix dry run / apply (BR-42, BR-44)
    ('fixrun.py', 'over = total is None or total > limit_mb * MB', 'over = total is not None and total > limit_mb * MB',
     "an unlisted download size passes the limit"),
    ('fixrun.py', 'over = total is None or total > limit_mb * MB', 'over = total is None or total > limit_mb * MB * 2',
     "the download limit doubled"),
    ('fixrun.py', '    build_env = build_env or run_tests\n', '', "--run-tests without an environment: no tests"),
    ('fixrun.py', 'if not names & before and not names & record_ids', 'if False', "a new id passes the dry run"),
    ('fixrun.py', 'pr.ids_left = sorted(i for i, names in found.items() if names & record_ids)', 'pr.ids_left = []',
     "the record's ids still found pass"),
    ('fixrun.py', '    if d.verdict != "GO":\n', '    if False:\n', "apply after a STOP"),
    ('fixrun.py', '    if d.commit != head:\n', '    if False:\n', "apply on another commit"),
    ('fixrun.py', 'if not _same(at, old) and not _same(at, new):', 'if False:',
     "a pin at another version rewritten"),
    ('fixrun.py', '    if build_env and inside(home, root):\n', '    if False:\n',
     "candidate environment inside the project"),
    ('fixrun.py', '    return [p for p in paths if not p.replace("\\\\", "/").startswith(own)]', '    return []',
     "uncommitted changes outside the record pass"),
    ('fixrun.py', '        if not keep_env:\n', '        if False:\n', "candidate environment left behind"),
    ('cli.py', 'limit = cfg.project.download_limit_mb if args.download_limit_mb is None else args.download_limit_mb',
     'limit = cfg.project.download_limit_mb', "--download-limit-mb ignored"),
    ('fixrun.py', 'set(changes) - set(left)', 'set(changes)', "a package with no wheel listed again and again"),
    ('fixrun.py', '            _drop_empty(os.path.dirname(target), stop=os.path.dirname(home))', '            pass',
     "empty folders left in the cache"),
    # 0.2.0: a pinned package that needs the moved one moves too, also in a requirement file (VerifyVision-Pro)
    ('advise.py', '{d: None for d in w.installed if d not in w.unpinned}', '{}',
     "requirement file: what needs the package is not checked"),
    ('advise.py', 'tries = tries[:TRY_DEPENDENT]', 'tries = tries[:TRY_MOVE]', "a dependent far behind is not found"),
    # 0.2.0 VP-111: verify and restore
    ('fixverify.py', 'return ("ROLLBACK" if out["still_open"] or out["new_in_moved"] else "KEEP"), out',
     'return "KEEP", out', "verify always says KEEP"),
    ('fixverify.py', 'if names & seen or names & before or names & set(rec.ids):',
     'if names & seen or names & set(rec.ids):', "an id open before counted as new"),
    ('fixverify.py', 'where = [w for w in f.get("locations") or [] if w not in left_alone]',
     'where = list(f.get("locations") or [])', "an environment the fix did not move counted against it"),
    ('fixverify.py', 'if rid in _names(f) and normalize(f.get("package") or "") in moved]', 'if rid in _names(f)]',
     "the same id in a package not moved counted as still open"),
    ('fixverify.py', 'if _is_ancestor(root, fix_commit, m) and not _is_ancestor(root, fix_commit, f"{m}^1"):',
     'if False:', "the merge of the fix not found (reverts the fix commit only)"),
    ('fixverify.py', '":(exclude)vulniproof")\n    if changed:', '":(exclude)vulniproof")\n    if False:',
     "verify / restore with changes outside vulniproof/"),
    ('fixverify.py', '            fix._run_git(root, "branch", "-D", branch)\n', '            pass\n',
     "a failed revert leaves its branch behind"),
    ('fixverify.py', '    _git(root, "checkout", "HEAD", "--", rel)  # the record folder stays', '    pass  #',
     "restore deletes the record folder (the evidence)"),
    ('fixverify.py', '    if extra:\n', '    if False:\n', "restore --install leaves what the fix added"),
    ('fixrun.py', 'fh.write(fixverify.rollback_text(vr, rec, out))', 'fh.write("")', "rollback.md empty"),
    ('fixverify.py', '    if head.stdout.strip() != main_branch:', '    if False:',
     "verify / restore off the main branch"),
    ('fixverify.py', 'if fix._run_git(root, "diff", "--cached", "--quiet").returncode != 0:', 'if False:',
     "restore commits what was staged"),
    ('fixrun.py', '        if over and not build_env:\n            size_note +=',
     '        if False:\n            size_note +=', "over the limit without --build-env: pass with no reason why"),
    # found on CIP, 2026-12-15
    ('fixrun.py', 'if pr.new_ids and kind == "requirement file":', 'if False:',
     "an old id in an indirect package stops every fix"),
    ('fixrun.py', 'pr.new_ids = [i for i in pr.new_ids if not found[i] & open_now]', 'pr.new_ids = []',
     "a new id in an indirect package passes"),
    ('fixrun.py', 'open_now = {n for f in now.findings for n in (f.id, *f.aliases)}', 'open_now = set(found)',
     "the file as it is now is not looked at"),
    ('fixrun.py', '"--no-input", "--python-version", python,', '"--no-input", "--quiet", "--python-version", python,',
     "a dry run STOP does not say what clashes"),
    ('advise.py', '"--no-input", "--python-version", w.python', '"--no-input", "--quiet", "--python-version", w.python',
     "advise's proof 'no' does not say what clashes"),
    ('pipargs.py', 'lines = _clashing(lines) or lines', 'lines = list(lines)', "the real clash lost among 100 causes"),
    # found on ask-a-question, 2026-12-16
    ('pipargs.py', 'return [sys.executable, "-P", "-m", "pip"]', 'return [sys.executable, "-m", "pip"]',
     "a pip.py in the scanned project runs"),
    ('pipargs.py', 'return [sys.executable, "-P", "-c", _PIP_FOR, json.dumps(want)]',
     'return [sys.executable, "-c", _PIP_FOR, json.dumps(want)]', "a pip.py in the project runs, other platform"),
    ('pipargs.py', 'if all(want[k] == here.get(k) for k in asked):', 'if True:',
     "a requirement's conditions read for this machine, not the target"),
    ('fixrun.py', '        if plat.foreign:\n', '        if False:\n', "the dry run ignores the platform setting"),
    ('fixrun.py', 'plat = here if kind == "environment" else target_platform', 'plat = target_platform',
     "an environment on this machine resolved for another platform"),
    ('fixrun.py', 'if not plat.runs_here:', 'if False:', "a candidate environment from another platform's files"),
    ('fixrun.py', '            if problems:\n                pr.steps',
     '            if False:\n                pr.steps', "GO for a file apply cannot change"),
    ('fixrun.py', 'if not SpecifierSet(moved).contains(new, prereleases=True):', 'if False:',
     "a line written that does not allow the fixed version"),
    ('fixrun.py', 'elif Version(clauses[low[0]].strip()[2:].strip()) < Version(new):', 'elif False:',
     "a range that still allows the affected version"),
    ('fixrun.py', '            if hashed:\n', '            if False:\n', "old hashes kept for the new version"),
    ('fixrun.py', 'if kind != "requirements":', 'if False:', "a requirement line added to pyproject.toml"),
]  # fmt: skip


def snapshot(dest: Path) -> Path:
    """One copy of src/ and tests/ taken at the start: edits made while the mutants run cannot leak in."""
    shutil.copytree(ROOT / "src", dest / "src", ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copytree(ROOT / "tests", dest / "tests", ignore=shutil.ignore_patterns("__pycache__"))
    # the files outside src/ and tests/ that the tests read
    for name in ("pyproject.toml", "requirements-runtime.txt", "requirements-dev.txt", ".pre-commit-hooks.yaml"):
        shutil.copy(ROOT / name, dest)
    return dest


def run(base: Path, mutant: tuple[str, str, str] | None) -> tuple[int, float]:
    """pytest's exit code on a copy of `base` with the mutant applied (None: unchanged)."""
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp) / "w"
        shutil.copytree(base, work)
        if mutant:
            file, old, new = mutant
            target = work / "src" / "vulniproof" / file
            text = target.read_text(encoding="utf-8")
            if text.count(old) != 1:
                raise SystemExit(f"mutant text not found exactly once in {file}: {old[:60]!r}")
            target.write_text(text.replace(old, new), encoding="utf-8")
        env = {**os.environ, "PYTHONPATH": str(work / "src"), "VULNIPROOF_FUZZ": "40"}
        start = time.monotonic()
        proc = subprocess.run(
            [sys.executable, "-m", "pytest", "-x", "-q", "-p", "no:cacheprovider", "tests"],
            cwd=work, env=env, capture_output=True, text=True, check=False,
        )  # fmt: skip
        return proc.returncode, time.monotonic() - start


def main(argv: list[str]) -> int:
    chosen = [int(a) for a in argv] or list(range(1, len(MUTANTS) + 1))
    with tempfile.TemporaryDirectory() as tmp:
        base = snapshot(Path(tmp) / "base")
        code, secs = run(base, None)
        if code != 0:
            print(f"the unchanged suite fails (pytest exit {code}): fix it first")
            return 2
        print(f" 0 baseline passes {secs:5.0f}s", flush=True)
        caught = errors = 0
        for i in chosen:
            file, old, new, what = MUTANTS[i - 1]
            code, secs = run(base, (file, old, new))
            # exit 1 = a test failed (caught); 2+ = interrupted / collection error: not a catch
            label = "caught " if code == 1 else "MISSED " if code == 0 else f"ERROR {code}"
            caught += code == 1
            errors += code not in (0, 1)
            print(f"{i:2} {label} {secs:5.0f}s  {file}: {what}", flush=True)
    score = caught / len(chosen)
    print(f"caught {caught} of {len(chosen)} planted bugs ({score:.0%}; target {TARGET:.0%}); errors {errors}")
    return 0 if score >= TARGET and not errors else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
