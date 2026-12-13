# The project folder `vulniproof/`

Every project keeps its own vulnerability history in **one folder at its root, `vulniproof/`**. The scans, the
dependency matrix, the accepted risks and your answers about the project live there, next to the code. So:

- projects never mix: each repository has its own history;
- the evidence of a fix travels with the code: the branch, the pull request, the merge;
- everyone on the team can see what was found, what was fixed, on which branch and commit, and how.

This page is written as steps with the exact commands and what you should see, so a person and a program (a
CI job, a coding agent) can follow the same text. Commands are the same on Windows, Linux and macOS.

## 1. Set it up once: `vulniproof init`

Run it in the project (any folder of a git repository: the folder goes to the repository's top level).

```bash
vulniproof init
```

It asks five questions, then one per virtual environment it finds; Enter keeps the value in brackets. Your answers are stored in
`vulniproof/settings.toml` and are the **ground truth for every run**: vulniproof uses them instead of
guessing, and every run records the values it used.

| Question | Example | Used for |
| --- | --- | --- |
| Main branch | `main` | The branch that holds the baseline scan; runs on it are marked as the baseline |
| Python the project runs on | `3.11` | `advise`: which versions fit (without it: a virtual environment's Python, else vulniproof's own) |
| Platform it runs on | `linux-x86_64` | `advise`: which wheels exist (without it: this machine) |
| Command that runs the tests | `pytest -q` | Recorded for people and coding agents; vulniproof never runs it |
| Commit choice | `records` | What of `vulniproof/` is committed (section 4) |
| Requirement files of each environment | `.venv-hybrid`: `hybrid/requirements.txt, hybrid/requirements-dev.txt` | The dependency matrix: a package installed in that environment but in none of its files is *installed, not declared* |

The last question lists the requirement files it found with numbers; answer with numbers or paths. An environment
left empty is checked against every requirement file of the project. The answers go to `[environments]`:

```toml
[environments]
".venv" = ["requirements.txt"]
".venv-hybrid" = ["hybrid/requirements-dev.txt", "hybrid/requirements.txt"]
```

Without a terminal (CI, a script, an agent) nothing is asked: give the answers as flags.

```bash
vulniproof init --yes --main-branch main --python 3.11 --platform linux-x86_64 --test-command "pytest -q" --commit records   --pair .venv=requirements.txt --pair .venv-hybrid=hybrid/requirements.txt,hybrid/requirements-dev.txt
```

Expected: `Wrote vulniproof/settings.toml, vulniproof/.gitignore (records), vulniproof/README.md`.
A second `init` does not overwrite your answers (edit the file, or give `--force`).

You can skip `init`: the first `scan` creates the folder with default settings, marked as automatic; a later
`init` replaces them. If your settings are already in `pyproject.toml` (`[tool.vulniproof]`) or
`vulniproof.toml`, no `settings.toml` is created, so yours are never shadowed.

## 2. What is in the folder

```text
vulniproof/
  README.md        how to read this folder (for the team)
  settings.toml    your answers + policy
  .gitignore       from the commit choice (the project's own .gitignore is never changed)
  matrix.toml      the dependency matrix (you make it, section 3 step 2)
  decisions.json   accepted risks and the install guard's records
  runs/
    20261213-101530Z_scan_main_402b568/
      run.json        what was scanned and found (below)
      scan.md         the readable report
      scan.json       the full report (schema findings/v1)
      vulniproof.log  the detailed log: every file read, every source asked, durations
    20261213-102011Z_advise_main_402b568/
      run.json  advise.md  advise.json  vulniproof.log
```

A run folder is named `<UTC date-time>_<command>_<branch>_<first 7 characters of the commit>` and is never
overwritten. `scan` and `advise` save a run; `check` and `sbom` do not.

**`run.json`** (schema `vulniproof-run/v1`, `src/vulniproof/schemas/run-v1.schema.json`):

| Field | What it holds |
| --- | --- |
| `tool_version`, `command`, `arguments` | What ran (paths inside the project are relative to its root) |
| `started`, `finished`, `seconds` | When, and how long |
| `git.branch`, `git.commit`, `git.dirty` | The branch and full commit; `dirty: true` = files changed outside `vulniproof/` |
| `git.main_branch`, `git.is_main`, `git.origin_main` | The baseline branch, whether this run is on it, the commit of `origin/<main>` |
| `ground_truth` | The values used: main branch, Python, platform, test command |
| `exit_code`, `counts` | 0 / 1 / 2, and findings by severity plus KEV, malicious, check results, not checked |
| `findings` | Each finding: id, aliases, package, version, severity, KEV, malicious, next fixed version, where |
| `errors`, `reports` | What failed, and the files of this run |

A run from a working tree with uncommitted changes (`dirty: true`) is kept, but it is **not evidence of a fix**:
commit first, then scan.

## 3. The cycle: baseline, fix, evidence, verify

### Step 1. Baseline on the main branch (the *before*)

```bash
git switch main && git pull
vulniproof scan
vulniproof advise
```

While it runs you see each step, every place read, each package `advise` looks at, and a
"still working" line during a long wait. At the end:

```text
Findings: Critical 0 | High 6 | Medium 9 | Low 4 | Unknown 0 | KEV 0 | Malicious 0
Policy: nothing breaks the policy (fail_on deadline)
Saved:    .../vulniproof/runs/20261213-101530Z_scan_main_402b568/
          scan.md, scan.json, run.json, vulniproof.log
Next:     open .../scan.md (VS Code: Ctrl+Shift+V); read Malicious, KEV, Critical and High first; ...
Exit 0:   nothing breaks the policy
```

Read `scan.md` in this order: **Malicious** (remove now), **KEV = yes** (exploited: first), the
`pickle-runs-code` check (do not load that file), **Critical and High** by EPSS, then **Fix order**.
`advise.md`, "Recommended versions", is the plan: the version to move each package to, what must move with
it, and pip's proof that the set installs together.

Commit the run folders on main (with the default commit choice the raw JSON and the logs stay local).

### Step 2. The dependency matrix (before the first fix)

```bash
vulniproof advise --write-matrix vulniproof/matrix.toml
```

It writes a draft: the groups of packages that must move together, found from the project's own pins and
dependencies. Check it, add what you know (holds, services such as the database and their versions), then set
`finalized = <today>` and commit it. Until then every report marks the matrix **NOT READY**.

### Step 3. Fix on a feature branch (the *after*)

```bash
git switch -c fix/pyarrow-23
# change the requirement or lock file to the recommended version, rebuild the environment
# run the project's own tests (the test_command in settings.toml)
git commit -am "pyarrow 18.1.0 -> 23.0.1 (CVE-2026-25087)"
vulniproof scan
```

This run, on a clean tree on the fix branch, is the evidence after the fix. Compare its `scan.md` (or the
`findings` in `run.json`) with the baseline run: the fixed findings are gone, and you check that no new ones
came in. Commit the run folder on the branch: the evidence goes into the pull request with the change.

### Step 4. Merge, then verify on main

After the pull request is merged:

```bash
git switch main && git pull
vulniproof scan
```

The new baseline run shows the fix on main. Commit it.

Planned for 0.2.0: `compare.md` written on a fix branch (finding by finding: FIXED / NEW / STILL OPEN against
the latest main baseline), and a team page `STATUS.md` plus a tracker `fixes.csv` (found → planned → fixed on
the branch → verified on main), written only by runs on the main branch, so merges never conflict.

## 4. What is committed: the commit choice

| Choice | Committed | Stays on the machine | For |
| --- | --- | --- | --- |
| `records` (default) | `settings.toml`, `README.md`, `matrix.toml`, `decisions.json`, each run's `run.json` and `.md` reports | `scan.json`, `advise.json`, `vulniproof.log` | Most private projects: the history without the bulk |
| `all` | Everything | Nothing | When the full reports must be kept in git |
| `none` | Nothing | Everything | A repository you do not own, a quick look, a public test |

The choice is `[store] commit` in `settings.toml`, written as `vulniproof/.gitignore`. Change it with
`vulniproof init --force --commit <choice>` or by editing both files.

**A public repository:** committed reports show which known vulnerabilities are still open, which helps an
attacker. Use `none` there, or `--no-store`, and keep the history in a private place.

## 5. Running without saving

- `--no-store` (or the environment variable `VULNIPROOF_NO_STORE=1`): nothing is written into the project.
  For a read-only audit, a repository you do not own, a pre-commit hook.
- `--store DIR`: the project root that holds `vulniproof/`, when the git top level is not the right place; also
  for an audit of a project you must not change (`--store C:\Tools\vulniproof-runs\<project>`): nothing is
  written into the project, and `run.json` still records the scanned project's branch and commit.
- `--report FORMAT=FILE` and `--output FILE` still write where you tell them, in addition.

## 6. Screen and log

| Option | Screen (stderr) | Log |
| --- | --- | --- |
| (none) | Steps, places, packages, waits, summary, report paths, next step, exit meaning | `vulniproof.log` in the run folder, at debug level with timestamps |
| `-v` | The above plus file-level detail | same |
| `-q` | Errors only | same |
| `--log FILE` | unchanged | also written to FILE |

The screen output goes to stderr, so a report on stdout (`--format json`) stays clean for scripts. No secret
value ever reaches the screen, a report or a log: the `.env` checks report key names only.

## 7. In CI

A CI job works on a fresh checkout that is thrown away, so a saved run is lost unless the job keeps it:

- keep it as a build artefact: upload `vulniproof/runs/` after the scan; or
- run with `--no-store` and upload the `--report` files, as in the [guide](guide.md#ci).

Commit runs to the repository from a person's machine (or a job that opens a pull request), on the branch
they belong to.

## 8. Moving from 0.1.0rc1 / rc2

The old files are still read: `vulniproof-decisions.json` and `vulniproof-matrix.toml` in the scanned folder
are used while `vulniproof/decisions.json` and `vulniproof/matrix.toml` do not exist. Move them with git so
their history stays:

```bash
git mv vulniproof-decisions.json vulniproof/decisions.json
git mv vulniproof-matrix.toml vulniproof/matrix.toml
```
