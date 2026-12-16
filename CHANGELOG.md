# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and versions follow [Semantic Versioning](https://semver.org/).

## 0.2.0 (2026-12-16)

The dependency matrix, the vulnerability register and fix records, from plan to verify and restore. It also fixes a
security fault of 0.1.0: please upgrade.

### Security

- A file in the scanned project could run as code. vulniproof starts pip for `advise`'s proof and for `install`;
  started from the project's folder, Python looked for pip in that folder first. 0.1.0 is affected. pip is now always
  started with Python's `-P` option, which leaves the current folder out.

### Added

- The dependency matrix, generated: every `scan` / `advise` of the whole project on the main branch writes
  `vulniproof/matrix.json` (schema `vulniproof-matrix/v1`) and `vulniproof/matrix.md`. Every package by
  environment and requirement file, flagged *declared*, *pulled in* (a declared package needs it), *environment
  tooling* (pip, setuptools, wheel), *on its own* (nothing declared needs it) or *not installed*; pins that
  differ from what is installed; every tie with its range and whether it holds (installed metadata, offline; PyPI
  for packages only in requirement files); move-together groups (tight ties, `advise`'s also-move sets, the team
  rules in `matrix.toml`); a header with git user, branch, commit, date, version and content hash. Committing it
  on main is its approval. A feature branch never changes it; a scan with the same content does not rewrite it.
  `run.json` records what the run did with it (`matrix`). When it is written again it lists what changed since the
  matrix on file, with that matrix's date and commit: packages added or removed, versions and pins changed, newly
  *on its own*, other flag changes, ties added or removed, ties that no longer hold, groups added, removed
  or changed (`changes` in matrix.json, a section in matrix.md, on screen, in the run note).
- The dependency matrix lays down, for every vulnerable package in every place, what its fix moves (`impacts`,
  section 5 of `matrix.md`): the open ids, the group, the safe target (`advise`'s smallest safe step, else OSV's
  fixed version, not checked), what moves with it, pip's proof, what the fix touches in the matrix (ties, pins,
  group members) and a readiness. A scan keeps the last `advise` result while the version is the same. The
  change list adds *vulnerability added*, *vulnerability closed* and *impact changed*. An install on main checks
  the advisories again before it updates the matrix.
- The vulnerability register: the same runs on main that write the matrix write `vulniproof/register.json`
  (schema `vulniproof-register/v1`) and `vulniproof/register.md`: every vulnerability id ever found on main, one
  status at a time: *open*, *being fixed* (a fix record VR-### is under way), *accepted risk* (an exception
  covers it in every place it is open) or *fixed* (gone from a run of a clean tree on main, with the last run
  that found it and the run that no longer does as evidence). Found again after a fix: *reopened*. A run with
  uncommitted changes never marks an id fixed. One id under another name stays one entry. Each id keeps its
  history of status changes. The same content is not rewritten. `run.json` records what the run did with it
  (`register`).
- `vulniproof fix plan` and `vulniproof fix start VR-###` (the first part of fix branches): `plan` groups the
  open vulnerabilities of the matrix on main into fix records `VR-###`, one per set of packages that must move
  together (matrix group, also-move pair, the same package in another place), ordered KEV, severity, number of
  ids, packages in fix order (a package another one needs first); accepted risks are left out and named; a record
  keeps its number while it covers the same packages. Written as `vulniproof/fixes/plan.json` (schema
  `vulniproof-fix-plan/v1`) + `plan.md`, on main only, offline. `start` (on main, clean tree, plan committed)
  creates the branch `fix/vuln-VR-###-<slug>` and `vulniproof/fixes/VR-###/` with `fix.json` (schema
  `vulniproof-fix/v1`) and `dependencies.md`; it commits nothing, never pushes or merges. The register shows the
  ids of a record as *being fixed* while its branch exists (local or origin).
- `vulniproof fix dry-run VR-###` and `vulniproof fix apply VR-###`: on the record's branch, the dry run takes every
  place of the record (environment or requirement file) as the matrix records it with the targets applied, lets
  pip resolve it (`--dry-run --report`, wheels only, the place's Python; a requirement file for the `platform` in
  `settings.toml`, an environment for this machine; a package with no wheel is left out and named), re-checks the resolved set (the record's ids must be gone, no id the project did not have before; for a
  requirement file, an id in a package it does not name is compared with the file as it is now, and named) and
  shows the download size from PyPI: **GO** or **STOP**, in `vulniproof/fixes/VR-###/dry-run.json` (schema
  `vulniproof-fix-dry-run/v1`) + `dry-run.md` + `dry-run.log`, bound to the commit. Nothing is downloaded and the
  project is not changed. `--build-env` also builds a virtual environment outside the project (the user's cache
  folder, or `--env-dir`; removed afterwards unless `--keep-env`), installs the resolved set with hashes and runs
  `pip check`; `--run-tests` also runs the project's `test_command` in it. A candidate environment is built only
  within the download limit: `download_limit_mb` in `settings.toml` (default 200 MB, `init` writes it) or
  `--download-limit-mb` for one run, `0` = never; above it (or when PyPI lists no size) nothing is downloaded and
  a warning on screen, in the log and in the record says how much is needed and how to raise the limit. `apply`
  needs a GO on the same commit: in the record's requirement files it moves a pin (`name==old` to `name==new`) and
  raises the lower limit of a range (`name>=old,<3` to `name>=new,<3`); a package the file does not declare gets a pin
  line. What it cannot change is already a STOP in the dry run, with what to do by hand: a range that does not allow
  the fixed version, a file with hashes, `pyproject.toml`, a lock file. It moves an
  environment only with `--install` (its `pip freeze` is kept outside the project first, the restore point),
  writes `apply.json` (schema `vulniproof-fix-apply/v1`) and `rollback.md` (the commit the fix started from, the
  pins before and after, the restore points, how to undo it) and makes the final commit on the fix branch. It
  never pushes or merges.
- `vulniproof fix verify VR-###` and `vulniproof fix restore VR-###`: on main after the fix is merged, `verify`
  checks that the fix commit is in main's history, runs a full scan (the register marks the ids *fixed*) and says
  **KEEP** (the record's ids are gone from the packages it moved, no new id there) or **ROLLBACK recommended**,
  naming each id; an id left only in an environment the fix did not move, and new ids in other packages, are
  named but not counted. Written as `verify.json` (schema `vulniproof-fix-verify/v1`) + `verify.md`; nothing is
  committed. `restore` creates `revert/vuln-VR-###` with a `git revert` of the fix's merge commit (or of the fix
  commit after a fast-forward, rebase or squash), keeps the record folder as evidence, writes `restore.json`
  (schema `vulniproof-fix-restore/v1`) and commits; a revert that does not apply cleanly changes nothing.
  `--install` also puts a moved environment back from its restore point. No git tags; never pushes or merges.

### Fixed

- `advise` on a requirement file without an environment now checks what needs the package too: each pinned
  package's own requirements come from PyPI (as the dependency matrix reads its ties). A package that pins the
  vulnerable one exactly moves with it (VerifyVision-Pro, 0.1.0 install test 2026-12-15: torch 2.0.1 -> 2.13.0 now
  names torchvision 0.15.2 -> 0.28.0, and pip proves the set; before, the proof failed with only a temporary file's
  line number as the reason). The search for such a version reads up to 80 releases, stopping at the first that fits.
- `advise` on screen: the pip proof line says how many recommended versions install with the rest and names each
  one that does not (it was `proof by pip: no, yes`).
- When pip cannot resolve a set, `advise` says which requirements clash (`conflict: torchvision 0.15.2 depends on
  torch==2.0.1 | ...`). 0.1.0 ran pip with `--quiet`, which leaves exactly those lines out, so the reason named only
  lines of a temporary file.
- `advise`'s proof for another platform or Python than this machine's: pip read the conditions of a requirement
  (`pywin32; platform_system == "Windows"`) for the machine it ran on, so a set for Linux planned on Windows asked for
  Windows-only packages and the proof said *not known*. pip now gets the target's values.
- `docs/guide.md` is stored with LF line endings again, like every other text file.

### Changed

- **Upgrade the whole team together.** 0.2.0 reads a 0.1.0 `settings.toml`, but 0.1.0 refuses one that 0.2.0
  wrote with an `[environments]` section (the requirement files of each environment, for the matrix). The new
  files (`matrix.json`, `register.json`, `fixes/plan.json`, `fix.json`, `dry-run.json`, `apply.json`,
  `verify.json`, `restore.json`) are public formats from this version: their schemas ship in the package
  (`vulniproof/schemas/*-v1.schema.json`); fields are only ever added, a change that is not an addition gets `/v2`.
- `test_command` in `settings.toml` is run by vulniproof only when asked, in `fix dry-run --run-tests` (it was
  recorded only).
- A feature branch is checked against the dependency matrix on main: every `scan` / `advise` of the whole
  project off main compares the branch with `vulniproof/matrix.json` as committed on main (`origin/<main>`,
  else the local branch) and says *not compatible* (with each reason: a package moved outside a range another
  one needs, a tie that no longer holds), *compatible, with warnings* or *compatible*. Saved in `run.json`
  (`branch_check`), shown with `--no-store` too. `--fail-incompatible` exits 1 when not compatible, for
  pre-commit and CI (recipes in the guide).
- `install` checks the resolved set against the dependency matrix before installing, for the environment it
  installs into: what it adds and moves, and each conflict with advice: an installed package that needs a moved
  one inside a range the install leaves (both named, with the range), a requirement-file pin it moves away from,
  a move-together group it splits. Advice only, the install goes ahead. On the main branch the matrix is
  updated after the install, with its change list.
- `init` asks which requirement files belong to each virtual environment (or `--pair ENV=FILE[,FILE]`) and keeps
  the answer in `settings.toml` `[environments]`. The coming dependency matrix uses it to mark a package installed
  in an environment but in none of its files as *installed, not declared*. An environment not named is checked
  against every requirement file. `init --force` keeps the pairing unless it is given again.

## 0.1.0 (2026-12-15)

The first full release: everything in 0.1.0rc1, rc2 and rc3 below, plus these fixes from testing on other
projects (the rc3 install test, the T1 rerun and a public data-science repository, T2).

### Fixed

- `scan` / `advise` with `--store DIR` (an audit that keeps the run outside the project) now record the scanned
  project's branch, commit and name in `run.json` and in the run folder's name; before, they read git in DIR and
  saved the run as `no-git`. The log names the scanned project and says that nothing is written there.
- `advise`: when pip could not prove a set, the proof note showed pip's long "Ignored the following versions that
  require a different python version" list and was cut off before pip's real reason. That list is now left out and
  long "from versions" lists are shortened, so the note names the package that blocks the proof (for example a
  package published as source only). Found on a public project (T2).
- A1 package names: `tensorboardX` (a real, widely used package) is no longer reported as a lookalike of
  `tensorboard`.

## 0.1.0rc3 (release candidate; date set when the maintainer tags it)

From the first test on another project (T1): every project now keeps its own history in a `vulniproof/` folder,
and vulniproof says what it is doing while it runs.

- **Project folder `vulniproof/`** at the project root (the git top level of the first path): `scan` and
  `advise` save every run in `vulniproof/runs/<UTC date-time>_<command>_<branch>_<commit>/` with the Markdown
  and JSON reports, `vulniproof.log` and `run.json` (schema `vulniproof-run/v1`, shipped as
  `schemas/run-v1.schema.json`: tool version, command, start and end, branch, full commit, uncommitted changes,
  the main branch and `origin/<main>`, the values used, exit code, counts and a compact list of findings). The
  folder is never scanned itself. `--no-store` (or `VULNIPROOF_NO_STORE=1`) saves nothing; `--store DIR` sets
  the project root. `check` and `sbom` do not save. Guide: `docs/project-folder.md`.
- **`vulniproof init`**: asks for the main branch, the Python and platform the project runs on, the test command
  and what is committed, and writes `vulniproof/settings.toml`, `vulniproof/README.md` and
  `vulniproof/.gitignore`. Without a terminal, or with `--yes`, the flags answer. The commit choice `records`
  (default) commits the readable reports, `run.json`, settings, matrix and decisions, and leaves the raw JSON and
  logs on the machine; `all` and `none` are the alternatives. The project's own `.gitignore` is never changed.
- **Settings as ground truth:** new `[project]` (`main_branch`, `python`, `platform`, `test_command`) and
  `[store]` (`commit`) tables. `advise` uses `python` and `platform` instead of assuming its own Python and this
  machine (`--python` / `--platform` override for one run); every run records the values it used. Settings are
  read from `vulniproof/settings.toml`, then `vulniproof.toml`, then `pyproject.toml`, in the scanned folder and
  then at the project root. The first run writes default settings only when the project has none.
- **Matrix and decisions in the folder:** `vulniproof/matrix.toml` and `vulniproof/decisions.json` (the install
  guard writes there). The rc1 / rc2 files `vulniproof-matrix.toml` and `vulniproof-decisions.json` are still
  read while the new ones do not exist.
- **Progress and summary** on stderr (stdout keeps only a report): each step, every place read with its package
  count, each package `advise` looks at and pip's proof, a "still working" line every 15 seconds during a long
  wait; at the end the totals, the saved run folder, every report path, what to read first and what the exit
  code means. `-q` shows only errors, `-v` adds detail, `--log FILE` writes the log there too. No secret value
  reaches the screen or a log.
- **Fixed:** a Windows path in the Markdown report showed `&#92;` instead of a backslash (inline code spans are
  now written as code, not escaped as table text).
- **Fixed:** when pip's proof could not run because a package is published as source only (for example pyspark),
  the report said the environment did not resolve; it now names the package without a wheel and says why.
- The pre-commit scan hook runs with `--no-store`, so a push leaves no new files.

## 0.1.0rc2 (release candidate; date set when the maintainer tags it)

Everything since 0.1.0rc1: recommended versions (`advise`), the compatibility matrix and `--horizon`, the
dependency context and fix order, and the OSV look-up of local versions. Planted-bug testing (R18) now also
covers this code: 46 planted bugs, all caught. NOTICE names endoflife.date.

- `vulniproof advise` (online; changes nothing): for each vulnerable package in each place, the smallest safe
  step: the lowest version above the installed one that supports the project's Python (`Requires-Python`),
  has a wheel for its Python and platform, has no known advisory (OSV, all of them), is not yanked or a
  pre-release, stays inside the matrix hold, and is accepted by the installed packages that need it and finds
  what it needs, or names the packages that must move with it ("also move"). The newest safe version is the
  alternative; skipped versions say why. The version rules and advisories are checked on every newer release,
  so a clean release after dozens of affected ones is found. pip's resolver proves each place's whole set
  installs together (`pip install --dry-run --only-binary :all:` for the project's Python and platform;
  `--no-resolve` skips it); when it does not, halving the set finds the changes that do not install (at most 16
  more pip runs). Python upgrade readiness: each newer supported Python against every installed package. Matrix file:
  `[holds]` and `[resources.<name>]` (version, endoflife.date product, `needs` on the other resources from
  the vendors' documentation): end of life and the next version every need accepts. `--python`,
  `--platform`, `--write-matrix` (a draft matrix: groups found, not finalized, never overwrites). Markdown
  "Recommended versions", SARIF message, JSON `advice`, `python_readiness`, `resources` (schema `findings/v1`:
  fields added only). It proves declared compatibility and that the set installs, not that the application
  behaves the same; the report says so.
- The compatibility matrix in force (`vulniproof-matrix.toml`, or `--matrix FILE`): groups of packages that
  move together, `finalized` and `review_by`. Findings in one group are one fix step, named on it. The report
  opens with "Matrix in force" (path, hash with line endings ignored, dates); a matrix that is not finalized
  or past `review_by` is **NOT READY** and its fix order is marked "not a plan to act on". Unknown keys, a
  one-package group or a bad date: exit 2 before any look-up. The exit code is otherwise unchanged.
- `--horizon` (online, off by default): each finding's release line from PyPI (CURRENT / WATCH / STALE, STALE
  when the line had no release for 180 days while a newer line exists), and each scanned environment's Python
  end of life from the endoflife.date API v1, with plan by = end of life - 90 days (DUE / EOL). A failed
  look-up is UNKNOWN and a failed "horizon" source, never CURRENT. Changes no severity, deadline or policy
  result. Schema `findings/v1`: fields added only (`horizon`, `runtimes`, `matrix`, fix step `groups`).
  (Found in a real scan: packages with Critical findings sat on lines with no release for 180+ days.)
- Dependency context and fix order in every scan (offline, by default). Each finding gets `dependencies`: the
  installed packages that require it, with their version limit and whether the fixed version meets it
  (`BLOCKED BY` when it does not), the other findings it is tied to, and the same package at another version
  elsewhere. The result gets `fix_order`: findings that need each other are one step, what the others need
  first; steps ordered malicious, KEV, severity, deadline. The Markdown report adds "Fix order" and
  "Dependency notes". Facts come from a virtual environment's `Requires-Dist`; requirement and lock files say
  `known: false`. Schema `findings/v1`: fields added only. Nothing changes a severity, deadline or policy
  result. (Found in a real scan: `pillow` 13.0.0 is refused by `streamlit` `<13`.)
- OSV: a PyPI version with a local label (PEP 440, such as `torch 2.6.0+cpu`) is also asked under its public
  version (`2.6.0`), and both answers count. OSV matched advisories that list exact versions only against the
  public string, so such builds missed them (found in a real scan: 3 torch advisories).
- NOTICE and docs/data-sources.md: CVE Program Terms of Use for `CVE-` records (MITRE's copyright line and
  licence, as the terms ask for copies).
- docs/data-sources.md: NVD API terms page read by the maintainer (2026-12-10); the notice and the NIST credit
  already shown are all it asks for.
- `scan` / `check`: `--report FORMAT=FILE` (repeatable) writes several formats from one run, all from the same
  result; `FILE` `-` is the terminal. `--format` / `-o` unchanged.
- Optional GitHub Action (`action.yml`): a thin wrapper that runs `vulniproof scan` from the pinned commit with
  hash-pinned dependencies and exits with its exit code. Never required: the command line does everything
  (guide: "The optional GitHub Action"). CI checks on Linux, Windows and macOS that the Action and the command
  line give the same reports.

## 0.1.0rc1 (release candidate; date set when the maintainer tags it)

Everything since 0.1.0a2. The planned 0.1.0a3 was not released on its own; its changes are here.

Package metadata: development status is now **Beta** (was Pre-Alpha; maintainer decision 2026-12-09).
Data-source terms: OSV's converted `CVE-` records are CC BY 4.0 (docs/data-sources.md, NOTICE); the `Data:` line names NIST for NVD values.

### A1: AI-written requirement files

- New `issues` section in every result (schema `findings/v1`: field added): warnings from checks that are not
  published advisories. Shown in Markdown ("Checks"), SARIF (rules `vulniproof/A1/<code>`, with file and line)
  and JSON.
- A1 on declared packages (requirement files, `pyproject.toml`, lock files, `check`, `install`; not venvs):
  `not-on-pypi`, `lookalike` (own curated list of ~400 popular and known-distinct names, edit distance or the
  same letters apart from separators and a python/py prefix), `new-package` (< 90 days), `unknown-version`,
  `yanked-pin`, `old-pin` (> 2 years before the newest release). Source: PyPI JSON API, names only.
- Warnings only by default; `[tool.vulniproof.ai] fail_on = [...]` opts in; `allow_names`, thresholds,
  `lookalike_check = false` and `--no-ai`.
- Install guard: runs A1 on the resolved set; "did you mean X?" when pip cannot find a name; the replacement
  for a malicious look-alike is now its real name (design §3.2).
- `HttpError.status`: a 404 from PyPI means "not on PyPI", never "PyPI is down".

### A3-A6: model files, code, notebooks, secrets

- `scan` reads Python files, notebooks, model files (`.pkl`, `.pickle`, `.pt`, `.pth`, `.ckpt`, `.joblib`,
  `.bin`), `.env` files and service scripts. Nothing is imported or run; no network.
- **A3 model files:** a restricted unpickler in which every global, extension code and persistent id becomes
  an inert stub and only a stub may be called or built; opcodes are counted (5 million), reads are clamped,
  large data items are skipped in chunks, frames over 64 MiB are refused, and joblib arrays stored inside the
  stream are stepped over. Plain pickles, several pickles in a row (legacy torch), zip-based torch files and
  joblib files compressed with gzip, zlib, bz2, xz or lzma. `pickle-runs-code` (an error) **breaks the policy
  by default** (owner decision 2026-12-08); `pickle-unknown-import`, `pickle-not-checked` warn;
  `pickle-format` is a note. `.bin`, `.pth` and `.ckpt` files are read only when they have a pickle or zip
  header (`.pth` path files in site-packages, tokenizer files and TensorFlow checkpoints are not pickles).
- **A3 code:** `pickle-load`, `unsafe-load` (`weights_only=False`), `load-default` (note), `trust-remote-code`.
- **A4:** `unpinned-model`: Hugging Face loads without a 40-character commit as `revision`;
  `[tool.vulniproof.ai] model_pinning = "required" | "warn" | "off"`.
- **A5:** notebooks are scan targets: `!pip` / `%pip` / `uv pip install` requirements are components (OSV and
  A1) and each install line is a `notebook-install` note. An empty notebook file is not an error.
- **A6:** `env-tracked`, `env-not-ignored` (read-only git), `example-has-values` (key names only),
  `open-service`, and risky settings by key name. A planted-secret test checks that no value reaches the
  Markdown, JSON, SARIF or CycloneDX output.
- `Issue.level` may be `error`; SARIF uses it, and A3-A6 fingerprints include the location. Markdown "Checks"
  gains Level and Subject columns. Settings `file_checks`, `model_pinning`, `allow_files`; `--no-ai` turns
  A1 and A3-A6 off.

### NVD severity add-on, off by default

- `--nvd` (or `nvd = true`, or your own `NVD_API_KEY`): NIST NVD fills in the severity of findings that have
  none, and only those. NVD's rate limits are kept (6.5 s per request, 0.7 s with a key), at most 50 look-ups
  per run; a refusal or an outage stops the look-ups and never fails the scan. Values are marked "(NVD)" /
  `severity_source: "nvd"`, and every report that shows one carries the NVD notice.

### A failed lookup never reads as a clean result

- **Fixed:** when a lookup failed (OSV down, no network), the exit code was 2 but the Markdown report still
  said "Policy: nothing breaks the policy" and "No known vulnerabilities". It now says the policy is **not
  decided** and that the run is not a clean result.
- **Fixed:** SARIF now records the run in `invocations`: `executionSuccessful` is false and each error is a
  tool notification, so a viewer cannot read a failed run as "no results".
- `vulniproof check requests` (a name without a version) now says how to check a package instead of only
  "does not exist".

### pre-commit hooks

- `.pre-commit-hooks.yaml`: `vulniproof` checks the dependency files a commit changes (the same file names
  `scan` reads); `vulniproof-scan` scans the whole folder with the AI checks, at the pre-push or manual stage.

### Hardening: fuzzing, planted bugs, second opinion, schema checks

- **Fixed:** a report written to a pipe or a redirected file on Windows (`vulniproof scan --format json >
  out.json`) used the console code page (cp1252), so JSON / SARIF / CycloneDX could be invalid UTF-8. Output
  to a pipe or file is now always UTF-8; a console still gets its own encoding. Found by the cross-check.
- **Fixed:** Markdown table cells could be broken by a bare carriage return, other control characters or
  Unicode line separators, or by a backslash just before a pipe (text from advisories or file names).
  Found by fuzzing.
- `tests/test_fuzz.py` (Hypothesis): requirement strings and files, `pyproject.toml`, lock files,
  notebooks, install lines, Python code, `.env` and service files (a planted value never appears in an
  issue), model files (random bytes and random opcode sequences never crash the reader; any plain-data
  pickle is clean), look-alike matching, Markdown escaping.
- `tests/test_cyclonedx_schema.py`: SBOM and vulnerability output validated against the official CycloneDX
  1.6 schema, including generated results with hostile strings.
- `tests/mutants.py`: 30 planted bugs in policy, merge, the pickle reader, the code / env checks, A1 and
  the reports; the suite catches 30 of 30 (5 new tests written for the ones first missed).
- `tests/crosscheck.py`: vulniproof, pip-audit 2.10.0 (OSV service) and OSV-Scanner 2.7.1 on the same
  pinned files. On 5 files (CIP's 3 requirement files, a 295-package environment and a list of known
  vulnerable pins) all three report the same 495 advisories, aliases merged: 0 differences.
- Dev tools added (not runtime dependencies): `hypothesis`, `jsonschema`.

### User guide, data-source terms, fresh-install test

- `docs/guide.md`: a guide by stage (no project yet, a new project, adding a library, an older project), every
  command, all settings, reading the report, CI with code scanning, pre-commit, network and privacy.
- `docs/data-sources.md`: each data source's terms, checked 2026-12-08, and how vulniproof keeps to them.
- The Markdown report ends with a `Data:` line naming the sources used (EPSS and CC BY 4.0 records ask for
  credit).
- CI job `fresh-install` on Linux, Windows and macOS: builds the wheel, installs it into a clean environment
  from the new hashed `requirements-runtime.txt`, and scans a small AI project; install + scan must take
  under 5 minutes.
- The source distribution now includes `docs/` and the lock files (the tests read them).

### README

- Badges (CI, OpenSSF Scorecard, PyPI, licence) and a 3-command quick start. Links are absolute, so they
  work on PyPI too.

### Release: SBOM and own scan

- `release.yml` installs the built wheel into a clean environment (no pip or setuptools inside), writes its
  CycloneDX SBOM (`vulniproof-<version>.cdx.json`, attached to the GitHub release; not uploaded to PyPI) and
  scans it with the default policy: a runtime dependency past its deadline stops the release (gate R6).
- The same step runs in CI on every pull request (Linux), so the release path is tested before a tag.

## 0.1.0a2

Milestone M2: policy, SBOM, install guard.

- **Policy** (`[tool.vulniproof.policy]`): `fail_on = "deadline"` is the new default: fail on a finding past
  its deadline, a malicious package or an expired exception. Default deadlines (CISA basis): KEV 14 days from
  the catalogue date, Critical 15, High 30, Medium 90 days, Low none; configurable as `"14d"` or `"none"`.
  The clock starts at the earliest entry in `vulniproof-decisions.json`, else at the advisory's publication
  date. Each finding carries `published`, `clock_start`, `clock_source`, `deadline`, `policy`, `exception`;
  the result carries `policy` (reasons and notes). `findings/v1` schema: fields added only.
- **Exceptions** (`[[tool.vulniproof.exceptions]]`): id or alias, optional package / version, owner, reason,
  control, required `expires`. An expired exception breaks the policy; one that matches nothing is noted;
  a malicious package cannot be excepted.
- **`vulniproof sbom`** and `--format cyclonedx`: CycloneDX 1.6 JSON (components with purl and locations;
  vulnerabilities with source, rating, KEV, EPSS, deadline). Reproducible serial number; `sbom` uses no network.
- **`vulniproof install <pip args>`**: names asked for are checked for malicious reports before pip runs;
  `pip install --dry-run --report` (wheels only) resolves the full set; every package is checked and shown;
  then the real install is pinned to exactly the checked versions. A vulnerable package is installed and
  recorded (`installed_with_known_findings`); a malicious one is refused, exit 3 (`malicious_not_installed`),
  unless named with `--allow-malicious <name>` (`malicious_installed_by_override`).
- `vulniproof-decisions.json` (schema `decisions/v1`): sorted, stable, meant to be committed. `by` is
  `git config user.name`, never an e-mail address, login or machine name.
- Settings: `fail_on` moved from `[tool.vulniproof]` to `[tool.vulniproof.policy]`.

## 0.1.0a1

First test release (milestone M1, core).

- `vulniproof scan [PATH ...]`: finds and scans `requirements*.txt` (with `-r` / `-c` includes, hashes,
  markers), `pyproject.toml` (dependencies, every extra, dependency groups, build requirements), `uv.lock`,
  `pylock.toml` and virtual environments (read from their metadata; their Python is never run).
- `vulniproof check FILE_OR_SPEC ...`: checks requirement files or `name==version` strings before installing.
- Advisories from OSV, including packages reported **malicious** (OSV `MAL-`); priority from CISA KEV and
  FIRST EPSS. Severity is taken from the advisory source, never computed; `Unknown` when the source has none.
- One finding per package, version and vulnerability (CVE first), with all aliases, fixed versions and the
  recommended fix in the same release line.
- Reports: Markdown (terminal), JSON (schema `findings/v1`, shipped in the package), SARIF 2.1.0.
- `--fail-on none|malicious|kev|critical|high|medium|low|any`; exit codes 0 / 1 / 2. A failed lookup is
  exit 2 ("nothing was decided"), never "no findings".
- Requirements without a version, direct URLs and unreadable entries are listed as "not checked".
- `[tool.vulniproof]` in `pyproject.toml` or `vulniproof.toml`: `exclude`, `fail_on`, `enrich`; unknown
  keys are an error.
- Project skeleton: licence, security policy, CI on 3 operating systems x Python 3.11-3.15, reproducible
  build, release workflow with Trusted Publishing and attestations, self-scan in CI.
