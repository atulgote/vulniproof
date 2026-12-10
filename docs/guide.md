# vulniproof user guide

This guide covers version 0.1.0. It is arranged by where you are: no project yet, a new project, adding a
library, or an older project that has never been checked. The [command reference](#commands),
[settings](#settings), [CI](#ci) and [pre-commit](#pre-commit) recipes follow.

- [Install](#install)
- [Where you are](#where-you-are): [no project yet](#no-project-yet-choosing-a-library) ·
  [new project](#a-new-project) · [adding a library](#adding-a-library) · [older project](#an-older-project)
- [Reading the report](#reading-the-report)
- [Commands](#commands) · [Settings](#settings) · [CI](#ci) · [pre-commit](#pre-commit)
- [Network, privacy and offline use](#network-privacy-and-offline-use)
- [Problems and answers](#problems-and-answers)

## Install

vulniproof needs Python 3.11 or later and has two dependencies (`packaging`, `pydantic`).

```bash
pipx install vulniproof          # its own environment, on your PATH (recommended)
uv tool install vulniproof       # the same with uv
pip install vulniproof           # into the active environment
vulniproof --version
```

Until 16 December 2026 only test releases exist: add `--pre` (pip), `--pip-args=--pre` (pipx) or `--prerelease
allow` (uv).

A tool installed with pipx or uv still checks and installs into the project you are working in: `vulniproof
install` uses the activated virtual environment (`VIRTUAL_ENV`).

## Where you are

### No project yet: choosing a library

Before you settle on a library, check the version you plan to use:

```bash
vulniproof check "transformers==4.57.1"
vulniproof check "langchain==0.3.27" "chromadb==1.3.5"     # several at once
```

`check` installs nothing and reads nothing from your disk. It asks OSV for advisories and PyPI whether the
name is real (check A1). This matters when a name came from an AI assistant: an invented name (`not-on-pypi`)
or a near miss of a popular one (`lookalike`, "did you mean requests?") is a common way to get a malicious
package. Give a version: `vulniproof check requests` is read as a file name.

### A new project

1. Create the environment and install through vulniproof instead of pip:

   ```bash
   python -m venv .venv && source .venv/bin/activate     # Windows: .venv\Scripts\activate
   vulniproof install torch transformers==4.57.1          # the same arguments as pip install
   ```

   `install` resolves everything first (wheels only, so no package code runs), shows the findings, then
   installs exactly the versions it checked. It **never refuses a package for a vulnerability**: that is your
   decision. It refuses a package reported **malicious** (exit 3) unless you name it with
   `--allow-malicious <name>`.

2. Commit `vulniproof-decisions.json`. It records each finding you installed, with the date and your
   `git config user.name` (never an e-mail address). A finding's deadline counts from that date.

3. Add settings to `pyproject.toml` if the defaults do not suit you (see [Settings](#settings)). Most
   projects need none.

4. Add the [pre-commit hook](#pre-commit) and the [CI job](#ci), so every change is checked.

### Adding a library

Either install through vulniproof:

```bash
vulniproof install "fastapi==0.122.0"
```

or edit your requirement file and check it before you install:

```bash
vulniproof check requirements.txt
pip install -r requirements.txt
```

`check` reads requirement files, `pyproject.toml` and lock files (`uv.lock`, `pylock.toml`). The pre-commit
hook does the same automatically for the files a commit changes.

### An older project

The first scan of a project that has never been checked usually shows many findings past their deadline.
Start with a picture, not a failure:

```bash
vulniproof scan --fail-on none -o first-scan.md
```

`scan` with no path reads the current folder: requirement files, `pyproject.toml`, lock files, virtual
environments (`.venv`, `venv` ...), and, for the AI checks, Python files, notebooks, model files, `.env`
files and service scripts.

Then work in this order:

1. **Malicious packages** (`MALICIOUS` in the report): remove them now and treat the machine as exposed.
2. **In CISA KEV** (`KEV` = yes): exploited in the wild. Upgrade to the version in the Fix column.
3. **`pickle-runs-code`** in the Checks table: a model file that runs commands when loaded. Do not load it.
4. **Critical and High**, highest EPSS first.

For what you cannot fix yet, record an exception with an owner, a reason and an end date (see
[Exceptions](#exceptions)). To bring the gate in gradually, start with a narrower rule and tighten it:

```toml
[tool.vulniproof.policy]
fail_on = "kev"            # first: fail only on malicious and exploited findings
# fail_on = "deadline"     # later: the default
```

## Reading the report

The default report is Markdown, in the terminal or a file. A shortened example:

```text
# vulniproof report (2026-12-08T11:33:42+00:00)

Scanned: `.`, 1 target(s), 3 component(s)

| Critical | High | Medium | Low | Unknown | In CISA KEV | Malicious |
| 0 | 1 | 7 | 0 | 0 | 0 | 0 |

## Policy: **breaks the policy**

fail_on `deadline`, date 2026-12-08

- requests 2.19.0 CVE-2018-18074: past its deadline 2018-11-08

## Findings

| Severity | KEV | EPSS | Package | Version | Id | Fix | Deadline | Where |
| HIGH |  | 0.069 | requests | 2.19.0 | CVE-2018-18074 | 2.20.0 | 2018-11-08 (overdue) | requirements.txt |

## Checks

| Level | Check | Code | Subject | Where | What | Suggestion |
| warning | A1 | lookalike | reqeusts 2.32.5 | requirements.txt:3 | 1 letter away from ... 'requests' | did you mean requests? |
| warning | A4 | unpinned-model | bert-base-uncased | train.py:3 | loaded without revision= | pin revision='<40-character commit hash>' |

Data: OSV (https://osv.dev); ...; EPSS scores by FIRST (https://www.first.org/epss); PyPI JSON API (https://pypi.org).
```

- **Counts**: findings by severity. The severity comes from the advisory; vulniproof never invents one, and
  shows Unknown when the source gives none.
- **Policy**: whether the result breaks your policy, and each reason. **Not decided** means a lookup failed:
  the report is not a clean result even if it shows no findings, and the exit code is 2.
- **Findings**: one row per package and advisory. **EPSS** is the chance (0 to 1) of exploitation in the next
  30 days. **Fix** is the lowest version without the advisory ("none known" if there is none yet).
  **Version** says "(lowest allowed)" when a range was declared instead of a pin. **Deadline** is the date by
  which the policy expects a fix.
- **Fix order**: the order to fix the findings in, and why (below).
- **Checks**: the AI checks (A1, A3-A6). They are not published advisories; only `pickle-runs-code` breaks
  the policy by default.
- **Not checked**: entries vulniproof could not look up (a direct URL, an unpinned build requirement): you
  decide about them.
- **Data**: the sources used, which their terms ask to be credited ([data sources](data-sources.md)).

### Fix order

A fix moves one package, but other packages depend on it. Before you change anything, the report shows what
the change touches (from a virtual environment's installed metadata; nothing goes online for this):

```text
## Fix order

| # | Where | Packages (in this order) | Worst | KEV | Deadline | Why |
| 1 | .venv | opentelemetry-api, then chromadb | CRITICAL |  | 2026-06-27 | chromadb needs opentelemetry-api; opentelemetry-api fix blocked by opentelemetry-sdk ==1.45.0 |
| 2 | .venv | certifi | CRITICAL |  | 2026-11-04 |  |

Dependency notes:

- `opentelemetry-api` 1.45.0: blocked, opentelemetry-sdk 1.45.0 needs ==1.45.0 (fix 1.45.1, 1.45.2)
- `pillow` 12.3.0: blocked, streamlit 1.65.0 needs <13,>=7.1.0 (fix 13.0.0)
```

- **Order**: malicious first, then in CISA KEV, then the worst severity, then the earliest deadline.
- **Packages in one row** need each other (one requires the other directly). Fix them together, or in the
  order shown (what the others need first) and test after each one.
- **Blocked**: a package that needs it does not accept the fixed version. Upgrading only the vulnerable
  package would break that package (or pip refuses it): move both together, or choose a fix inside the limit.
- **Also at**: the same package is at another version somewhere else in the scan; fixing one place does not
  fix the other.
- A **requirement or lock file** has no installed metadata, so its ties are *not known*: scan the virtual
  environment (`vulniproof scan .venv`) for them.

In JSON each finding has `dependencies` (`required_by` with each limit and whether the fix fits, the packages
with findings it is tied to, `also_at`, `verdict`), and the result has `fix_order`.

### The compatibility matrix

Some packages only work at matching versions (`pydantic` with `pydantic-core`, `torch` with `torchvision`).
Write them down once, in `vulniproof-matrix.toml` in the folder you scan (or pass `--matrix FILE`). Finish the
matrix **before** you fix anything: a fix order made without it can split packages that must move together.

```toml
finalized = 2026-12-10          # the day you accepted the matrix; missing: NOT READY
review_by = 2027-01-10          # check the groups and the horizon again by then; passed: NOT READY

[groups.pydantic]
packages = ["pydantic", "pydantic-core"]

[groups.ml]
packages = ["torch", "torchvision", "torchaudio"]
locations = [".venv"]           # optional: only these scanned paths; empty or left out: everywhere
```

- Findings in one group become one fix step, and the step names the group (`matrix group ml` in "Why").
- The report opens with **Matrix in force**: its path, a hash of the file (line endings ignored, so a fix
  plan can name the matrix it used), `finalized`, `review_by` and the days left.
- `finalized` missing or `review_by` passed: **NOT READY**, and the fix order is marked *not a plan to act
  on*. The exit code does not change.
- Only `finalized`, `review_by` and `groups` are allowed; a group needs two or more packages. A typo or a
  wrong date is an error (exit 2) before anything goes online, so a group is never dropped silently.

### Support horizon (`--horizon`)

A fix inside a release line that is no longer maintained only buys time. With `--horizon` the report adds
**Support horizon** (online; it changes no severity, deadline or exit code):

```text
## Support horizon

| Package | Version | Line | Last on line | Newer | Status |
| pillow | 12.3.0 | 12.x | 12.3.0 (2026-07-01) | 13.0.0 | WATCH |

- .venv: python 3.11, end of life 2027-10-31, plan by 2027-08-02: supported
```

- **Line**: the major version (`0.<minor>` for `0.x`). **CURRENT**: the newest line. **WATCH**: a newer line
  exists. **STALE**: no release on the line for 180 days while a newer line exists, so the next fix can only
  come from moving to the newer line: plan that move instead of patching inside the line. **UNKNOWN**: the
  look-up failed (the "horizon" source is marked failed; it is never shown as CURRENT).
- **Runtimes**: the Python of each scanned virtual environment (from its `pyvenv.cfg`), with its end of life
  from endoflife.date. **plan by** is 90 days before end of life: the move to a newer Python is tested and
  released by then. Past plan by: **DUE**; past end of life: **EOL**. Shown also when there are no findings.
- In JSON: `horizon` on each finding, `runtimes` and `matrix` on the result, `groups` on each fix step.

| Exit code | Meaning |
| --- | --- |
| 0 | Nothing breaks the policy |
| 1 | Findings break the policy |
| 2 | Error: something could not be read or looked up, so nothing was decided |
| 3 | `install` only: a package is reported malicious, so nothing was installed |

The **fix receipt** (a before / after record per fix, with a way back) comes with the fix pipeline in a later
version. In 0.1.0 the record is `vulniproof-decisions.json`.

## Commands

### scan

```bash
vulniproof scan                          # the current folder
vulniproof scan services/api .venv       # folders, files or environments
vulniproof scan --exclude vendored --exclude docs
vulniproof scan --format sarif -o vulniproof.sarif
vulniproof scan --fail-on high           # exit 1 on High or Critical (and every malicious or KEV finding)
vulniproof scan --no-enrich              # no CISA KEV, no EPSS
vulniproof scan --no-ai                  # no A1 PyPI look-ups and no A3-A6 file checks
vulniproof scan --nvd                    # NVD severity for findings that have none (slow, see below)
vulniproof scan --matrix deps.toml       # the compatibility matrix (default: vulniproof-matrix.toml)
vulniproof scan --horizon               # release line and runtime end of life (online)
```

### Severity from NVD (optional)

Some advisories state no severity; the report shows them as Unknown rather than guess. With `--nvd`,
vulniproof asks NIST NVD for the severity of **those findings only**, and marks each value "(NVD)" in the
report (`severity_source: "nvd"` in JSON). It is off by default because NVD is slow to query:

- without a key, one CVE every 6.5 seconds (NVD's public limit); 20 findings take about 2 minutes;
- with your own free key from NVD (<https://nvd.nist.gov/developers/request-an-api-key>) in the environment
  variable `NVD_API_KEY`, one every 0.7 seconds. Setting the key also turns the add-on on, unless your
  settings say `nvd = false`;
- at most 50 look-ups per run. If NVD refuses or is down, the look-ups stop, the findings stay Unknown and the
  report says so; the scan itself never fails because of NVD;
- the key is sent only in a request header and never appears in a report.

This product uses the NVD API but is not endorsed or certified by the NVD.

### check

```bash
vulniproof check requirements.txt requirements-dev.txt
vulniproof check pyproject.toml
vulniproof check "requests==2.19.0" "numpy>=2.1"
```

The same options as `scan`. A range such as `numpy>=2.1` is checked at the lowest version it allows.

### install

```bash
vulniproof install requests==2.32.5
vulniproof install -r requirements.txt
vulniproof install some-package --allow-malicious some-package   # only after you have checked the report yourself
```

The arguments are pip's. `--allow-malicious` takes one name per flag, no wildcard, and is recorded.

### sbom

```bash
vulniproof sbom -o bom.json              # CycloneDX 1.6 JSON of what a scan finds; no network
```

To get an SBOM with the vulnerabilities in it, use `vulniproof scan --format cyclonedx -o bom.json`.

### Formats

| `--format` | For |
| --- | --- |
| `markdown` (default) | People: the terminal, a pull request comment, a file |
| `json` | Programs: the schema `findings/v1`, in the package at `vulniproof/schemas/findings-v1.schema.json` (fields are only ever added) |
| `sarif` | GitHub code scanning and other SARIF viewers |
| `cyclonedx` | SBOM tools: CycloneDX 1.6 with vulnerabilities |

Output to a file or a pipe is always UTF-8.

### Several reports from one run

```bash
vulniproof scan --report sarif=vulniproof.sarif --report markdown=vulniproof.md --report json=vulniproof.json
```

Each `--report FORMAT=FILE` writes the same result in another format. The look-ups run once, so the reports
never disagree. `FILE` `-` means the terminal. With only `--report` options nothing else is printed;
`--format` and `-o` still work and can be combined with them.

## Settings

Settings are read from `vulniproof.toml`, else from `[tool.vulniproof]` in `pyproject.toml`, in the folder you
scan (the first path given, else the current folder). An unknown key is an error, so a typo cannot silently
turn a check off. Every key is optional; the values below are the defaults.

```toml
[tool.vulniproof]
exclude = []                 # paths under the folder that are not scanned
enrich = true                # false: no CISA KEV and no EPSS (as --no-enrich)
# nvd = true                 # NVD severity for findings without one; unset: on only when NVD_API_KEY is set

[tool.vulniproof.policy]
fail_on = "deadline"         # deadline | none | malicious | kev | critical | high | medium | low | any
deadlines = { kev = "14d", critical = "15d", high = "30d", medium = "90d", low = "none" }

[tool.vulniproof.ai]
fail_on = ["pickle-runs-code"]   # check codes that break the policy; [] for none
lookalike_check = true           # A1 on requirement files, check and install
allow_names = []                 # package names never reported (your private index)
new_package_days = 90            # new-package: first upload younger than this
old_pin_years = 2                # old-pin: pinned version this much older than the newest
file_checks = true               # A3-A6 on the files of a scanned folder
model_pinning = "warn"           # required: an unpinned model breaks the policy; off: not reported
allow_files = []                 # glob patterns: A3-A6 results for these paths are not shown
```

In `vulniproof.toml` the same keys go at the top level (`exclude = ...`, `[policy]`, `[ai]`).

**`fail_on = "deadline"`** fails on a finding past its deadline, a malicious package and an expired
exception. A deadline counts from the date in `vulniproof-decisions.json`, else from the advisory's
publication date. The default deadlines follow CISA (KEV: 14 days from the date CISA added it, BOD 22-01;
Critical 15 and High 30 days, BOD 19-02). A severity (`high`, ...) fails on findings at least that bad; every
malicious or KEV finding fails too. `none` never fails.

### Exceptions

An accepted finding has an owner, a reason and an end date. After that date it breaks the policy again. A
malicious package cannot be excepted.

```toml
[[tool.vulniproof.exceptions]]
id = "CVE-2018-18074"        # or a GHSA / PYSEC id, or any alias
package = "requests"         # optional: limit it to one package
version = "2.19.0"           # optional: limit it to one version
owner = "security lead"
reason = "the redirect code path is not used"
control = "outbound calls go through a proxy that strips Authorization"   # optional
expires = 2027-03-31
```

### Check codes

The [README](../README.md#checks-a1-requirement-files-written-by-hand-or-by-an-ai-assistant) lists every
check code with its level and meaning.

## CI

### GitHub Actions with code scanning

```yaml
name: vulniproof
on: [push, pull_request]
permissions: {}
jobs:
  vulniproof:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write        # upload the SARIF file
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
        with:
          python-version: "3.13"
      - run: pipx install vulniproof
      - name: Scan
        id: scan
        run: |
          set +e
          vulniproof scan --format sarif -o vulniproof.sarif
          echo "code=$?" >> "$GITHUB_OUTPUT"
      # Upload only a decided result (0 or 1): a run whose lookups failed (2) must not close open alerts.
      - uses: github/codeql-action/upload-sarif@915412ff23e8b7659517e607487dbeae018f2934 # v4.39.5
        if: steps.scan.outputs.code == '0' || steps.scan.outputs.code == '1'
        with:
          sarif_file: vulniproof.sarif
          category: vulniproof
      - name: Policy
        env:
          CODE: ${{ steps.scan.outputs.code }}
        run: exit "$CODE"
```

Findings then appear under the repository's Security tab, each at its file and line. The actions are pinned
to commit hashes; update them with Dependabot or by hand.

### The optional GitHub Action

The recipe above needs nothing but the command line and works the same on any CI. If you prefer a shorter
workflow, this repository is also a GitHub Action. It runs exactly the command above: it has no feature of its
own and exits with the command's exit code, so you never need it.

```yaml
      - uses: atulgote/vulniproof@<full commit hash>  # v0.1.0
        id: scan
        with:
          fail-on: deadline
          reports: |
            sarif=vulniproof.sarif
            markdown=vulniproof.md
      # Upload only a decided result (0 or 1), also when the policy failed the step above.
      - uses: github/codeql-action/upload-sarif@915412ff23e8b7659517e607487dbeae018f2934 # v4.39.5
        if: ${{ !cancelled() && (steps.scan.outputs.exit-code == '0' || steps.scan.outputs.exit-code == '1') }}
        with:
          sarif_file: vulniproof.sarif
          category: vulniproof
```

| Input | Becomes |
| --- | --- |
| `path` | what to scan (space-separated; default `.`) |
| `fail-on` | `--fail-on` (empty: the project's setting, else `deadline`) |
| `reports` | one `FORMAT=FILE` per line, each `--report FORMAT=FILE` (empty: Markdown in the job log) |
| `args` | any other `scan` options, for example `--no-ai --nvd` |

The output `exit-code` is the command's exit code. The Action runs the code of the commit you pin, with
dependencies installed from that commit's hash-pinned `requirements-runtime.txt`, on the runner's Python (3.11
or newer; add `actions/setup-python` before it if needed). Pin the full commit hash, not a tag. The job needs
the same permissions as the recipe above.

### Any other CI

```bash
pipx install vulniproof
vulniproof scan --format json -o vulniproof.json     # keep it as an artefact
```

The exit code is the gate: 0 passes, 1 is a policy failure, 2 means the result is not decided (treat it as a
failure, and look at the errors in the report).

## pre-commit

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/atulgote/vulniproof
    rev: v0.1.0
    hooks:
      - id: vulniproof        # on commit: the requirement, pyproject.toml and lock files you changed
      - id: vulniproof-scan   # on push: the whole folder, with the A3-A6 file checks
```

```bash
pre-commit install --hook-type pre-commit --hook-type pre-push
pre-commit run vulniproof-scan --hook-stage manual     # run the folder scan now
```

Both hooks use the network, and your `[tool.vulniproof]` policy decides whether they fail.

## Network, privacy and offline use

- **Sent**: package names and versions to OSV; the CVE ids of findings to FIRST EPSS; package names to the PyPI
  JSON API (check A1); with `--nvd`, the CVE ids of findings without a severity to NVD; with `--horizon`, the names of packages with
  findings to the PyPI JSON API and the Python release cycle (such as `3.11`) of each scanned environment to
  endoflife.date. The CISA KEV catalogue is downloaded whole, so nothing about you is sent to CISA.
- **Never sent**: file contents, code, model files, `.env` values, paths, user names or e-mail addresses.
  A3-A6 run on your machine.
- **Proxies**: `HTTPS_PROXY` is used. Requests carry `User-Agent: vulniproof/<version>`.
- **Offline**: 0.1.0 has no offline advisory database (planned). Without the network `scan` and `check` exit
  2 and say nothing was decided; they never report "no findings". `sbom` works offline. `--no-enrich` and
  `--no-ai` cut the network use to OSV alone.

Each source's terms, and what vulniproof does to keep to them, are in [data-sources.md](data-sources.md).

## Problems and answers

| You see | Why, and what to do |
| --- | --- |
| Exit 2, "OSV lookup failed, nothing was decided" | No network, a proxy, or OSV is down. Run again; set `HTTPS_PROXY` if you need a proxy. |
| `not-on-pypi` for your own package | It comes from a private index: add it to `[tool.vulniproof.ai] allow_names`. |
| `pickle-unknown-import` for your own model file | The file imports from a module vulniproof does not know. If you made the file, add its path to `allow_files`. |
| `pickle-not-checked` | The file is damaged, larger than the reader's limits, or lz4-compressed. Load it only if you trust its source. |
| `unpinned-model` | Pin `revision="<40-character commit>"` from the model page, or set `model_pinning = "off"`. |
| "Version (lowest allowed)" | The file declares a range, so the lowest version it allows was checked. Pin a version, or use a lock file. |
| "requests: does not exist (to check a package, give a version ...)" | `check` reads a bare word as a file name. Write `requests==2.32.5`. |
| A setting has no effect | Settings come from the scanned folder (the first path). An unknown key is reported as an error. |

Security problems in vulniproof itself: report them privately as described in [SECURITY.md](../SECURITY.md).
