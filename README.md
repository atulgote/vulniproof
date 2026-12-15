# vulniproof

[![CI](https://github.com/atulgote/vulniproof/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/atulgote/vulniproof/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/atulgote/vulniproof/badge)](https://scorecard.dev/viewer/?uri=github.com/atulgote/vulniproof)
[![PyPI](https://img.shields.io/pypi/v/vulniproof)](https://pypi.org/project/vulniproof/)
[![Licence](https://img.shields.io/badge/licence-Apache--2.0-blue)](https://github.com/atulgote/vulniproof/blob/main/LICENSE)

Find, prove, fix and roll back vulnerable dependencies in Python AI/ML projects, with evidence.

## Quick start

```bash
pipx install vulniproof                 # or: pip install vulniproof
vulniproof init                         # once per project: your answers, the project folder vulniproof/
vulniproof scan                         # your project: dependencies, lock files, venvs, models, notebooks
vulniproof advise                       # the version to move each vulnerable package to
vulniproof install transformers         # instead of pip install: shows the findings first, then installs
```

Every run is saved in the project, in `vulniproof/runs/` (readable report, full report, `run.json` with the
branch and commit, a detailed log), so each project keeps its own history and the evidence of a fix travels
with the code: [the project folder](https://github.com/atulgote/vulniproof/blob/main/docs/project-folder.md).

> **Status:** `0.2.0` adds the generated dependency matrix, the vulnerability register and fix records
> (plan, dry run, apply, verify, restore) to what 0.1.0 brought: scanning, the policy gate, SBOM output, the
> install guard, recommended versions (`advise`), the AI checks A1 and A3-A6, the project folder
> `vulniproof/` with `init`, and progress on screen. Upgrade a team together: 0.1.0 does not read the settings
> 0.2.0 writes. What changed: the [changelog](https://github.com/atulgote/vulniproof/blob/main/CHANGELOG.md).

## What 0.2.0 does

- **Scan** a virtual environment, `requirements*.txt`, `pyproject.toml` (dependencies, extras, build
  requirements) and pip / uv lock files against [OSV](https://osv.dev), with
  [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) and
  [FIRST EPSS](https://www.first.org/epss/) for priority.
- **Severity** Critical / High / Medium / Low / Unknown, taken from the advisory sources (never invented).
  Optionally (`--nvd`, off by default) NIST NVD fills in a severity the advisories do not state, marked "(NVD)".
- **Reports:** JSON (versioned schema), SARIF (GitHub code scanning), Markdown, CycloneDX 1.6 SBOM.
- **Policy gate:** a deadline per finding, exceptions that expire, or fail on a severity; clear exit codes for CI.
- **Project folder:** `vulniproof/` at the project root keeps every run (reports, log, `run.json` with branch,
  commit and findings), the dependency matrix, accepted risks, and your answers about the project (main
  branch, Python, platform, test command), which every run uses instead of guessing. You choose what is
  committed; the default keeps the readable reports and leaves the raw JSON and logs on your machine.
- **Clear progress:** each step, every place read and each package on stderr while it runs; at the end the
  totals, every report path, what to read first and what the exit code means.
- **Recommended versions:** `vulniproof advise` names, for each vulnerable package, the smallest safe step:
  a version that supports your Python, has a wheel for your platform, has no known advisory, and fits the
  packages that need it (or names the ones that must move with it), proved with pip's resolver without
  installing anything. It also checks each newer Python against every package, and resources such as a
  database or an image (end of life, and the next version the others accept) from your matrix file.
- **Install guard:** `vulniproof install <package>` shows the known vulnerabilities first, **always installs**
  (you decide), and records what was installed with known findings. The one exception: a package reported
  **malicious** is not installed unless you name it with `--allow-malicious <name>`.
- **AI/ML checks:** invented or look-alike package names in AI-written requirement files (A1); pickle model
  files that run code when loaded, inspected without loading them, and unsafe loading in code (A3); Hugging
  Face models loaded without a pinned commit (A4); `pip install` lines in notebooks (A5); `.env` files and
  services started open (A6: key names only, a value never appears in a report).

- **Dependency matrix:** every scan on the main branch writes `vulniproof/matrix.json` and `matrix.md`: each
  package per environment and requirement file, who needs it, every tie between packages and whether it holds,
  the packages that must move together, and for each vulnerable package what its fix moves. A feature branch is
  checked against it; `vulniproof install` warns when an install would break a tie.
- **Vulnerability register:** `vulniproof/register.json` and `register.md` list every vulnerability ever found
  on main as *open*, *being fixed*, *accepted risk* or *fixed*, with the runs that prove each change.
- **Fix records:** `vulniproof fix plan` groups the open vulnerabilities into fix records (KEV first);
  `fix start` makes the branch; `fix dry-run` proves the new set with pip without downloading (a test
  environment only when you ask, within a download limit, 200 MB by default); `fix apply` changes the pins and
  commits with a rollback plan; after the merge `fix verify` scans main and says KEEP or ROLLBACK recommended;
  `fix restore` makes a revert branch. vulniproof never pushes or merges: you do.

Later versions add an offline database, VEX, ML stack compatibility profiles and container images.

## Principles

- **It writes only its own folder** in your project, `vulniproof/` (`--no-store`: nothing at all). Git is
  only read.
- **What leaves your machine** is package names and versions sent to the public advisory APIs, nothing else
  ([details and each source's terms](https://github.com/atulgote/vulniproof/blob/main/docs/data-sources.md)).
- **A wrong "safe" is worse than no answer.** When vulniproof cannot tell, it says so.
- **It never blocks your install** of a merely vulnerable package; it informs and records.

## Install and use

The [user guide](https://github.com/atulgote/vulniproof/blob/main/docs/guide.md) walks through each stage (no project yet, a new project, adding a library, an
older project), every command, the settings, CI and pre-commit. Everything works from the command line on any
CI; a GitHub Action is there too, as an optional shortcut for the same command.

```bash
pip install vulniproof               # or: pipx install vulniproof

vulniproof init                       # once: main branch, Python, platform, test command, what is committed
vulniproof scan                       # the current folder: requirement files, pyproject.toml, lock files, venvs
vulniproof scan .venv                 # one virtual environment
vulniproof scan --no-store            # do not save the run in vulniproof/ (a repository you do not own)
vulniproof check requirements.txt     # before installing anything
vulniproof check "requests==2.19.0"   # one package
vulniproof advise                     # which version to move each vulnerable package to, and what moves with it
vulniproof scan --no-store --format sarif -o vulniproof.sarif   # in CI
vulniproof scan --report sarif=r.sarif --report markdown=r.md   # several reports from one run
vulniproof sbom -o bom.json           # CycloneDX 1.6 SBOM of what a scan finds (no network)
vulniproof install requests==2.32.5   # same arguments as pip install; checks first, then installs
```

| Exit code | Meaning |
| --- | --- |
| 0 | Nothing breaks the policy |
| 1 | Findings break the policy |
| 2 | Error: something could not be read or looked up, so nothing was decided |
| 3 | `install` only: a package is reported malicious, so nothing was installed |

### Policy

By default (`fail_on = "deadline"`) a scan fails on a finding **past its deadline**, on a **malicious** package,
and on an **expired exception**. A deadline counts from the date in `vulniproof/decisions.json` (written by
`vulniproof install`; commit it), else from the advisory's publication date. Default deadlines follow CISA:

| Finding | Deadline | Basis |
| --- | --- | --- |
| Malicious package | now | |
| In CISA KEV | 14 days from the date CISA added it | BOD 22-01 |
| Critical | 15 days | BOD 19-02 |
| High | 30 days | BOD 19-02 |
| Medium | 90 days | |
| Low, Unknown | none | |

Settings (optional), in `pyproject.toml` (or the same keys without `tool.vulniproof` in `vulniproof.toml`):

```toml
[tool.vulniproof]
exclude = ["vendored"]     # paths not scanned

[tool.vulniproof.policy]
fail_on = "deadline"       # deadline | none | malicious | kev | critical | high | medium | low | any
deadlines = { kev = "14d", critical = "15d", high = "30d", medium = "90d", low = "none" }

[[tool.vulniproof.exceptions]]       # an accepted finding; a malicious package cannot be excepted
id = "CVE-2018-18074"
package = "requests"
owner = "security lead"
reason = "the redirect code path is not used"
control = "outbound calls go through a proxy that strips Authorization"
expires = 2027-03-31                 # required: after this date the finding breaks the policy again
```

### Checks (A1: requirement files written by hand or by an AI assistant)

For every package declared in requirement files, `pyproject.toml`, lock files, `check` and `install` (not
installed virtual environments), vulniproof asks the PyPI JSON API and reports **warnings**:

| Code | Meaning |
| --- | --- |
| `not-on-pypi` | No such project on PyPI: an invented name, a typo, or a package from a private index |
| `lookalike` | Close to a popular package name ("did you mean requests?"), from vulniproof's own curated list |
| `new-package` | First uploaded less than 90 days ago |
| `unknown-version` | The pinned version does not exist |
| `yanked-pin` | The pinned version was withdrawn |
| `old-pin` | The pinned version came out more than 2 years before the newest release (a note) |

Warnings do not change the exit code unless you ask for it:

```toml
[tool.vulniproof.ai]
fail_on = ["pickle-runs-code", "lookalike", "not-on-pypi"]   # codes that break the policy (default: pickle-runs-code)
allow_names = ["our-internal-lib"]       # never reported (packages from a private index)
new_package_days = 90
old_pin_years = 2
lookalike_check = true                   # false (or --no-ai) turns A1 off
```

### Checks A3-A6 (model files, code, notebooks, secrets): `scan` only, no network

`vulniproof scan` also reads the folder's Python files, notebooks, model files, `.env` files and service
scripts (Dockerfiles, compose files, shell scripts). Nothing is imported or run: code is parsed with `ast`,
and a model file's pickle is read by a restricted reader in which everything the file names becomes an
inert stand-in. A folder that holds only such files is scanned too.

| Check | Code | Level | Meaning |
| --- | --- | --- | --- |
| A3 | `pickle-runs-code` | error | The model file's pickle imports something that runs commands, opens files or sockets, or loads more code (`os.system`, `subprocess`, `builtins.eval` ...). **Breaks the policy by default.** |
| A3 | `pickle-unknown-import` | warning | It imports from a module that is not a known model library: check where the file came from |
| A3 | `pickle-not-checked` | warning | Could not be read to the end (damaged, too large, lz4): load it only if you trust its source |
| A3 | `pickle-format` | note | Nothing dangerous, but it is a pickle: prefer safetensors |
| A3 | `pickle-load` | warning | Code calls `pickle.load`, `joblib.load`, `pandas.read_pickle`, `numpy.load(allow_pickle=True)` ... |
| A3 | `unsafe-load` | warning | `torch.load(weights_only=False)`, or `TORCH_FORCE_NO_WEIGHTS_ONLY_LOAD` set |
| A3 | `load-default` | note | `torch.load` without `weights_only`: safe only on torch 2.6 or later |
| A3 | `trust-remote-code` | warning | `trust_remote_code=True`, `--trust-remote-code` or `TRUST_REMOTE_CODE=1`: code downloaded with the model runs |
| A4 | `unpinned-model` | warning | `from_pretrained`, `pipeline`, `snapshot_download`, `hf_hub_download`, `load_dataset`, `SentenceTransformer` without `revision="<40-character commit>"` (a branch or tag can be moved). Names held in variables are not reported. |
| A5 | `notebook-install` | note | `!pip install` / `%pip install` in a notebook; the packages are scanned like any other dependency |
| A6 | `env-tracked` | warning | A `.env` file is committed to git |
| A6 | `env-not-ignored` | warning | A `.env` file is not ignored by git |
| A6 | `example-has-values` | warning | `.env.example` (or sample / template) holds what looks like a real value for a key such as `*_KEY`, `*_TOKEN`, `*_PASSWORD` (the key names are reported) |
| A6 | `open-service` | warning / note | Jupyter with an empty token, Gradio `share=True`, the Ray dashboard on 0.0.0.0 (warnings); Jupyter, MLflow or Gradio listening on 0.0.0.0 (notes: normal in a container) |

Git is asked read-only (`git ls-files`, `git check-ignore`, `rev-parse`, `status`, with `core.fsmonitor`
off). Settings:

```toml
[tool.vulniproof.ai]
fail_on = ["pickle-runs-code"]   # the default; add codes to fail on more, [] to fail on none
model_pinning = "warn"           # "required": an unpinned model breaks the policy; "off": not reported
allow_files = ["tests/fixtures/*"]   # A3-A6 results for these paths are not shown
file_checks = true               # false (or --no-ai) turns A3-A6 off
```

### pre-commit

```yaml
# .pre-commit-config.yaml
- repo: https://github.com/atulgote/vulniproof
  rev: v0.2.0
  hooks:
    - id: vulniproof        # on commit: the requirement, pyproject.toml and lock files you changed
    - id: vulniproof-scan   # on push (or `pre-commit run vulniproof-scan --hook-stage manual`): the whole folder
```

Both hooks use the network (OSV, PyPI) and your `[tool.vulniproof]` policy decides whether they fail.

### Install guard

`vulniproof install` resolves the full set with `pip install --dry-run --report` using wheels only, so no
package code runs before the check. It shows the findings, then installs **exactly the checked versions**. A
vulnerable package is always installed and recorded in `vulniproof/decisions.json` (date, `git config
user.name`, never an e-mail address); its deadline counts from that day. A package reported malicious is not
installed (exit 3) unless you name it: `--allow-malicious <name>`, one name per flag; the override is recorded.

## NVD notice

This product uses the NVD API but is not endorsed or certified by the NVD. (Only with `--nvd`, `nvd = true`
or your own `NVD_API_KEY`; see the [user guide](https://github.com/atulgote/vulniproof/blob/main/docs/guide.md#severity-from-nvd-optional).)

## Support

Best effort, no SLA. Report security problems privately as described in [SECURITY.md](https://github.com/atulgote/vulniproof/blob/main/SECURITY.md).

## Licence

[Apache-2.0](https://github.com/atulgote/vulniproof/blob/main/LICENSE). Copyright 2026 Atul Gote.
