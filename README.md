# vulniproof

Find, prove, fix and roll back vulnerable dependencies in Python AI/ML projects, with evidence.

> **Status: test releases.** `0.1.0a2` scans, checks, applies a policy, writes an SBOM and guards installs; the
> AI check A1 is in `main` for `0.1.0a3`. The first full release, `0.1.0`, is planned for **16 December 2026**.
> Features below marked *(0.1.0)* are still being built.

## What 0.1.0 will do

- **Scan** a virtual environment, `requirements*.txt`, `pyproject.toml` (dependencies, extras, build
  requirements) and pip / uv lock files against [OSV](https://osv.dev), with
  [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) and
  [FIRST EPSS](https://www.first.org/epss/) for priority.
- **Severity** Critical / High / Medium / Low / Unknown, taken from the advisory sources (never invented).
- **Reports:** JSON (versioned schema), SARIF (GitHub code scanning), Markdown, CycloneDX 1.6 SBOM.
- **Policy gate:** a deadline per finding, exceptions that expire, or fail on a severity; clear exit codes for CI.
- **Install guard:** `vulniproof install <package>` shows the known vulnerabilities first, **always installs**
  (you decide), and records what was installed with known findings. The one exception: a package reported
  **malicious** is not installed unless you name it with `--allow-malicious <name>`.
- **AI/ML checks:** invented or look-alike package names in AI-written requirement files (A1, now); *(0.1.0)*:
  `pip install` lines in notebooks, pickle model files that run code when loaded (inspected without loading them), Hugging Face
  models loaded without a pinned revision, and `.env` / config hygiene (key names only; values are never read
  into a report).

Later versions add an offline database, VEX, ML stack compatibility profiles, container images, and a
safe fix pipeline (plan, dry run, apply, verify, restore) with a before / after receipt per fix.

## Principles

- **What leaves your machine** is package names and versions sent to the public advisory APIs, nothing else.
- **A wrong "safe" is worse than no answer.** When vulniproof cannot tell, it says so.
- **It never blocks your install** of a merely vulnerable package; it informs and records.

## Install and use

```bash
pip install --pre vulniproof          # test releases; plain `pip install vulniproof` from 16 December 2026

vulniproof scan                       # the current folder: requirement files, pyproject.toml, lock files, venvs
vulniproof scan .venv                 # one virtual environment
vulniproof check requirements.txt     # before installing anything
vulniproof check "requests==2.19.0"   # one package
vulniproof scan --format sarif -o vulniproof.sarif   # in CI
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
and on an **expired exception**. A deadline counts from the date in `vulniproof-decisions.json` (written by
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
fail_on = ["lookalike", "not-on-pypi"]   # codes that break the policy (default: none)
allow_names = ["our-internal-lib"]       # never reported (packages from a private index)
new_package_days = 90
old_pin_years = 2
lookalike_check = true                   # false (or --no-ai) turns A1 off
```

### Install guard

`vulniproof install` resolves the full set with `pip install --dry-run --report` using wheels only, so no
package code runs before the check. It shows the findings, then installs **exactly the checked versions**. A
vulnerable package is always installed and recorded in `vulniproof-decisions.json` (date, `git config
user.name`, never an e-mail address); its deadline counts from that day. A package reported malicious is not
installed (exit 3) unless you name it: `--allow-malicious <name>`, one name per flag; the override is recorded.

## Support

Best effort, no SLA. Report security problems privately as described in [SECURITY.md](SECURITY.md).

## Licence

[Apache-2.0](LICENSE). Copyright 2026 Atul Gote.
