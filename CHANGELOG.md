# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and versions follow [Semantic Versioning](https://semver.org/).

## Unreleased

### A1: AI-written requirement files (for 0.1.0a3)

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
