# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and versions follow [Semantic Versioning](https://semver.org/).

## Unreleased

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
