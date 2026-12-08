# vulniproof

Find, prove, fix and roll back vulnerable dependencies in Python AI/ML projects, with evidence.

> **Status: in development.** The first release, `0.1.0`, is planned for **16 December 2026**.
> Nothing on this page works yet beyond `vulniproof --version`.

## What 0.1.0 will do

- **Scan** a virtual environment, `requirements*.txt`, `pyproject.toml` (dependencies, extras, build
  requirements) and pip / uv lock files against [OSV](https://osv.dev), with
  [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) and
  [FIRST EPSS](https://www.first.org/epss/) for priority.
- **Severity** Critical / High / Medium / Low / Unknown, taken from the advisory sources (never invented).
- **Reports:** JSON (versioned schema), SARIF (GitHub code scanning), Markdown; a CycloneDX SBOM.
- **Policy gate:** fail on a severity, fix deadlines, exceptions that expire; clear exit codes for CI.
- **Install guard:** `vulniproof install <package>` shows the known vulnerabilities first, **always installs**
  (you decide), and records what was installed with known findings. The one exception: a package reported
  **malicious** is not installed, and a real replacement is recommended.
- **AI/ML checks:** invented or look-alike package names in AI-written requirement files, `pip install` lines
  in notebooks, pickle model files that run code when loaded (inspected without loading them), Hugging Face
  models loaded without a pinned revision, and `.env` / config hygiene (key names only; values are never read
  into a report).

Later versions add an offline database, VEX, ML stack compatibility profiles, container images, and a
safe fix pipeline (plan, dry run, apply, verify, restore) with a before / after receipt per fix.

## Principles

- **What leaves your machine** is package names and versions sent to the public advisory APIs, nothing else.
- **A wrong "safe" is worse than no answer.** When vulniproof cannot tell, it says so.
- **It never blocks your install** of a merely vulnerable package; it informs and records.

## Install

Not on PyPI yet. From 16 December 2026:

```bash
pip install vulniproof
```

## Support

Best effort, no SLA. Report security problems privately as described in [SECURITY.md](SECURITY.md).

## Licence

[Apache-2.0](LICENSE). Copyright 2026 Atul Gote.
