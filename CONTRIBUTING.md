# Contributing

Thank you for helping. vulniproof is a security tool, so every change gets the same checks, whoever writes it.

## Sign-off (DCO)

Every commit needs a `Signed-off-by:` line (`git commit -s`). It certifies the
[Developer Certificate of Origin](https://developercertificate.org/): you wrote the change or have the right
to contribute it under the project's licence (Apache-2.0).

## Workflow

1. One branch per change (`feat/…`, `fix/…`, `docs/…`) and one pull request into `main`.
2. Before opening the pull request:

   ```bash
   python -m venv .venv && . .venv/bin/activate        # Windows: .venv\Scripts\activate
   pip install --require-hashes -r requirements-dev.txt
   pip install --no-deps -e .
   ruff check . && ruff format --check .
   mypy
   pytest
   python -m build && twine check dist/*
   ```

3. Every new or changed behaviour comes with a test. Tests run **offline**: recorded responses only.
4. User-visible changes go into `CHANGELOG.md` under "Unreleased".

### Deeper checks (before a release, or when you change decision code)

- **Fuzzing:** `VULNIPROOF_FUZZ=2000 pytest tests/test_fuzz.py` runs every parser of untrusted input on
  2,000 generated inputs each (the normal run uses 150).
- **Planted bugs:** `python tests/mutants.py` applies each of the bugs listed in `tests/mutants.py` to a copy
  of the code and checks that the suite fails on it (target: at least 80 % caught). Add a mutant when you
  add decision code; add a test when a mutant is missed.
- **Second opinion:** `python tests/crosscheck.py --pip-audit "<command>" --osv-scanner <path> FILE ...`
  runs the same pinned requirement files through vulniproof, pip-audit and OSV-Scanner and lists every
  difference (needs the network and both tools).

## Dependencies

- A new dependency needs a reason and the maintainer's yes.
- A new version of a dependency or tool waits **7 days** after its release before it is taken, unless it
  fixes a vulnerability.
- The dev lock file `requirements-dev.txt` carries hashes; rebuild it with the command in
  `requirements-dev.in`. `requirements-runtime.txt` (the fresh-install CI job) is rebuilt with the command in
  its header and must pin the same runtime versions (`tests/test_locks.py` checks).

## Code of conduct

See [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
