# Security policy

## Reporting a vulnerability

Please **do not open a public issue**. Report it privately through GitHub:
**Security → Report a vulnerability** on this repository
([private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)).

You will get an answer within 7 days (best effort). Fixes are released as a patch version with a GitHub
security advisory; you are credited unless you prefer not to be.

## What counts as a security issue here

Besides the usual (code execution, path traversal, leaking data), for a security tool these also count:

- vulniproof reports a package as **safe / not affected** when it is affected (a false "safe");
- vulniproof **installs a package reported malicious** without the user naming it with `--allow-malicious`;
- vulniproof sends anything beyond package names and versions to an outside service.

## Supported versions

| Version | Supported |
| --- | --- |
| Latest release | Yes |
| Older releases | No: please upgrade |

## How releases are protected

Releases are built and published only by GitHub Actions through PyPI Trusted Publishing, with PEP 740
attestations, after the maintainer's approval. No release is uploaded from a personal machine.
