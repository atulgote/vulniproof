# Data sources and their terms

vulniproof does not ship any advisory data. At run time it asks public services about the packages it found and
shows you the answers. This page records which services those are, what each one's terms say, and how vulniproof
keeps to them. Each entry is dated: terms change, so check them again before each release
(release gate R8).

This is the maintainer's reading of public pages, not legal advice.

| Source | Used for | Sent | Terms (checked 2026-12-08) | How vulniproof keeps to them |
| --- | --- | --- | --- | --- |
| [OSV](https://osv.dev) API | Advisories, fixed versions, malicious-package reports | Package names and versions | No licence of its own; each record keeps its upstream database's licence (below). No rate limit: "Currently there are no limits on the API." ([API docs](https://google.github.io/osv.dev/api/)) | Batched queries; at most 3 retries with back-off; every finding keeps its record id (SARIF and CycloneDX link to the record) |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | "Known exploited" flag and the date CISA added it | Nothing: the whole catalogue is downloaded | CC0 1.0: "You may use this data in any legal manner." The CISA logo and DHS seal may not be used ([licence](https://www.cisa.gov/sites/default/files/licenses/kev/license.txt)) | Named as the source; no logo or seal |
| [FIRST EPSS](https://www.first.org/epss/) | Chance of exploitation in the next 30 days | CVE ids of the findings | Free, no registration. "Attribution is requested when EPSS data is used in publications or products." The API is meant for "one CVE or a small batch", not bulk copies ([FAQ](https://www.first.org/epss/faq), [data](https://www.first.org/epss/data)) | Only the CVEs of the findings, 80 per request; attribution in NOTICE, in each report's sources, and in the Markdown report's last line |
| [PyPI JSON API](https://docs.pypi.org/api/json/) | Check A1: does the project exist, release dates, yanked flags; with `--horizon`, the release line of each finding's package | Package names | [PyPI Terms of Service](https://policies.python.org/pypi.org/Terms-of-Service/) (25 Feb 2025): abuse or "excessively frequent requests" can lead to suspension; no numeric limit stated | One request per distinct name, 4 at a time, only for names declared in requirement, `pyproject.toml` and lock files; names in `allow_names` are not sent; `--no-ai` turns it off. `--horizon` (off by default): one request per package with a finding. `advise` (only when run): one project request per installed package, 4 at a time, and one per-release request (`/pypi/<name>/<version>/json`, its `Requires-Dist`) for each version it checks; each URL once per run |
| [endoflife.date API v1](https://endoflife.date/docs/api/v1/) | `--horizon`: end of life of each scanned environment's Python | The product name `python` and the release cycle (such as `3.11`) | The API's OpenAPI description (`api_v1/openapi.yml`, v1.2.1, read 2026-12-10) declares the MIT License ([LICENSE](https://github.com/endoflife-date/endoflife.date/blob/master/LICENSE)). No rate limit is stated; the API can answer 429 "Too many requests, retry later". The v0 paths (`/api/{product}/{cycle}.json`) are "currently deprecated" | One request per distinct environment, only with `--horizon`; `advise`: one request for `python` and one per `product` named in the matrix file (`/api/v1/products/<product>`); v1 paths only; the shared retry with back-off; credited in the Markdown report's last line |

## Licences of the advisory records OSV returns for PyPI

OSV's [source list](https://github.com/google/osv.dev/blob/master/source.yaml) shows which databases feed PyPI
records:

| Record ids | Database | Licence (checked 2026-12-08) |
| --- | --- | --- |
| `PYSEC-` | [PyPA Advisory Database](https://github.com/pypa/advisory-database) | CC BY 4.0 |
| `GHSA-` | [GitHub Advisory Database](https://github.com/github/advisory-database) | CC BY 4.0 |
| `MAL-` | [OpenSSF malicious-packages](https://github.com/ossf/malicious-packages) | Apache-2.0 (the repository's licence; no separate data licence stated) |
| `CVE-` | OSV's own conversion of NVD / CVE List records ([source](https://github.com/google/osv.dev/blob/master/vulnfeeds/DATA_LICENSE.md)) | CC BY 4.0 (checked 2026-12-09). OSV's licence file adds that the NVD part is U.S. public domain and the CVE List part is subject to the [CVE Program Terms of Use](https://www.cve.org/Legal/TermsOfUse) (checked 2026-12-10 from the site's source, [CVEProject/cve-website](https://github.com/CVEProject/cve-website/blob/dev/src/views/Legal/TermsOfUse.vue)): MITRE grants a free licence to copy and share CVE records, provided copies keep MITRE's copyright designation and the licence; both are in `NOTICE` |

CC BY 4.0 asks anyone who shares the material to credit the source and link to it. vulniproof shows advisory
text (a summary, fixed versions) in its reports. Every finding keeps its record id and a link to the record, and
the report lists the sources it used. **If you publish a report, keep those ids, links and the source line.**
Text from `CVE-` records is also covered by the CVE Program Terms of Use: if you share copies of it outside a
report, keep MITRE's copyright line and licence with them (both are quoted in `NOTICE`).

## NVD (optional, off by default)

With `--nvd`, `nvd = true` or the user's own `NVD_API_KEY`, vulniproof asks the
[NVD CVE API 2.0](https://nvd.nist.gov/developers) for the severity of findings that have none, and nothing else.

- **Sent:** the CVE ids of those findings; the user's key, if any, in the `apiKey` header.
- **Rate limits kept:** one request every 6.5 s without a key, 0.7 s with one; at most 50 per run; a refusal
  or an outage stops the look-ups and leaves the findings Unknown.
- **Nothing from NVD is stored or shipped.** The answers are used for that run only.
- **Notice** (README, guide, and every report that shows an NVD value: Markdown `Data:` line, SARIF
  `nvdNotice`, CycloneDX `vulniproof:nvd-notice`): "This product uses the NVD API but is not endorsed or
  certified by the NVD." Values from NVD are marked "(NVD)" / `severity_source: "nvd"`.
- **Terms page:** <https://nvd.nist.gov/developers/terms-of-use> needs a browser (it did not render for an
  automated reader). **Read by the maintainer in a browser on 2026-12-10:** it asks only for the notice above and
  the NIST credit below, both already shown (R8). If vulniproof gets its own website, the notice goes there too.
- **NIST:** NIST's [licensing statement](https://www.nist.gov/open/license) (read 2026-12-09) says works by NIST
  employees "generally are not subject to copyright protection within the United States" and asks users to
  "explicitly acknowledge the National Institute of Standards and Technology as the source of the data". The
  `Data:` line therefore names NIST.

CycloneDX output also links to `nvd.nist.gov` pages for CVE ids; that is only a link.

## Not used in 0.1.0

- **endoflife.date for frameworks found on their own.** Only Python, and the products the owner names in the
  matrix file's `[resources]` (`advise`), are asked.

## What leaves your machine

- `scan` and `check`: package names and versions to OSV; the CVE ids of the findings to FIRST; the KEV
  catalogue download sends nothing; package names to PyPI for check A1 (`--no-ai` turns this off).
- `--no-enrich`: no KEV download and no EPSS request.
- `--horizon` (off by default): the names of packages with findings to PyPI, and `python` with each scanned
  environment's release cycle to endoflife.date.
- `advise`: the same as `scan`, plus every installed package name and the versions it checks to PyPI and OSV,
  `python` and the matrix's resource products to endoflife.date, and pip's own metadata downloads from your
  configured index for the proof (nothing is installed).
- `sbom`: nothing; it does not use the network.
- `install`: the same as `check`, plus pip's own downloads from your configured index.
- Never sent: file contents, code, model files, `.env` values, paths, user names, e-mail addresses. Checks A3-A6
  run without the network.
- Every request carries the header `User-Agent: vulniproof/<version>`. Your proxy settings (`HTTPS_PROXY`) are
  used.
