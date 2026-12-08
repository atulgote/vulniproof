"""Second opinion (plan R19): the same pinned requirement files through vulniproof, pip-audit (OSV service) and
OSV-Scanner; every difference is listed so it can be explained. Needs the network and both tools; not part of
the normal suite.

    python tests/crosscheck.py --pip-audit "uvx --from pip-audit==2.10.0 pip-audit" \
        --osv-scanner path/to/osv-scanner FILE [FILE ...]

A finding is (package, version, advisory); two tools agree on it when the advisory ids overlap (aliases
included), so a CVE in one tool and its GHSA in another count as the same."""

from __future__ import annotations

import argparse
import json
import shlex
import subprocess
import sys
from collections.abc import Iterable

Key = tuple[str, str]  # (normalised package, version)


def _norm(name: str) -> str:
    import re

    return re.sub(r"[-_.]+", "-", name).lower()


def _run(cmd: list[str]) -> str:
    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False)
    if proc.returncode not in (0, 1) or not (proc.stdout or "").strip():
        raise SystemExit(f"{cmd[0]} failed ({proc.returncode}): {proc.stderr[-600:]}")
    return proc.stdout


def vulniproof(path: str) -> dict[Key, list[set[str]]]:
    doc = json.loads(_run([sys.executable, "-m", "vulniproof", "check", path, "--format", "json", "--no-ai",
                           "--no-enrich", "--fail-on", "none"]))  # fmt: skip
    out: dict[Key, list[set[str]]] = {}
    for f in doc["findings"]:
        out.setdefault((f["package"], f["version"]), []).append({f["id"], *f["aliases"]})
    return out


def pip_audit(path: str, command: str) -> dict[Key, list[set[str]]]:
    doc = json.loads(_run([*shlex.split(command), "-r", path, "--no-deps", "--disable-pip", "-s", "osv", "-f",
                           "json", "--progress-spinner", "off"]))  # fmt: skip
    out: dict[Key, list[set[str]]] = {}
    for dep in doc.get("dependencies", []):
        for v in dep.get("vulns", []):
            out.setdefault((_norm(dep["name"]), dep["version"]), []).append({v["id"], *v.get("aliases", [])})
    return out


def osv_scanner(path: str, exe: str) -> dict[Key, list[set[str]]]:
    # --no-resolve: only the packages in the file (OSV-Scanner 2 otherwise adds transitive dependencies)
    doc = json.loads(
        _run([exe, "scan", "source", "--no-resolve", "-L", f"requirements.txt:{path}", "--format", "json"])
    )
    out: dict[Key, list[set[str]]] = {}
    for res in doc.get("results") or []:
        for pkg in res.get("packages") or []:
            key = (_norm(pkg["package"]["name"]), pkg["package"]["version"])
            for v in pkg.get("vulnerabilities") or []:
                out.setdefault(key, []).append({v["id"], *v.get("aliases", [])})
    return out


def _flat(found: dict[Key, list[set[str]]]) -> list[tuple[Key, set[str]]]:
    """One entry per advisory: records that share an id (CVE / GHSA / PYSEC of the same issue) are merged."""
    out: list[tuple[Key, set[str]]] = []
    for key, groups in found.items():
        merged: list[set[str]] = []
        for ids in groups:
            for m in [m for m in merged if m & ids]:
                merged.remove(m)
                ids = ids | m
            merged.append(set(ids))
        out += [(key, m) for m in merged]
    return out


def missing(a: dict[Key, list[set[str]]], b: dict[Key, list[set[str]]]) -> list[tuple[Key, set[str]]]:
    """Advisories in `a` that `b` does not report for the same package and version."""
    return [(k, ids) for k, ids in _flat(a) if not any(ids & other for other in b.get(k, []))]


def show(label: str, items: Iterable[tuple[Key, set[str]]]) -> int:
    rows = sorted((k, sorted(ids)) for k, ids in items)
    for (pkg, ver), ids in rows:
        print(f"    {label}: {pkg} {ver}: {', '.join(ids[:4])}")
    return len(rows)


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pip-audit", required=True, help="command that runs pip-audit")
    ap.add_argument("--osv-scanner", required=True, help="path of the osv-scanner executable")
    ap.add_argument("files", nargs="+")
    args = ap.parse_args(argv)
    total = 0
    for path in args.files:
        ours, pa, osv = vulniproof(path), pip_audit(path, args.pip_audit), osv_scanner(path, args.osv_scanner)
        print(f"{path}: vulniproof {len(_flat(ours))}, pip-audit {len(_flat(pa))}, osv-scanner {len(_flat(osv))}")
        total += show("only pip-audit has", missing(pa, ours))
        total += show("only osv-scanner has", missing(osv, ours))
        total += show("vulniproof has, pip-audit not", missing(ours, pa))
        total += show("vulniproof has, osv-scanner not", missing(ours, osv))
    print(f"{total} difference(s) to explain")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
