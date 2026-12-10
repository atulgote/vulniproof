"""A short human report (also the terminal output)."""

from __future__ import annotations

import re

from packaging.version import InvalidVersion, Version

from vulniproof.model import Finding, ScanResult, Severity
from vulniproof.sources import epss, kev, nvd, osv, pypi

CREDIT = {m.NAME: m.ATTRIBUTION for m in (osv, kev, epss, nvd, pypi)}

_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")


def _cell(text: str) -> str:
    """Text from advisories and file names, safe in a table cell: no line break of any kind (a bare CR ends a
    line in CommonMark), no HTML, and a backslash cannot un-escape the pipe that follows it."""
    text = _CONTROL.sub(" ", text).replace("\\", "&#92;")
    return text.replace("|", r"\|").replace("<", "&lt;").replace(">", "&gt;")


def _deadline(f: Finding) -> str:
    text = {
        "remove-now": "now",
        "overdue": f"{f.deadline} (overdue)",
        "due": f.deadline or "",
        "excepted": "excepted",
        "exception-expired": "exception expired",
        "no-date": "no date known",
    }.get(f.policy, "")
    return text


def _vkey(v: str) -> tuple[int, Version | str]:
    try:
        return (0, Version(v))
    except InvalidVersion:
        return (1, v)


def _fix_order(result: ScanResult) -> list[str]:
    """The order to fix in, from the dependency context (architecture §4b)."""
    if not result.fix_order:
        return []
    lines = [
        "## Fix order",
        "",
        "Fix in this order. Packages in one step need each other: fix them together, or in the order shown (what "
        "the others need first) and test after each. *Blocked*: a package that needs it does not accept the fixed "
        "version, so move both together. Ties are read from installed metadata; a requirement or lock "
        "file shows *not known* (scan the virtual environment for them).",
        "",
        "| # | Where | Packages (in this order) | Worst | KEV | Deadline | Why |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for s in result.fix_order:
        sev = "MALICIOUS" if s.malicious else s.severity.value
        why = "; ".join(s.why) if s.why else ("" if s.known else "ties not known")
        lines.append(
            f"| {s.order} | {_cell(s.location)} | {_cell(', then '.join(s.packages))} | {sev} "
            f"| {'yes' if s.kev else ''} | {_cell(s.deadline or '')} | {_cell(why)} |"
        )
    blocked: dict[tuple[str, str, str], set[str]] = {}
    also: set[str] = set()
    for f in result.findings:
        if not f.dependencies:
            continue
        for r in f.dependencies.required_by:
            if r.applies and r.fix_fits is False and f.next_fix:
                who = f"{r.package} {r.version} needs {r.limit}"
                blocked.setdefault((f.package, f.version, who), set()).add(f.next_fix)
        if f.dependencies.also_at:
            also.add(f"- `{_cell(f.package)}` {_cell(f.version)}: also at {_cell('; '.join(f.dependencies.also_at))}")
    notes = sorted(
        f"- `{_cell(pkg)}` {_cell(ver)}: blocked, {_cell(who)} (fix {_cell(', '.join(sorted(fixes, key=_vkey)))})"
        for (pkg, ver, who), fixes in blocked.items()
    ) + sorted(also)
    if notes:
        lines += ["", "Dependency notes:", "", *notes]
    lines.append("")
    return lines


def render(result: ScanResult) -> str:
    counts = result.counts()
    lines = [
        f"# vulniproof report ({result.generated_at})",
        "",
        f"Scanned: `{_cell(result.root)}`, {len(result.targets)} target(s), {len(result.components)} component(s)",
        "",
        "| Critical | High | Medium | Low | Unknown | In CISA KEV | Malicious |",
        "| --- | --- | --- | --- | --- | --- | --- |",
        f"| {counts['CRITICAL']} | {counts['HIGH']} | {counts['MEDIUM']} | {counts['LOW']} | {counts['UNKNOWN']} "
        f"| {sum(f.kev for f in result.findings)} | {sum(f.malicious for f in result.findings)} |",
        "",
    ]
    if result.errors:
        lines += ["## Errors (nothing was decided for these)", ""]
        lines += [f"- {_cell(e)}" for e in result.errors] + [""]
    pol = result.policy
    if pol is not None:
        if pol.breaks:
            verdict = "**breaks the policy**"
        elif result.errors:
            verdict = "**not decided** (see Errors: a clean result needs every lookup to work)"
        else:
            verdict = "nothing breaks the policy"
        lines += [
            f"## Policy: {verdict}",
            "",
            f"fail_on `{pol.fail_on}`, date {pol.today}"
            + (f", records `{_cell(pol.decisions_file)}`" if pol.decisions_file else ""),
            "",
        ]
        lines += [f"- {_cell(r)}" for r in pol.reasons]
        lines += [f"- note: {_cell(n)}" for n in pol.notes]
        lines += [""] if pol.reasons or pol.notes else []
    failed = [s for s in result.sources if s.status == "failed"]
    if failed:
        lines += ["## Sources that failed", ""]
        lines += [f"- {s.name}: {_cell(s.detail)}" for s in failed] + [""]
    if result.findings:
        lines += [
            "## Findings",
            "",
            "| Severity | KEV | EPSS | Package | Version | Id | Fix | Deadline | Where |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
        for f in sorted(result.findings, key=lambda f: (not f.malicious, not f.kev, -f.severity.rank, f.package)):
            sev = "MALICIOUS" if f.malicious else f.severity.value + (" (NVD)" if f.severity_source == "nvd" else "")
            fix = "remove it" if f.malicious else (f.next_fix or "none known")
            ver = f.version if f.pinned else f"{f.version} (lowest allowed)"
            epss = "" if f.epss is None else f"{f.epss:.3f}"
            lines.append(
                f"| {sev} | {'yes' if f.kev else ''} | {epss} | {_cell(f.package)} | {_cell(ver)} | {_cell(f.id)} "
                f"| {_cell(fix)} | {_cell(_deadline(f))} | {_cell(', '.join(f.locations))} |"
            )
        lines.append("")
        lines += _fix_order(result)
    elif result.errors:
        lines += ["No findings to show, but this is **not** a clean result: see Errors.", ""]
    else:
        lines += ["No known vulnerabilities in the checked components.", ""]
    if result.issues:
        lines += [
            "## Checks",
            "",
            "Results of the AI checks, not published advisories. They break the policy only when "
            "`[tool.vulniproof.ai] fail_on` names their code (default: pickle-runs-code).",
            "",
            "| Level | Check | Code | Subject | Where | What | Suggestion |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ]
        rank = {"error": 0, "warning": 1, "note": 2}
        for i in sorted(result.issues, key=lambda i: (rank.get(i.level, 1), i.check)):
            pkg = f"{i.package} {i.version}" if i.version else i.package
            lines.append(
                f"| {i.level} | {i.check} | {i.code} | {_cell(pkg)} | {_cell(', '.join(i.locations))} "
                f"| {_cell(i.message)} | {_cell(i.suggestion or '')} |"
            )
        lines.append("")
    if result.unchecked:
        lines += ["## Not checked", ""]
        lines += [f"- `{_cell(u.name)}` in {_cell(u.location)}: {_cell(u.reason)}" for u in result.unchecked] + [""]
    unknown = counts[Severity.UNKNOWN.value]
    if unknown:
        lines += [
            f"{unknown} finding(s) have no severity from their source (shown as Unknown, not guessed).",
            "",
        ]
    used = [CREDIT[s.name] for s in result.sources if s.status == "ok" and s.name in CREDIT]
    if used:  # the sources' terms ask for credit (docs/data-sources.md)
        lines += ["Data: " + "; ".join(u.rstrip(".") for u in used) + ".", ""]
    return "\n".join(lines)
