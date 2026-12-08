"""Policy as code (design §6.6, §7 item 2): deadlines, exceptions with expiry, and the gate decision.

Clock start: the earliest entry in vulniproof-decisions.json for the package and advisory, else the
advisory's publication date. Deadline: the earliest of the severity deadline and, for a KEV entry, the KEV
deadline counted from the later of the clock start and the date CISA added it. Malicious: due now, never
excepted."""

from __future__ import annotations

import datetime as dt

from vulniproof.config import Config, Exception_
from vulniproof.decisions import first_dates
from vulniproof.model import Decision, Finding, PolicyResult, ScanResult, Severity
from vulniproof.names import normalize


def _date(text: str | None) -> dt.date | None:
    if not text:
        return None
    try:
        return dt.date.fromisoformat(text[:10])
    except ValueError:
        return None


def _matches(exc: Exception_, f: Finding) -> bool:
    if exc.id not in (f.id, *f.aliases):
        return False
    if exc.package is not None and normalize(exc.package) != f.package:
        return False
    return exc.version is None or exc.version == f.version


def _schedule(f: Finding, cfg: Config, recorded: dict[tuple[str, str, str], str], today: dt.date) -> None:
    rec = min((d for i in (f.id, *f.aliases) if (d := recorded.get((f.ecosystem, f.package, i)))), default=None)
    start = _date(rec) or _date(f.published)
    f.clock_start = start.isoformat() if start else None
    f.clock_source = "record" if rec else ("published" if start else None)
    if f.malicious:
        f.deadline, f.policy = (start or today).isoformat(), "remove-now"
        return
    if start is None:
        f.policy = "no-date"
        return
    days = cfg.policy.deadlines
    per_severity = {
        Severity.CRITICAL: days.critical,
        Severity.HIGH: days.high,
        Severity.MEDIUM: days.medium,
        Severity.LOW: days.low,
    }.get(f.severity)
    due: list[dt.date] = []
    if per_severity is not None:
        due.append(start + dt.timedelta(days=per_severity))
    if f.kev and days.kev is not None:
        added = _date(f.kev_date_added)
        due.append(max(start, added or start) + dt.timedelta(days=days.kev))
    if not due:
        f.policy = "no-deadline"
        return
    deadline = min(due)
    f.deadline = deadline.isoformat()
    f.policy = "overdue" if today > deadline else "due"


def _fails(f: Finding, fail_on: str) -> bool:
    """Does this finding, not excepted, break the policy?"""
    if fail_on == "none":
        return False
    if f.malicious or f.policy == "exception-expired":
        return True
    if fail_on == "deadline":
        return f.policy == "overdue"
    if fail_on == "malicious":
        return False
    if f.kev:
        return True
    if fail_on == "kev":
        return False
    if fail_on == "any":
        return True
    return f.severity.rank >= Severity(fail_on.upper()).rank


def apply(
    result: ScanResult,
    cfg: Config,
    *,
    fail_on: str,
    decisions: list[Decision] | None = None,
    decisions_file: str | None = None,
    today: dt.date | None = None,
) -> PolicyResult:
    today = today or dt.datetime.now(dt.UTC).date()
    recorded = first_dates(decisions or [])
    pol = PolicyResult(fail_on=fail_on, today=today.isoformat(), breaks=False, decisions_file=decisions_file)
    used: set[int] = set()
    for f in result.findings:
        _schedule(f, cfg, recorded, today)
        for n, exc in enumerate(cfg.exceptions):
            if not _matches(exc, f):
                continue
            used.add(n)
            if f.malicious:
                pol.notes.append(f"exception for {exc.id} ignored: {f.package} {f.version} is malicious")
                continue
            f.exception = f"{exc.owner}: {exc.reason} (until {exc.expires.isoformat()})"
            f.policy = "excepted" if exc.expires >= today else "exception-expired"
            break
        if f.policy != "excepted" and _fails(f, fail_on):
            why = {
                "remove-now": "malicious package, remove it now",
                "overdue": f"past its deadline {f.deadline}",
                "exception-expired": f"exception expired ({f.exception})",
            }.get(f.policy, f"fail_on {fail_on}")
            pol.reasons.append(f"{f.package} {f.version} {f.id}: {why}")
    for n, exc in enumerate(cfg.exceptions):
        if n not in used:
            pol.notes.append(f"exception for {exc.id} matches no finding (fixed already? remove it)")
    if fail_on != "none":
        failing = cfg.ai.failing()
        for issue in result.issues:
            if issue.code in failing:
                where = ", ".join(issue.locations)
                pol.reasons.append(f"{issue.check} {issue.code}: {issue.package} ({where}): {issue.message}")
    pol.breaks = bool(pol.reasons)
    result.policy = pol
    return pol
