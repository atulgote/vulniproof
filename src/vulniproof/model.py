"""Stable data types (architecture §4). Schema `findings/v1`: fields may be added, never removed or renamed."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, PrivateAttr

SCHEMA_VERSION = "findings/v1"


class Severity(StrEnum):
    """Severity as the advisory source states it. vulniproof never invents or computes one."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    UNKNOWN = "UNKNOWN"

    @property
    def rank(self) -> int:
        return _RANK[self]

    @classmethod
    def parse(cls, value: str | None) -> Severity:
        text = (value or "").strip().upper()
        if text == "MODERATE":  # GitHub advisories say MODERATE
            return cls.MEDIUM
        try:
            return cls(text)
        except ValueError:
            return cls.UNKNOWN


_RANK = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.UNKNOWN: 0,
}


class Component(BaseModel):
    """One package at one version, found in one place."""

    model_config = ConfigDict(frozen=True)

    ecosystem: str = "PyPI"
    name: str = Field(description="PEP 503 normalised name")
    version: str
    location: str = Field(description="file or environment, relative to the scanned root, '/' separators")
    line: int | None = None
    pinned: bool = Field(True, description="False: the version is the lowest one a range allows")

    @property
    def purl(self) -> str:
        return f"pkg:pypi/{self.name}@{self.version}"


class Unchecked(BaseModel):
    """A requirement vulniproof could not check, listed so it is never silently skipped."""

    name: str
    location: str
    line: int | None = None
    reason: str


class Cvss(BaseModel):
    type: str
    vector: str


class RequiredBy(BaseModel):
    """An installed package that requires the finding's package (dependency context, architecture §4b)."""

    package: str
    version: str
    limit: str = Field(description="its version limit on the finding's package, e.g. '>=1.44.0'; 'any version'")
    applies: bool = Field(description="False: only with an extra nobody asked for, or not on this platform")
    fix_fits: bool | None = Field(None, description="does the next fixed version meet the limit; None: no fix known")


class Dependencies(BaseModel):
    """What the finding's package is tied to, so a fix is chosen knowing what it moves (added in 0.1.0)."""

    known: bool = Field(description="False: no installed metadata (requirement / lock file): scan the environment")
    required_by: list[RequiredBy] = Field(default_factory=list)
    requires_vulnerable: list[str] = Field(default_factory=list, description="packages with findings it requires")
    required_by_vulnerable: list[str] = Field(default_factory=list, description="packages with findings needing it")
    also_at: list[str] = Field(default_factory=list, description="the same package at another version: 'where version'")
    verdict: list[str] = Field(
        default_factory=list, description="STANDALONE | BLOCKED BY .. | TIED TO .. | ALSO AT .. | NOT KNOWN .."
    )


class Horizon(BaseModel):
    """Support horizon of the release line the finding's package is on (architecture §4c; `--horizon`, added in 0.1.0).

    The line is the major version, or 0.<minor> for 0.x. CURRENT: our line is the newest. WATCH: a newer line exists and
    ours had a release in the last 180 days. STALE: no release on our line for 180+ days while a newer line exists - the
    next fix can only come from a line move. UNKNOWN: the look-up failed (see `note`)."""

    line: str = ""
    line_last: str = Field("", description="newest release on that line, 'version (date)'")
    newer: str | None = Field(None, description="newest release, when it is on a newer line")
    status: str = Field(description="CURRENT | WATCH | STALE | UNKNOWN")
    note: str = ""


class Runtime(BaseModel):
    """End of life of a scanned environment's runtime (endoflife.date; `--horizon`, added in 0.1.0)."""

    name: str = Field(description="python")
    version: str = Field(description="the release cycle, e.g. 3.11")
    location: str
    eol: str | None = Field(None, description="end of security fixes")
    support: str | None = Field(None, description="end of active support")
    plan_by: str | None = Field(None, description="eol minus 90 days: the move is tested and released by then")
    latest: str | None = None
    status: str = Field(description="supported | DUE (past plan_by) | EOL | UNKNOWN")
    note: str = ""


class MatrixGroup(BaseModel):
    packages: list[str] = Field(description="packages that move together (PEP 503 normalised)")
    locations: list[str] = Field(default_factory=list, description="where the group applies; empty: everywhere")


class MatrixResource(BaseModel):
    """A resource the project runs on that is not a Python package (a database, a container image, Node, a cluster):
    its version, its endoflife.date product, and what it needs of the other resources, as the owner took it from the
    vendors' documentation (`advise` checks every next version against these; it never invents one)."""

    version: str
    product: str | None = Field(None, description="endoflife.date product id, e.g. postgresql; None: checked by hand")
    needs: dict[str, str] = Field(default_factory=dict, description="other resource -> version range, e.g. >=14,<18")
    note: str = ""


class MatrixInfo(BaseModel):
    """The compatibility matrix in force (`vulniproof-matrix.toml`, architecture §4c, added in 0.1.0): finished before
    any fix runs. `ready` False: the fix order is not a plan to act on until the owner finishes or reviews it."""

    path: str
    sha256: str = Field(description="content hash, line endings normalised: a fix plan names the matrix it used")
    finalized: str | None = None
    review_by: str | None = None
    days_to_review: int | None = None
    ready: bool
    not_ready: list[str] = Field(default_factory=list, description="why it is not ready")
    groups: dict[str, MatrixGroup] = Field(default_factory=dict)
    holds: dict[str, str] = Field(
        default_factory=dict, description="package -> version range the owner keeps it in (`advise` stays inside)"
    )
    resources: dict[str, MatrixResource] = Field(default_factory=dict)


class Skipped(BaseModel):
    """A version `advise` looked at and did not recommend, with the rule it failed."""

    version: str
    reason: str


class AlsoMove(BaseModel):
    """Another package that must change with the recommended version (§4d)."""

    package: str
    version: str = Field(description="installed now")
    to: str
    reason: str


class Advice(BaseModel):
    """The version `advise` recommends for one vulnerable package in one place (architecture §4d, added in 0.1.0).

    `recommended` is the smallest safe step: the lowest version above the installed one that has no known advisory and
    passes every rule (Python, wheel, what needs it, what it needs, matrix holds). `newest_safe` passes the same rules.
    `proof` is pip's resolver on the whole set (installs nothing): it shows the versions install together, not that the
    application behaves the same; only the project's own tests show that."""

    location: str
    package: str
    version: str
    findings: list[str] = Field(default_factory=list, description="advisory ids it closes")
    python: str | None = Field(None, description="the Python the rules used, e.g. 3.11.9")
    platform: str = Field("", description="the platform the wheel rule used")
    status: str = Field(description="RECOMMENDED | BLOCKED | NO FIX | REMOVE | UNKNOWN")
    recommended: str | None = None
    change: str | None = Field(None, description="patch | minor | MAJOR (from the installed version)")
    newest_safe: str | None = None
    also_move: list[AlsoMove] = Field(default_factory=list)
    groups: list[str] = Field(default_factory=list, description="matrix groups: their members move in the same step")
    line: str | None = Field(None, description="release-line status of the recommended version (§4c)")
    proof: str = Field("not run", description="yes | no | not known | not run")
    proof_note: str = ""
    skipped: list[Skipped] = Field(default_factory=list, description="lower versions and why not (at most 20)")
    notes: list[str] = Field(default_factory=list)


class PythonOption(BaseModel):
    """One newer Python release cycle, checked against every installed package (§4d)."""

    version: str = Field(description="release cycle, e.g. 3.13")
    eol: str | None = None
    ready: bool
    as_is: int = Field(0, description="packages whose installed version already supports it")
    upgrades: list[str] = Field(default_factory=list, description="'name installed -> version' needed for it")
    blockers: list[str] = Field(default_factory=list, description="'name: why' with no release for it")
    unknown: list[str] = Field(default_factory=list, description="not on PyPI: not checked")


class PythonReadiness(BaseModel):
    location: str
    current: str = Field(description="the environment's Python")
    eol: str | None = None
    options: list[PythonOption] = Field(default_factory=list)
    recommended: str | None = Field(None, description="the newest supported Python every package is ready for")
    note: str = ""


class ResourceAdvice(BaseModel):
    """A non-Python resource from the matrix (§4d): end of life, and the next version that every declared need of the
    other resources accepts."""

    name: str
    version: str
    product: str | None = None
    cycle: str | None = None
    eol: str | None = None
    status: str = Field(description="supported | DUE | EOL | MANUAL | UNKNOWN")
    recommended: str | None = None
    newest_supported: str | None = None
    blocked_by: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class Finding(BaseModel):
    id: str = Field(description="canonical id: CVE first, else GHSA, else the source id")
    aliases: list[str] = Field(default_factory=list)
    ecosystem: str = "PyPI"
    package: str
    version: str
    severity: Severity = Severity.UNKNOWN
    severity_source: str | None = Field(None, description="where the severity came from: ghsa, osv, nvd")
    cvss: list[Cvss] = Field(default_factory=list)
    malicious: bool = Field(False, description="reported as a malicious package (OSV MAL-)")
    kev: bool = False
    kev_date_added: str | None = None
    epss: float | None = None
    epss_percentile: float | None = None
    epss_date: str | None = None
    fixed_versions: list[str] = Field(default_factory=list)
    next_fix: str | None = None
    locations: list[str] = Field(default_factory=list)
    pinned: bool = True
    sources: list[str] = Field(default_factory=list)
    summary: str = ""
    status: str = "open"
    published: str | None = Field(None, description="earliest publication date of the merged advisories")
    clock_start: str | None = Field(None, description="date the deadline counts from")
    clock_source: str | None = Field(None, description="record (vulniproof-decisions.json) | published")
    deadline: str | None = Field(None, description="date a decision is due; None: no deadline for this class")
    policy: str = Field(
        "",
        description="remove-now | overdue | due | excepted | exception-expired | no-deadline | no-date",
    )
    exception: str | None = Field(None, description="the matching exception: owner, reason, expiry")
    dependencies: Dependencies | None = Field(None, description="dependency context (architecture §4b)")
    horizon: Horizon | None = Field(None, description="support horizon of its release line (§4c, --horizon)")

    @property
    def key(self) -> str:
        return f"{self.ecosystem}:{self.package}:{self.version}:{self.id}"


class SourceInfo(BaseModel):
    name: str
    status: str = Field(description="ok | failed | skipped")
    detail: str = ""
    fetched_at: str | None = None


class TargetInfo(BaseModel):
    kind: str
    path: str
    components: int = 0
    error: str | None = None


class Issue(BaseModel):
    """A result of a check (A1-A7) that is not a published advisory: a look-alike name, a model file that runs
    code, an unpinned model, a committed .env file ... It breaks the policy only when [tool.vulniproof.ai]
    fail_on names its code (default: pickle-runs-code)."""

    check: str = Field(description="A1 ... A7")
    code: str = Field(description="the result, e.g. lookalike, pickle-runs-code, unpinned-model, env-tracked")
    level: str = Field("warning", description="error | warning | note")
    package: str = Field(description="what it is about: a package, a model, a file or a setting (never a value)")
    version: str | None = None
    locations: list[str] = Field(default_factory=list, description="file or file:line, relative to the root")
    message: str
    suggestion: str | None = None


class PolicyResult(BaseModel):
    fail_on: str
    today: str
    breaks: bool
    reasons: list[str] = Field(default_factory=list, description="why the policy breaks, one line per finding")
    notes: list[str] = Field(default_factory=list)
    decisions_file: str | None = None


DECISION_KINDS = (
    "first_seen",
    "installed_with_known_findings",
    "malicious_not_installed",
    "malicious_installed_by_override",
)


class Decision(BaseModel):
    """One entry of vulniproof-decisions.json (schema `decisions/v1`). The earliest entry for a package and
    advisory starts that finding's deadline clock."""

    model_config = ConfigDict(extra="forbid")

    kind: str
    ecosystem: str = "PyPI"
    package: str
    version: str
    id: str
    severity: Severity = Severity.UNKNOWN
    date: str
    by: str = "unknown"
    note: str = ""


class FixStep(BaseModel):
    """One step of the fix order: a package, or packages that need each other, in one place (added in 0.1.0)."""

    order: int
    location: str
    packages: list[str] = Field(description="fix in this order: what the others need comes first")
    severity: Severity
    kev: bool = False
    malicious: bool = False
    deadline: str | None = None
    known: bool = Field(True, description="False: no installed metadata, so ties between packages are not known")
    why: list[str] = Field(default_factory=list, description="which package needs which; fixes a limit blocks")
    groups: list[str] = Field(default_factory=list, description="matrix groups the step's packages belong to (§4c)")


class ScanResult(BaseModel):
    schema_version: str = SCHEMA_VERSION
    tool: str = "vulniproof"
    tool_version: str
    generated_at: str
    root: str = Field(description="what was scanned, as given on the command line")
    targets: list[TargetInfo] = Field(default_factory=list)
    sources: list[SourceInfo] = Field(default_factory=list)
    components: list[Component] = Field(default_factory=list)
    unchecked: list[Unchecked] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    policy: PolicyResult | None = None
    issues: list[Issue] = Field(default_factory=list, description="results of the A1-A7 checks")
    fix_order: list[FixStep] = Field(default_factory=list, description="the order to fix findings in (§4b)")
    matrix: MatrixInfo | None = Field(None, description="the compatibility matrix in force (§4c)")
    runtimes: list[Runtime] = Field(default_factory=list, description="runtime end of life (§4c, --horizon)")
    advice: list[Advice] = Field(default_factory=list, description="recommended versions (§4d, advise)")
    python_readiness: list[PythonReadiness] = Field(default_factory=list, description="newer Pythons (§4d, advise)")
    resources: list[ResourceAdvice] = Field(default_factory=list, description="matrix resources (§4d, advise)")
    # location -> package -> {"version", "requires"}: installed metadata of venv targets, for the dependency context.
    # Private: neither in the JSON nor in the schema.
    _graph: dict[str, dict[str, dict[str, object]]] = PrivateAttr(default_factory=dict)

    def counts(self) -> dict[str, int]:
        out = {s.value: 0 for s in Severity}
        for f in self.findings:
            out[f.severity.value] += 1
        return out
