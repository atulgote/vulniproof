"""Project settings: [tool.vulniproof] in pyproject.toml, or vulniproof.toml (design §6.6). Validated; unknown
keys are an error so a typo never silently turns a check off."""

from __future__ import annotations

import datetime as dt
import os
import re
import tomllib
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

FailOn = Literal["none", "deadline", "malicious", "kev", "critical", "high", "medium", "low", "any"]
DECISIONS_FILE = "vulniproof-decisions.json"

_DAYS = re.compile(r"^(\d{1,4})d$")


class ConfigError(Exception):
    pass


def _days(value: object) -> int | None:
    """'14d' or 14 -> 14; 'none' -> no deadline."""
    if value is None or (isinstance(value, str) and value.strip().lower() == "none"):
        return None
    if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 9999:
        return value
    if isinstance(value, str) and (m := _DAYS.match(value.strip().lower())):
        return int(m.group(1))
    raise ValueError(f'{value!r}: a deadline is a number of days such as "14d", or "none"')


class Deadlines(BaseModel):
    """Days from the clock start until a decision is due. Defaults (owner decision 2026-12-08, CISA basis):
    KEV 14 days (BOD 22-01), Critical 15 and High 30 days (BOD 19-02), Medium 90 days, Low none.
    A malicious package has no deadline: it is due now."""

    model_config = ConfigDict(extra="forbid")

    kev: int | None = 14
    critical: int | None = 15
    high: int | None = 30
    medium: int | None = 90
    low: int | None = None

    @field_validator("*", mode="before")
    @classmethod
    def _parse(cls, value: object) -> int | None:
        return _days(value)


class Exception_(BaseModel):
    """An accepted finding: owned, explained and ending on a date. A malicious package cannot be excepted."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(description="advisory id or alias (CVE, GHSA, PYSEC ...)")
    package: str | None = None
    version: str | None = None
    owner: str
    reason: str
    control: str = ""
    expires: dt.date

    @field_validator("id", "owner", "reason")
    @classmethod
    def _not_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("must not be empty")
        return value.strip()


class Policy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    fail_on: FailOn = "deadline"
    deadlines: Deadlines = Field(default_factory=Deadlines)


IssueCode = Literal[
    # A1 package names and pins
    "not-on-pypi", "lookalike", "new-package", "unknown-version", "yanked-pin", "old-pin",
    # A3 model files and unsafe loading
    "pickle-runs-code", "pickle-unknown-import", "pickle-not-checked", "pickle-format", "pickle-load",
    "unsafe-load", "load-default", "trust-remote-code",
    # A4 model pinning, A5 notebooks, A6 secrets and services
    "unpinned-model", "notebook-install", "env-tracked", "env-not-ignored", "example-has-values", "open-service",
]  # fmt: skip


class Ai(BaseModel):
    """[tool.vulniproof.ai]. Owner decisions 2026-12-08: A1 warns and never fails unless asked; a model file
    whose pickle imports a command-running callable breaks the policy by default; an unpinned model warns."""

    model_config = ConfigDict(extra="forbid")

    lookalike_check: bool = Field(True, description="A1 on requirement files, check and install")
    new_package_days: int = Field(90, ge=0, le=3650, description="first upload younger than this: new-package")
    old_pin_years: float = Field(2, gt=0, le=50, description="pinned version older than the newest by this")
    allow_names: list[str] = Field(default_factory=list, description="names never reported (internal packages)")
    file_checks: bool = Field(True, description="A3-A6 on the files of a scanned folder (no network)")
    model_pinning: Literal["required", "warn", "off"] = Field(
        "warn", description="A4: required breaks the policy on an unpinned model, off hides it"
    )
    allow_files: list[str] = Field(
        default_factory=list, description="globs (relative to the root) whose A3-A6 results are not reported"
    )
    fail_on: list[IssueCode] = Field(
        default_factory=lambda: list[IssueCode](["pickle-runs-code"]), description="issue codes that break the policy"
    )

    def failing(self) -> set[str]:
        return set(self.fail_on) | ({"unpinned-model"} if self.model_pinning == "required" else set())


class Project(BaseModel):
    """[project] in vulniproof/settings.toml: the user's answers, the ground truth for every run (architecture
    AD-24). A command-line flag overrides a value for one run; run.json records the values used."""

    model_config = ConfigDict(extra="forbid")

    main_branch: str = Field("main", description="the branch that holds the baseline scan")
    python: str = Field("", description="the Python the project runs on, e.g. 3.11; empty: a venv's, else our own")
    platform: str = Field("", description="where the project runs, e.g. linux-x86_64; empty: this machine")
    test_command: str = Field(
        "", description="how the project's tests run; vulniproof runs it only in `fix dry-run --run-tests` (Q11)"
    )
    download_limit_mb: int = Field(
        200, ge=0, description="most a fix dry run may download for a candidate environment, MB; 0: never (BR-44)"
    )

    @field_validator("python")
    @classmethod
    def _python(cls, value: str) -> str:
        value = value.strip()
        if value and not re.fullmatch(r"3\.\d{1,2}(\.\d{1,3})?", value):
            raise ValueError(f"{value!r}: give a Python 3 version as X.Y or X.Y.Z, e.g. 3.11")
        return value

    @field_validator("main_branch")
    @classmethod
    def _branch(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("must not be empty")
        return value.strip()


class Store(BaseModel):
    """[store]: what of vulniproof/ is committed (written as vulniproof/.gitignore)."""

    model_config = ConfigDict(extra="forbid")

    commit: Literal["records", "all", "none"] = "records"


def rel_path(value: str) -> str:
    """A path relative to the project root as settings and the matrix write it: '/' separators, no './'."""
    value = value.strip().replace("\\", "/")
    while value.startswith("./"):
        value = value[2:]
    return value.rstrip("/")


class Config(BaseModel):
    model_config = ConfigDict(extra="forbid")

    exclude: list[str] = Field(default_factory=list, description="paths under the root that are not scanned")
    enrich: bool = True
    nvd: bool | None = Field(
        None,
        description="NVD severity for findings without one (PK-12): true on, false off, unset: on when NVD_API_KEY "
        "is set",
    )
    policy: Policy = Field(default_factory=Policy)
    exceptions: list[Exception_] = Field(default_factory=list)
    ai: Ai = Field(default_factory=Ai)
    project: Project = Field(default_factory=Project)
    store: Store = Field(default_factory=Store)
    environments: dict[str, list[str]] = Field(
        default_factory=dict,
        description="which requirement files belong to which environment (relative paths), for the matrix "
        "(BR-15); an environment not named here is checked against every requirement file",
    )

    @field_validator("environments")
    @classmethod
    def _environments(cls, value: dict[str, list[str]]) -> dict[str, list[str]]:
        pairs: dict[str, list[str]] = {}
        for env, files in value.items():
            for given in (env, *files):
                path = rel_path(given)
                if not path or os.path.isabs(path) or ".." in path.split("/"):
                    raise ValueError(
                        f"{given!r}: give a path relative to the project root, e.g. .venv or requirements.txt"
                    )
            pairs[rel_path(env)] = sorted({rel_path(f) for f in files})
        return pairs


SETTINGS_FILES = (
    (os.path.join("vulniproof", "settings.toml"), None),
    ("vulniproof.toml", None),
    ("pyproject.toml", ("tool", "vulniproof")),
)


def load(root: str, *more: str) -> tuple[Config, str | None]:
    """Returns the settings and the file they came from (None: defaults). Looks in `root`, then in each of `more`
    (the project root): vulniproof/settings.toml, vulniproof.toml, pyproject.toml [tool.vulniproof]."""
    seen: set[str] = set()
    for base in (root, *more):
        key = os.path.normcase(os.path.abspath(base))
        if key in seen:
            continue
        seen.add(key)
        found = _load_from(base)
        if found is not None:
            return found
    return Config(), None


def _load_from(root: str) -> tuple[Config, str] | None:
    for name, table in SETTINGS_FILES:
        path = os.path.join(root, name)
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "rb") as fh:
                data = tomllib.load(fh)
        except (tomllib.TOMLDecodeError, OSError) as exc:
            raise ConfigError(f"{path}: {exc}") from exc
        if table:
            for part in table:
                data = data.get(part) or {}
            if not data:
                continue
        try:
            return Config.model_validate(data), path
        except ValidationError as exc:
            raise ConfigError(f"{path}: {exc}") from exc
    return None
