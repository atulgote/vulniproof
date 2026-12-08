"""Project settings: [tool.vulniproof] in pyproject.toml, or vulniproof.toml (design §6.6). Validated; unknown
keys are an error so a typo never silently turns a check off."""

from __future__ import annotations

import os
import tomllib
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

FailOn = Literal["none", "malicious", "kev", "critical", "high", "medium", "low", "any"]


class ConfigError(Exception):
    pass


class Config(BaseModel):
    model_config = ConfigDict(extra="forbid")

    exclude: list[str] = Field(default_factory=list, description="paths under the root that are not scanned")
    fail_on: FailOn = "none"
    enrich: bool = True


def load(root: str) -> tuple[Config, str | None]:
    """Returns the settings and the file they came from (None: defaults)."""
    for name, table in (("vulniproof.toml", None), ("pyproject.toml", ("tool", "vulniproof"))):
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
    return Config(), None
