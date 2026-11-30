"""
Configuration loading.

Precedence, highest first: CLI flags, CLOUDGUARD_* environment variables,
the YAML config file, then built-in defaults. The CLI applies its own flags
on top of what load_config() returns.
"""

import os
from collections.abc import Mapping
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from cloudguard.models import Finding, Severity

DEFAULT_CONFIG_FILE = Path("cloudguard.yaml")


class ConfigError(Exception):
    """Raised when the configuration is missing, unreadable or invalid."""


class Exclusion(BaseModel):
    """An accepted risk. A reason is mandatory so the decision is documented."""

    model_config = ConfigDict(extra="forbid")

    rule: str = Field(min_length=1, description="Rule ID or glob, e.g. CG-S3-*")
    resource: str = Field(min_length=1, description="Resource ID or glob")
    reason: str

    @field_validator("reason")
    @classmethod
    def reason_not_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("every exclusion needs a non-empty reason")
        return value

    def matches(self, finding: Finding) -> bool:
        return fnmatchcase(finding.rule_id, self.rule) and fnmatchcase(
            finding.resource_id, self.resource
        )


class RulesConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    disabled: list[str] = Field(default_factory=list)


OutputFormat = Literal["console", "json", "html"]


class OutputConfig(BaseModel):
    """
    Report formats used when --output is not given on the command line.
    Console output goes to stdout; other formats are written to directory.
    """

    model_config = ConfigDict(extra="forbid")

    formats: list[OutputFormat] = Field(
        default_factory=lambda: list[OutputFormat](["console"]),
        min_length=1,
    )
    directory: Path = Path("reports")


class Config(BaseModel):
    model_config = ConfigDict(extra="forbid")

    profile: str | None = None
    regions: list[str] = Field(default_factory=list)
    min_severity: Severity = Severity.INFO
    fail_on: Severity = Severity.HIGH
    max_workers: int = Field(default=8, ge=1, le=64)
    rules: RulesConfig = Field(default_factory=RulesConfig)
    exclude: list[Exclusion] = Field(default_factory=list)
    output: OutputConfig = Field(default_factory=OutputConfig)


def _read_file(path: Path) -> dict:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except OSError as error:
        raise ConfigError(f"Cannot read config file {path}: {error}") from error
    except yaml.YAMLError as error:
        raise ConfigError(f"Invalid YAML in {path}: {error}") from error

    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ConfigError(f"Config file {path} must contain a mapping at the top")
    return data


def _read_env(env: Mapping[str, str]) -> dict:
    values: dict = {}

    if env.get("CLOUDGUARD_PROFILE"):
        values["profile"] = env["CLOUDGUARD_PROFILE"]

    if env.get("CLOUDGUARD_REGIONS"):
        values["regions"] = [
            region.strip()
            for region in env["CLOUDGUARD_REGIONS"].split(",")
            if region.strip()
        ]

    if env.get("CLOUDGUARD_MIN_SEVERITY"):
        values["min_severity"] = env["CLOUDGUARD_MIN_SEVERITY"].lower()

    if env.get("CLOUDGUARD_FAIL_ON"):
        values["fail_on"] = env["CLOUDGUARD_FAIL_ON"].lower()

    return values


def _format_validation_error(error: ValidationError, source: str) -> str:
    lines = [f"Invalid configuration ({source}):"]
    for item in error.errors():
        location = ".".join(str(part) for part in item["loc"]) or "(root)"
        lines.append(f"  - {location}: {item['msg']}")
    return "\n".join(lines)


def load_config(
    path: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> Config:
    """
    Build a Config from the file and environment.

    If path is None, ./cloudguard.yaml is used when it exists. An explicit
    path that does not exist is an error.
    """
    if env is None:
        env = os.environ

    data: dict = {}
    source = "defaults"

    if path is not None:
        if not path.is_file():
            raise ConfigError(f"Config file not found: {path}")
        data = _read_file(path)
        source = str(path)
    elif DEFAULT_CONFIG_FILE.is_file():
        data = _read_file(DEFAULT_CONFIG_FILE)
        source = str(DEFAULT_CONFIG_FILE)

    data.update(_read_env(env))

    try:
        return Config.model_validate(data)
    except ValidationError as error:
        raise ConfigError(_format_validation_error(error, source)) from error


def apply_exclusions(
    findings: list[Finding],
    exclusions: list[Exclusion],
) -> tuple[list[Finding], list[Finding]]:
    """Split findings into (kept, suppressed) according to the exclusions."""
    kept: list[Finding] = []
    suppressed: list[Finding] = []

    for finding in findings:
        if any(exclusion.matches(finding) for exclusion in exclusions):
            suppressed.append(finding)
        else:
            kept.append(finding)

    return kept, suppressed
