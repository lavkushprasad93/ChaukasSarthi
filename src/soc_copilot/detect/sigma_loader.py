"""Sigma YAML rule loading and validation."""

import re
from datetime import date
from pathlib import Path
from typing import Any, Literal
from uuid import UUID

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from soc_copilot.detect.sigma_eval import SigmaError, compile_detection, compile_logsource
from soc_copilot.schema import Severity

RULES_DIR = Path(__file__).resolve().parents[1] / "rules" / "sigma"

TACTICS = (
    "reconnaissance",
    "resource-development",
    "initial-access",
    "execution",
    "persistence",
    "privilege-escalation",
    "defense-evasion",
    "credential-access",
    "discovery",
    "lateral-movement",
    "collection",
    "command-and-control",
    "exfiltration",
    "impact",
)
_TECHNIQUE_TAG = re.compile(r"attack\.(t\d{4}(?:\.\d{3})?)")


class SigmaRule(BaseModel):
    """The parts of a Sigma rule this project uses."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    title: str
    id: UUID
    status: Literal["experimental", "test", "stable"]
    description: str
    references: tuple[str, ...] = ()
    author: str | None = None
    date: date
    modified: date | None = None
    tags: tuple[str, ...] = Field(min_length=1)
    logsource: dict[str, str]
    detection: dict[str, Any]
    falsepositives: tuple[str, ...] = Field(min_length=1)
    level: Severity

    @field_validator("tags")
    @classmethod
    def _known_attack_tags(cls, tags: tuple[str, ...]) -> tuple[str, ...]:
        for tag in tags:
            if not _TECHNIQUE_TAG.fullmatch(tag) and tag.removeprefix("attack.") not in TACTICS:
                raise ValueError(f"unknown tag '{tag}'")
        return tags

    @property
    def techniques(self) -> tuple[str, ...]:
        found = (_TECHNIQUE_TAG.fullmatch(tag) for tag in self.tags)
        return tuple(match[1].upper() for match in found if match)

    @property
    def tactics(self) -> tuple[str, ...]:
        return tuple(tag.removeprefix("attack.") for tag in self.tags if tag[7:] in TACTICS)


def load_rule(path: Path) -> SigmaRule:
    """Load one rule file. Raises SigmaError if it is invalid or unsupported."""
    try:
        rule = SigmaRule.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))
        compile_logsource(rule.logsource)
        compile_detection(rule.detection)
    except (yaml.YAMLError, ValidationError, SigmaError) as exc:
        raise SigmaError(f"{path.name}: {exc}") from exc
    return rule


def load_rules(folder: Path = RULES_DIR) -> list[SigmaRule]:
    """Load every rule in a folder, in file-name order."""
    rules: dict[UUID, SigmaRule] = {}
    for path in sorted(folder.glob("*.yml")):
        rule = load_rule(path)
        if rule.id in rules:
            raise SigmaError(f"{path.name}: duplicate rule id {rule.id}")
        rules[rule.id] = rule
    return list(rules.values())
