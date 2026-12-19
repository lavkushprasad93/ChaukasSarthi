"""Sigma YAML rule loading and validation."""

import re
from datetime import date
from pathlib import Path
from typing import Any, Literal
from uuid import UUID

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from chaukas_sarthi.detect.sigma_correlation import Correlation, EventCount, TemporalOrdered
from chaukas_sarthi.detect.sigma_eval import SigmaError, compile_detection, compile_logsource
from chaukas_sarthi.schema import Severity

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


class _RuleInfo(BaseModel):
    """What every alerting rule declares."""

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


class SigmaRule(_RuleInfo):
    """A rule that matches single events."""

    logsource: dict[str, str]
    detection: dict[str, Any]


class BaseRule(BaseModel):
    """A named event pattern that only a correlation uses. It raises no alert itself."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    title: str
    name: str
    logsource: dict[str, str]
    detection: dict[str, Any]


class CorrelationRule(_RuleInfo):
    """A rule over several events. `bases` and `burst` are filled in from the same file."""

    name: str
    correlation: Correlation
    bases: tuple[BaseRule, ...] = ()
    burst: EventCount | None = None


Rule = SigmaRule | CorrelationRule


def load_rule_file(path: Path) -> list[Rule]:
    """Load one rule file: a single rule, or correlation rules with the base rules they use.

    Raises SigmaError if anything in it is invalid or unsupported.
    """
    try:
        documents = list(yaml.safe_load_all(path.read_text(encoding="utf-8")))
        if len(documents) == 1:
            rules: list[Rule] = [SigmaRule.model_validate(documents[0])]
        else:
            rules = _link_correlations(documents)
        for rule in rules:
            for part in [rule] if isinstance(rule, SigmaRule) else rule.bases:
                compile_logsource(part.logsource)
                compile_detection(part.detection)
    except (yaml.YAMLError, ValidationError, SigmaError) as exc:
        raise SigmaError(f"{path.name}: {exc}") from exc
    return rules


def _link_correlations(documents: list[Any]) -> list[Rule]:
    """Replace the rule names in correlations with the rules themselves."""
    bases: dict[str, BaseRule] = {}
    correlations: dict[str, CorrelationRule] = {}
    for document in documents:
        if isinstance(document, dict) and "correlation" in document:
            rule = CorrelationRule.model_validate(document)
            correlations[rule.name] = rule
        else:
            base = BaseRule.model_validate(document)
            bases[base.name] = base
    if len(bases) + len(correlations) != len(documents):
        raise SigmaError("rule names in one file must be unique")

    linked: list[Rule] = []
    used: set[str] = set()
    for rule in correlations.values():
        names = rule.correlation.rules
        burst = rule.correlation
        if isinstance(burst, TemporalOrdered):
            first = correlations.get(names[0])
            if first is None or not isinstance(first.correlation, EventCount):
                raise SigmaError(f"'{names[0]}' must be an event_count correlation in this file")
            burst = first.correlation
            if len(burst.group_by) != len(rule.correlation.group_by):
                raise SigmaError(f"'{rule.name}' must group by as many fields as '{names[0]}'")
            names = (*burst.rules, names[1])
        if unknown := set(names) - bases.keys():
            raise SigmaError(f"unknown rules {sorted(unknown)}")
        used |= set(names)
        linked.append(
            rule.model_copy(update={"bases": tuple(bases[n] for n in names), "burst": burst})
        )
    if unused := bases.keys() - used:
        raise SigmaError(f"rules {sorted(unused)} are not used by a correlation")
    return linked


def load_rules(folder: Path = RULES_DIR) -> list[Rule]:
    """Load every rule in a folder, in file-name order."""
    rules: dict[UUID, Rule] = {}
    for path in sorted(folder.glob("*.yml")):
        for rule in load_rule_file(path):
            if rule.id in rules:
                raise SigmaError(f"{path.name}: duplicate rule id {rule.id}")
            rules[rule.id] = rule
    return list(rules.values())
