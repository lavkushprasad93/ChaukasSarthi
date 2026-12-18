"""Turns alerts into features for ranking.

Left out on purpose, because they would let a model recognise the recording instead of the attack:
host and user names, dates, time of day, the data source and the log file.
"""

import math
from collections import Counter, defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import timedelta
from typing import NamedTuple

from soc_copilot.schema import Alert, Event, Severity

NEARBY = timedelta(minutes=10)
SAME_RULE = timedelta(hours=1)
SEVERITY_RANK = {level: rank for rank, level in enumerate(Severity)}

_USER_FOLDERS = ("\\appdata\\", "\\temp\\", "\\users\\public\\", "\\programdata\\", "\\downloads\\")
_SYSTEM_ACCOUNTS = {"system", "local service", "network service"}


class AlertRecord(NamedTuple):
    """An alert with its first evidence event and the group of logs it came from."""

    alert: Alert
    event: Event
    group: str


@dataclass(frozen=True)
class AlertFeatures:
    """None means that the event has no such value, for example no process."""

    rule: str
    severity: int
    tactic: str
    # Share of the known log groups in which the program, or parent and program, was started.
    program_share: float | None
    parent_child_share: float | None
    program_folder: str
    user_type: str
    command_length: int | None
    command_entropy: float | None
    # Events merged into the alert.
    repeats: int
    # Other alerts on the same computer within NEARBY.
    alerts_nearby: int
    rules_nearby: int
    tactics_nearby: int
    # Other alerts of the same rule on the same computer within SAME_RULE.
    same_rule_nearby: int


class Rarity:
    """How many groups of logs started a program. Fit it on training groups only."""

    def __init__(self, started: Iterable[tuple[str, Iterable[tuple[str, str]]]]) -> None:
        """`started` holds (group, (parent, program) pairs) for each log."""
        self._programs: dict[str, set[str]] = defaultdict(set)
        self._pairs: dict[tuple[str, str], set[str]] = defaultdict(set)
        self._groups: set[str] = set()
        for group, pairs in started:
            for parent, program in pairs:
                self._groups.add(group)
                self._programs[program].add(group)
                self._pairs[parent, program].add(group)

    def program_share(self, program: str, group: str) -> float:
        return self._share(self._programs.get(program, set()), group)

    def pair_share(self, parent: str, program: str, group: str) -> float:
        return self._share(self._pairs.get((parent, program), set()), group)

    def _share(self, seen_in: set[str], group: str) -> float:
        # An alert's own group does not count. Otherwise every program in a training alert would
        # look known, unlike the ones in new logs.
        total = len(self._groups - {group})
        return len(seen_in - {group}) / total if total else 0.0


def build_features(records: Sequence[AlertRecord], rarity: Rarity) -> list[AlertFeatures]:
    """Features for every record, in the same order. Pass all alerts of a group together."""
    by_computer: dict[tuple[str, str], list[AlertRecord]] = defaultdict(list)
    for record in records:
        by_computer[record.group, record.alert.host].append(record)
    return [
        _features(record, by_computer[record.group, record.alert.host], rarity)
        for record in records
    ]


def _features(
    record: AlertRecord, same_computer: list[AlertRecord], rarity: Rarity
) -> AlertFeatures:
    alert, event, group = record
    others = [
        (abs(other.alert.timestamp - alert.timestamp), other.alert)
        for other in same_computer
        if other.alert.alert_id != alert.alert_id
    ]
    nearby = [other for gap, other in others if gap <= NEARBY]
    program, parent = program_name(event.process_image), program_name(event.parent_image)
    command = event.process_commandline
    return AlertFeatures(
        rule=alert.rule_id,
        severity=SEVERITY_RANK[alert.severity],
        tactic=alert.tactics[0] if alert.tactics else "none",
        program_share=rarity.program_share(program, group) if program else None,
        parent_child_share=(
            rarity.pair_share(parent, program, group) if program and parent else None
        ),
        program_folder=_folder(event.process_image),
        user_type=_user_type(event.user),
        command_length=len(command) if command else None,
        command_entropy=_entropy(command) if command else None,
        repeats=len(alert.evidence),
        alerts_nearby=len(nearby),
        rules_nearby=len({other.rule_id for other in nearby} - {alert.rule_id}),
        tactics_nearby=len({t for other in nearby for t in other.tactics} - set(alert.tactics)),
        same_rule_nearby=sum(
            gap <= SAME_RULE and other.rule_id == alert.rule_id for gap, other in others
        ),
    )


def program_name(path: str | None) -> str | None:
    """File name of a Windows path in lower case."""
    return path.rsplit("\\", 1)[-1].lower() if path else None


def _folder(path: str | None) -> str:
    if not path:
        return "none"
    path = path.lower()
    if any(folder in path for folder in _USER_FOLDERS):
        return "user"
    if "\\program files" in path:
        return "program files"
    return "windows" if ":\\windows\\" in path else "other"


def _user_type(user: str | None) -> str:
    if not user:
        return "none"
    name = user.rsplit("\\", 1)[-1].lower()
    if name in _SYSTEM_ACCOUNTS:
        return "system"
    return "computer" if name.endswith("$") else "person"


def _entropy(text: str) -> float:
    """Shannon entropy in bits per character."""
    total = len(text)
    return -sum(n / total * math.log2(n / total) for n in Counter(text).values())
