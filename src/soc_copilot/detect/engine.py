"""Runs rules over events and emits alerts."""

import hashlib
from collections.abc import Iterable, Iterator
from typing import NamedTuple

from soc_copilot.detect.sigma_correlation import (
    Burst,
    EventCount,
    Match,
    find_bursts,
    find_followed,
)
from soc_copilot.detect.sigma_eval import (
    Matcher,
    compile_detection,
    compile_logsource,
    field_value,
)
from soc_copilot.detect.sigma_loader import BaseRule, CorrelationRule, Rule, SigmaRule
from soc_copilot.schema import Alert, Event


class _Compiled(NamedTuple):
    """A pattern over single events. `rule` is None for the base rules of a correlation."""

    index: int
    rule: SigmaRule | None
    in_logsource: Matcher
    matches: Matcher


class Detector:
    """A compiled set of rules. Keeps no events between runs."""

    def __init__(self, rules: Iterable[Rule]) -> None:
        self._patterns: list[_Compiled] = []
        self._correlations: list[tuple[CorrelationRule, list[int]]] = []
        for rule in rules:
            if isinstance(rule, CorrelationRule):
                bases = [self._compile(None, base) for base in rule.bases]
                self._correlations.append((rule, bases))
            else:
                self._compile(rule, rule)
        self._by_source: dict[tuple[str | None, int], list[_Compiled]] = {}

    def run(self, events: Iterable[Event]) -> Iterator[Alert]:
        """Yield every alert for one log. Correlation alerts come last."""
        matched: dict[int, list[Event]] = {}
        for event in events:
            for pattern in self._candidates(event):
                if not pattern.matches(event):
                    continue
                if pattern.rule:
                    yield _alert(pattern.rule, (event,))
                else:
                    matched.setdefault(pattern.index, []).append(event)
        for rule, bases in self._correlations:
            yield from _correlate(rule, [matched.get(index, []) for index in bases])

    def _compile(self, rule: SigmaRule | None, source: SigmaRule | BaseRule) -> int:
        index = len(self._patterns)
        in_logsource = compile_logsource(source.logsource)
        matches = compile_detection(source.detection)
        self._patterns.append(_Compiled(index, rule, in_logsource, matches))
        return index

    def _candidates(self, event: Event) -> list[_Compiled]:
        """The patterns whose log source covers the event. Depends only on channel and ID."""
        source = (event.channel, event.event_id)
        if source not in self._by_source:
            self._by_source[source] = [p for p in self._patterns if p.in_logsource(event)]
        return self._by_source[source]


def _correlate(rule: CorrelationRule, events: list[list[Event]]) -> Iterator[Alert]:
    burst_rule = rule.burst
    bursts = list(
        find_bursts(_matches(events[0], burst_rule), burst_rule.condition.gte, burst_rule.timespan)
    )
    if isinstance(rule.correlation, EventCount):
        yield from (_alert(rule, burst.evidence) for burst in _in_time_order(bursts))
        return
    followers = _matches(events[1], rule.correlation)
    for evidence in find_followed(_in_time_order(bursts), followers, rule.correlation.timespan):
        yield _alert(rule, evidence)


def _in_time_order(bursts: list[Burst]) -> list[Burst]:
    return sorted(bursts, key=lambda burst: (burst.evidence[-1].timestamp, burst.key))


def _matches(events: list[Event], correlation: EventCount) -> Iterator[Match]:
    """Attach group keys. An event that lacks a grouping field cannot be correlated."""
    for event in events:
        key = tuple(field_value(event, field) for field in correlation.group_by)
        if None not in key:
            yield Match(event, key)


def _alert(rule: Rule, evidence: tuple[Event, ...]) -> Alert:
    last = evidence[-1]
    refs = tuple(event.raw_ref for event in evidence)
    # Derived from the rule and evidence, so the same input always gives the same ID.
    digest = hashlib.sha256("|".join((str(rule.id), *refs)).encode()).hexdigest()
    return Alert(
        alert_id=digest[:16],
        rule_id=str(rule.id),
        rule_title=rule.title,
        severity=rule.level,
        techniques=rule.techniques,
        tactics=rule.tactics,
        timestamp=last.timestamp,
        host=last.host,
        user=last.user,
        evidence=refs,
    )
