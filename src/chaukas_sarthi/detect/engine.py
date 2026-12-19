"""Runs rules over events and emits alerts."""

import hashlib
from collections.abc import Iterable, Iterator
from datetime import timedelta
from typing import NamedTuple

from chaukas_sarthi.detect.sigma_correlation import (
    EventCount,
    Match,
    TemporalOrdered,
    find_bursts,
    find_followed,
)
from chaukas_sarthi.detect.sigma_eval import (
    Matcher,
    compile_detection,
    compile_logsource,
    field_value,
)
from chaukas_sarthi.detect.sigma_loader import BaseRule, CorrelationRule, Rule, SigmaRule
from chaukas_sarthi.schema import Alert, Event

# Matches of one rule by the same program on the same computer within this time are one alert.
REPEAT_WINDOW = timedelta(hours=1)


class Detection(NamedTuple):
    """An alert with its evidence events, in the same order as `alert.evidence`."""

    alert: Alert
    events: tuple[Event, ...]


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

    def run(self, events: Iterable[Event]) -> list[Alert]:
        """Every alert for one log, in time order."""
        return [detection.alert for detection in self.detections(events)]

    def detections(self, events: Iterable[Event]) -> list[Detection]:
        """Like `run`, with the evidence events."""
        matched: dict[int, list[Event]] = {}
        for event in events:
            for pattern in self._candidates(event):
                if pattern.matches(event):
                    matched.setdefault(pattern.index, []).append(event)

        found: list[Detection] = []
        for pattern in self._patterns:
            if pattern.rule:
                for group in _merge_repeats(matched.get(pattern.index, [])):
                    found.append(_detection(pattern.rule, group, group[0]))
        for rule, bases in self._correlations:
            found += _correlate(rule, [matched.get(index, []) for index in bases])
        return sorted(found, key=lambda d: (d.alert.timestamp, d.alert.alert_id))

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


def _merge_repeats(events: list[Event]) -> list[tuple[Event, ...]]:
    """Group events with the same host, program and parent that start within REPEAT_WINDOW."""
    groups: list[list[Event]] = []
    latest: dict[tuple[str, ...], list[Event]] = {}
    for event in sorted(events, key=lambda event: event.timestamp):
        key = (event.host, (event.process_image or "").lower(), (event.parent_image or "").lower())
        group = latest.get(key)
        if group is None or event.timestamp - group[0].timestamp > REPEAT_WINDOW:
            group = latest[key] = []
            groups.append(group)
        group.append(event)
    return [tuple(group) for group in groups]


def _correlate(rule: CorrelationRule, events: list[list[Event]]) -> Iterator[Detection]:
    count = rule.burst.condition.gte
    bursts = list(find_bursts(_matches(events[0], rule.burst), count, rule.burst.timespan))
    if isinstance(rule.correlation, EventCount):
        yield from (_detection(rule, b.evidence, b.evidence[-1]) for b in bursts)
        return
    followers = _matches(events[1], rule.correlation)
    for evidence in find_followed(bursts, followers, rule.correlation.timespan):
        yield _detection(rule, evidence, evidence[-1])


def _matches(events: list[Event], correlation: EventCount | TemporalOrdered) -> Iterator[Match]:
    """Attach group keys. An event that lacks a grouping field cannot be correlated."""
    for event in events:
        key = tuple(field_value(event, field) for field in correlation.group_by)
        if None not in key:
            yield Match(event, key)


def _detection(rule: Rule, events: tuple[Event, ...], trigger: Event) -> Detection:
    refs = tuple(event.raw_ref for event in events)
    # Derived from the rule and evidence, so the same input always gives the same ID.
    digest = hashlib.sha256("|".join((str(rule.id), *refs)).encode()).hexdigest()
    alert = Alert(
        alert_id=digest[:16],
        rule_id=str(rule.id),
        rule_title=rule.title,
        severity=rule.level,
        techniques=rule.techniques,
        tactics=rule.tactics,
        timestamp=trigger.timestamp,
        host=trigger.host,
        user=trigger.user,
        evidence=refs,
    )
    return Detection(alert, events)
