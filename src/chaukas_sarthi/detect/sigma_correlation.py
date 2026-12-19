"""Sigma correlation rules: bursts of events, and a burst followed by another event.

Supported: `event_count` over one rule with a `gte` condition, and `temporal_ordered` over an
`event_count` correlation followed by one rule. Both need `group-by` and `timespan`.
"""

import re
from collections.abc import Iterable, Iterator
from datetime import timedelta
from typing import Annotated, Literal, NamedTuple

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field

from chaukas_sarthi.schema import Event

_UNITS = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}


def _parse_timespan(value: object) -> timedelta:
    match = re.fullmatch(r"(\d+)([smhd])", str(value))
    if not match or int(match[1]) == 0:
        raise ValueError(f"timespan must look like 30s, 10m, 2h or 1d, not {value!r}")
    return timedelta(**{_UNITS[match[2]]: int(match[1])})


class _Section(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    group_by: tuple[str, ...] = Field(alias="group-by", min_length=1)
    timespan: Annotated[timedelta, BeforeValidator(_parse_timespan)]


class CountCondition(BaseModel):
    """The only supported comparison: at least `gte` events."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    gte: int = Field(ge=2)


class EventCount(_Section):
    """At least `condition.gte` events of one rule within `timespan`."""

    type: Literal["event_count"]
    rules: tuple[str]
    condition: CountCondition


class TemporalOrdered(_Section):
    """A burst found by the first rule, then an event of the second within `timespan`."""

    type: Literal["temporal_ordered"]
    rules: tuple[str, str]


Correlation = Annotated[EventCount | TemporalOrdered, Field(discriminator="type")]
GroupKey = tuple[str, ...]


class Match(NamedTuple):
    """An event that matched a base rule, reduced to what correlation needs."""

    event: Event
    key: GroupKey


class Burst(NamedTuple):
    """Enough matches close together. It lasts until no match follows within the timespan."""

    key: GroupKey
    evidence: tuple[Event, ...]
    end: Event


def find_bursts(matches: Iterable[Match], count: int, timespan: timedelta) -> Iterator[Burst]:
    """Find bursts in each group. The evidence is the events that first reached the count."""
    for key, events in _by_group(matches).items():
        window: list[Event] = []
        evidence: tuple[Event, ...] = ()
        for event in events:
            if evidence and event.timestamp - window[-1].timestamp > timespan:
                yield Burst(key, evidence, window[-1])
                evidence = ()
                window = []
            window = [e for e in window if event.timestamp - e.timestamp <= timespan]
            window.append(event)
            if not evidence and len(window) >= count:
                evidence = tuple(window)
            if evidence:
                window = window[-1:]
        if evidence:
            yield Burst(key, evidence, window[-1])


def find_followed(
    bursts: Iterable[Burst], matches: Iterable[Match], timespan: timedelta
) -> Iterator[tuple[Event, ...]]:
    """For each burst, its evidence plus the first match after it reached the count."""
    followers = _by_group(matches)
    for burst in bursts:
        reached = burst.evidence[-1].timestamp
        for event in followers.get(burst.key, ()):
            if reached <= event.timestamp <= burst.end.timestamp + timespan:
                yield (*burst.evidence, event)
                break


def _by_group(matches: Iterable[Match]) -> dict[GroupKey, list[Event]]:
    """Group matches and sort each group by time, because logs are not always in order."""
    groups: dict[GroupKey, list[Event]] = {}
    for event, key in matches:
        groups.setdefault(key, []).append(event)
    for events in groups.values():
        events.sort(key=lambda event: event.timestamp)
    return groups
