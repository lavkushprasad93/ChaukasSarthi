"""Groups alerts into incidents.

An incident holds the alerts of one host in which no two neighbours are more than GAP apart. Users
do not separate incidents, because an attacker who gains higher rights continues as another user.
"""

import hashlib
from collections import defaultdict
from collections.abc import Iterable
from datetime import timedelta
from typing import NamedTuple

from chaukas_sarthi.detect.sigma_loader import TACTICS
from chaukas_sarthi.features.build import SEVERITY_RANK
from chaukas_sarthi.schema import Alert, Event, Incident, TimelineEntry

GAP = timedelta(hours=1)
MAX_VALUE = 200


class ScoredAlert(NamedTuple):
    """An alert with its first evidence event and the score of the ranking."""

    alert: Alert
    event: Event
    score: float


def correlate(alerts: Iterable[ScoredAlert]) -> list[Incident]:
    """Group the alerts of one environment, the most urgent incident first."""
    by_host: dict[str, list[ScoredAlert]] = defaultdict(list)
    for item in sorted(alerts, key=lambda item: (item.alert.timestamp, item.alert.alert_id)):
        by_host[item.alert.host.lower()].append(item)
    incidents = []
    for items in by_host.values():
        start = 0
        for index in range(1, len(items) + 1):
            if (
                index == len(items)
                or items[index].alert.timestamp - items[index - 1].alert.timestamp > GAP
            ):
                incidents.append(_incident(items[start:index]))
                start = index
    return sorted(incidents, key=lambda i: (-i.score, -len(i.tactics), i.start, i.incident_id))


def _incident(items: list[ScoredAlert]) -> Incident:
    alerts = [item.alert for item in items]
    tactics = {tactic for alert in alerts for tactic in alert.tactics}
    digest = hashlib.sha256("|".join(alert.alert_id for alert in alerts).encode()).hexdigest()
    return Incident(
        incident_id=digest[:16],
        host=alerts[0].host,
        users=tuple(sorted({alert.user for alert in alerts if alert.user})),
        start=alerts[0].timestamp,
        end=alerts[-1].timestamp,
        severity=max((alert.severity for alert in alerts), key=SEVERITY_RANK.__getitem__),
        score=max(item.score for item in items),
        techniques=tuple(sorted({t for alert in alerts for t in alert.techniques})),
        tactics=tuple(tactic for tactic in TACTICS if tactic in tactics),
        timeline=tuple(
            TimelineEntry(
                time=alert.timestamp,
                alert_id=alert.alert_id,
                title=alert.rule_title,
                severity=alert.severity,
                techniques=alert.techniques,
                tactics=alert.tactics,
                score=score,
                user=alert.user,
                description=describe(event),
                evidence=alert.evidence,
            )
            for alert, event, score in items
        ),
    )


def describe(event: Event) -> str:
    """The most telling fields of an event, in a fixed order."""
    fields = {
        "program": event.process_image,
        "command": event.process_commandline,
        "parent": event.parent_image,
        "target process": event.target_image,
        "library": event.image_loaded,
        "file": event.target_filename,
        "registry key": event.registry_key,
        "registry value": event.registry_value,
        "service": event.service_name,
        "service program": event.service_image,
        "task": event.task_name,
        "script": event.script_block,
        "account": event.target_user,
        "group": event.group_name,
        "source address": event.src_ip,
    }
    parts = [f"{name}: {_shorten(value)}" for name, value in fields.items() if value]
    return "; ".join([f"event {event.event_id}", *parts])


def _shorten(value: str) -> str:
    value = " ".join(value.split())
    return value if len(value) <= MAX_VALUE else value[:MAX_VALUE] + "..."
