"""Runs rules over events and emits alerts."""

import hashlib
from collections.abc import Iterable, Iterator

from soc_copilot.detect.sigma_eval import compile_detection, compile_logsource
from soc_copilot.detect.sigma_loader import SigmaRule
from soc_copilot.schema import Alert, Event


class Detector:
    """A compiled set of rules."""

    def __init__(self, rules: Iterable[SigmaRule]) -> None:
        self._rules = [
            (rule, compile_logsource(rule.logsource), compile_detection(rule.detection))
            for rule in rules
        ]

    def detect(self, event: Event) -> Iterator[Alert]:
        """Yield one alert for each rule the event matches."""
        for rule, in_logsource, matches in self._rules:
            if in_logsource(event) and matches(event):
                yield _alert(rule, event)


def _alert(rule: SigmaRule, event: Event) -> Alert:
    # Derived from the rule and evidence, so the same input always gives the same ID.
    digest = hashlib.sha256(f"{rule.id}|{event.raw_ref}".encode()).hexdigest()
    return Alert(
        alert_id=digest[:16],
        rule_id=str(rule.id),
        rule_title=rule.title,
        severity=rule.level,
        techniques=rule.techniques,
        tactics=rule.tactics,
        timestamp=event.timestamp,
        host=event.host,
        user=event.user,
        evidence=(event.raw_ref,),
    )
