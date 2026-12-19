"""A made-up incident and a good answer to it, shared by the tests."""

import json
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

from chaukas_sarthi.llm.provider import ProviderError
from chaukas_sarthi.schema import Incident, TimelineEntry

START = datetime(2024, 5, 1, 10, 0, 0, tzinfo=UTC)


def entry(number: int, **values: Any) -> TimelineEntry:  # noqa: ANN401
    defaults = {
        "time": START + timedelta(minutes=number),
        "alert_id": f"a{number}",
        "title": "Service Installed",
        "severity": "medium",
        "techniques": ("T1543.003",),
        "tactics": ("persistence",),
        "score": 2.5,
        "user": "CORP\\alice",
        "description": "event 7045; service: Updater; service program: C:\\Temp\\upd.exe",
        "evidence": (f"lsass dump.evtx#{number}", f"lsass dump.evtx#{number + 100}"),
    }
    return TimelineEntry(**{**defaults, **values})


def make_incident(*entries: TimelineEntry) -> Incident:
    entries = entries or (
        entry(1),
        entry(
            2,
            title="LSASS Process Memory Access",
            severity="high",
            techniques=("T1003.001",),
            tactics=("credential-access",),
            score=3.6,
            user=None,
            description="event 10; program: C:\\Temp\\upd.exe; target process: lsass.exe",
        ),
    )
    return Incident(
        incident_id="i1",
        host="WEB01.corp.local",
        users=("CORP\\alice",),
        start=entries[0].time,
        end=entries[-1].time,
        severity=max((e.severity for e in entries), key=["low", "medium", "high"].index),
        score=max(e.score for e in entries),
        techniques=tuple(sorted({t for e in entries for t in e.techniques})),
        tactics=tuple(dict.fromkeys(t for e in entries for t in e.tactics)),
        timeline=entries,
    )


def answer(**changes: Any) -> dict[str, Any]:  # noqa: ANN401
    good = {
        "title": "LSASS access after a new service on WEB01",
        "severity": "high",
        "summary": "On WEB01, CORP\\alice installed the service Updater. C:\\Temp\\upd.exe then"
        " read lsass.exe at 10:02.",
        "timeline": [
            {
                "time": "2024-05-01 10:01:00",
                "event_id": "E1",
                "description": "The service Updater was installed and runs upd.exe.",
            },
            {
                "time": "2024-05-01 10:02:00",
                "event_id": "E2",
                "description": "upd.exe opened the LSASS process, a sign of credential access.",
            },
        ],
        "attack_techniques": ["T1003.001"],
        "recommended_actions": ["check_program", "reset_passwords"],
        "confidence": "high",
        "evidence_ids": ["E2"],
    }
    return {**good, **changes}


class FakeProvider:
    """Gives prepared answers in order. None means that the model does not answer."""

    name = "fake"

    def __init__(self, *answers: dict[str, Any] | str | None) -> None:
        self.answers = list(answers)
        self.calls: list[list[dict[str, str]]] = []

    def generate(self, messages: Sequence[dict[str, str]], schema: dict[str, Any]) -> str:
        self.calls.append(list(messages))
        result = self.answers.pop(0)
        if result is None:
            raise ProviderError("no model")
        return result if isinstance(result, str) else json.dumps(result)
