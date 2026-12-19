"""Loads the results of the pipeline and answers the API's questions about them.

Nothing here writes to disk. `make eval` writes the files that are read.
"""

import json
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from threading import Lock
from typing import Any, Literal

from chaukas_sarthi.api.models import (
    AlertRow,
    IncidentDetail,
    IncidentRow,
    Split,
    TacticRow,
    TechniqueCell,
)
from chaukas_sarthi.detect.sigma_loader import TACTICS, load_rules
from chaukas_sarthi.features.build import SEVERITY_RANK
from chaukas_sarthi.llm.provider import Provider
from chaukas_sarthi.llm.summarise import Result, prepare, summarise, template_summary
from chaukas_sarthi.llm.techniques import TECHNIQUE_NAMES
from chaukas_sarthi.schema import Event, Incident, IncidentSummary, Severity, TimelineEntry

ROOT = Path(__file__).resolve().parents[3]


class DataMissing(Exception):
    """A file that the pipeline writes does not exist."""


@dataclass(frozen=True)
class _Loaded:
    row: IncidentRow
    incident: Incident
    template: IncidentSummary


class Store:
    """All incidents of one run, in memory."""

    def __init__(
        self,
        incidents: Iterable[tuple[str, Split, Incident]],
        threshold: float,
        drafts: Iterable[IncidentSummary] = (),
        evidence: Path | None = None,
        data: Literal["full", "campaign"] = "full",
    ) -> None:
        self.data = data
        self.threshold = threshold
        self._incidents: dict[str, _Loaded] = {}
        for recording, split, incident in incidents:
            template = template_summary(incident, prepare(incident)[0])
            row = self._row(recording, split, incident, template.title)
            self._incidents[incident.incident_id] = _Loaded(row, incident, template)
        self.rows = sorted(
            (loaded.row for loaded in self._incidents.values()),
            key=lambda row: (-row.score, -len(row.tactics), row.start, row.incident_id),
        )
        self.alerts = [
            self._alert(row, entry)
            for row in self.rows
            for entry in self._incidents[row.incident_id].incident.timeline
        ]
        self._drafts = {
            draft.incident_id: draft
            for draft in drafts
            if draft.source == "llm" and draft.incident_id in self._incidents
        }
        self._evidence = evidence
        self._events: dict[str, str] | None = None
        self._events_lock = Lock()

    @classmethod
    def from_files(cls, root: Path = ROOT) -> "Store":
        """The results of `make eval`, or else the campaign incidents that are committed."""
        reports, processed = root / "reports", root / "data" / "processed"
        report = _read(reports / "incidents.json")
        summaries = _read(reports / "summaries.json")["summaries"]
        fields = IncidentSummary.model_fields
        drafts = [
            IncidentSummary.model_validate({k: v for k, v in row.items() if k in fields})
            for row in summaries
        ]
        lab = reports / "lab.json"
        from_lab = [
            ("lab:atomic-red-team", "lab", Incident.model_validate(row))
            for row in (_read(lab)["incidents"] if lab.exists() else ())
        ]
        path = processed / "incidents.jsonl"
        if path.exists():
            lines = path.read_text(encoding="utf-8").splitlines()
            found = [
                (row["group"], row["split"], Incident.model_validate(row["incident"]))
                for row in map(json.loads, lines)
            ]
            return cls(
                [*found, *from_lab], report["threshold"], drafts, processed / "evidence.jsonl"
            )
        campaign = [
            (group, "campaign", Incident.model_validate(row))
            for group, rows in _read(reports / "campaign_timelines.json").items()
            for row in rows
        ]
        return cls([*campaign, *from_lab], report["threshold"], drafts, data="campaign")

    def is_shown(self, score: float) -> bool:
        # The threshold is the score of one alert, rounded to six places by the report.
        return round(score, 6) >= self.threshold

    def incident(self, incident_id: str) -> IncidentDetail | None:
        loaded = self._incidents.get(incident_id)
        if loaded is None:
            return None
        incident, draft = loaded.incident, self._drafts.get(incident_id)
        alone = draft is not None and len(incident.timeline) == 1
        return IncidentDetail(
            row=loaded.row,
            incident=incident,
            hidden_alerts=tuple(
                e.alert_id for e in incident.timeline if not self.is_shown(e.score)
            ),
            summary=draft if draft and alone else loaded.template,
            draft=None if alone else draft,
        )

    def write_draft(self, incident_id: str, provider: Provider) -> Result:
        """Ask the language model about a known incident. A text that passes the check is kept."""
        result = summarise(self._incidents[incident_id].incident, provider)
        if result.summary.source == "llm":
            self._drafts[incident_id] = result.summary
        return result

    def event(self, raw_ref: str) -> Event | None:
        """The log record behind an alert."""
        with self._events_lock:
            if self._events is None:
                self._events = self._load_events()
        line = self._events.get(raw_ref)
        return None if line is None else Event.model_validate_json(line)

    def techniques(self) -> tuple[TacticRow, ...]:
        """Rules and alerts for each technique, by tactic in ATT&CK order."""
        rules: dict[tuple[str, str], set[str]] = defaultdict(set)
        for rule in load_rules():
            for tactic in rule.tactics:
                rules[tactic, rule.techniques[0]].add(rule.title)
        alerts: dict[tuple[str, str], int] = defaultdict(int)
        for loaded in self._incidents.values():
            for entry in loaded.incident.timeline:
                for tactic in entry.tactics:
                    alerts[tactic, entry.techniques[0]] += 1
        return tuple(
            TacticRow(
                tactic=tactic,
                techniques=tuple(
                    TechniqueCell(
                        technique=technique,
                        name=TECHNIQUE_NAMES.get(technique, technique),
                        rules=tuple(sorted(titles)),
                        alerts=alerts[tactic, technique],
                    )
                    for (of, technique), titles in sorted(rules.items())
                    if of == tactic
                ),
            )
            for tactic in TACTICS
        )

    def _load_events(self) -> dict[str, str]:
        if self._evidence is None or not self._evidence.exists():
            raise DataMissing("The log records are not on this computer.")
        lines = self._evidence.read_text(encoding="utf-8").split("\n")
        return {json.loads(line)["raw_ref"]: line for line in lines if line}

    def _row(self, recording: str, split: Split, incident: Incident, title: str) -> IncidentRow:
        return IncidentRow(
            incident_id=incident.incident_id,
            title=title,
            host=incident.host,
            start=incident.start,
            end=incident.end,
            severity=incident.severity,
            score=incident.score,
            shown=self.is_shown(incident.score),
            alerts=len(incident.timeline),
            tactics=_tactics(incident.timeline),
            recording=recording,
            split=split,
        )

    def _alert(self, row: IncidentRow, entry: TimelineEntry) -> AlertRow:
        return AlertRow(
            alert_id=entry.alert_id,
            incident_id=row.incident_id,
            time=entry.time,
            title=entry.title,
            severity=entry.severity,
            techniques=entry.techniques,
            host=row.host,
            user=entry.user,
            description=entry.description,
            score=entry.score,
            shown=self.is_shown(entry.score),
            split=row.split,
        )


def _read(path: Path) -> Any:  # noqa: ANN401
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise DataMissing(f"{path} is missing. Run `make eval`.") from exc


def _tactics(entries: Sequence[TimelineEntry]) -> dict[str, Severity]:
    highest: dict[str, Severity] = {}
    for entry in entries:
        for tactic in entry.tactics:
            known = highest.get(tactic, entry.severity)
            highest[tactic] = max(known, entry.severity, key=SEVERITY_RANK.__getitem__)
    return {tactic: highest[tactic] for tactic in TACTICS if tactic in highest}
