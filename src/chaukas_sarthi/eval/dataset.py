"""Loads the alerts written by `make detect` with their labels and features."""

import csv
import json
from dataclasses import dataclass
from pathlib import Path

from chaukas_sarthi.eval.labels import Verdict, judge
from chaukas_sarthi.features.build import AlertFeatures, AlertRecord, Rarity, build_features
from chaukas_sarthi.schema import Alert, Event


@dataclass(frozen=True)
class Example:
    """One alert, ready to be ranked and judged."""

    alert: Alert
    event: Event
    features: AlertFeatures
    verdict: Verdict
    label: str
    source: str
    group: str
    split: str

    @property
    def technique(self) -> str:
        return self.alert.techniques[0]


def load_examples(folder: Path) -> list[Example]:
    """Read data/processed. Rarity is fitted on the development split only."""
    with (folder / "labels.csv").open(encoding="utf-8", newline="") as file:
        labels = {row["file"]: row for row in csv.DictReader(file)}
    events = {e.raw_ref: e for e in map(Event.model_validate_json, _lines(folder, "evidence"))}

    started = []
    for line in _lines(folder, "processes"):
        log = json.loads(line)
        row = labels[log["file"]]
        if row["split"] == "dev":
            started.append((row["group"], [(parent, name) for parent, name in log["started"]]))

    rows, records = [], []
    for line in _lines(folder, "alerts"):
        alert = Alert.model_validate_json(line)
        row = labels[alert.evidence[0].rsplit("#", 1)[0]]
        rows.append(row)
        records.append(AlertRecord(alert, events[alert.evidence[0]], row["group"]))
    features = build_features(records, Rarity(started))

    return [
        Example(
            alert=record.alert,
            event=record.event,
            features=values,
            verdict=judge(
                record.alert.techniques[0],
                row["label"],
                row["techniques"].split(";") if row["techniques"] else [],
            ),
            label=row["label"],
            source=row["source"],
            group=row["group"],
            split=row["split"],
        )
        for row, record, values in zip(rows, records, features, strict=True)
    ]


def _lines(folder: Path, name: str) -> list[str]:
    return (folder / f"{name}.jsonl").read_text(encoding="utf-8").splitlines()
