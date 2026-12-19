"""Run every rule over the labelled logs.

Writes to data/processed:
- alerts.jsonl: every alert.
- evidence.jsonl: the events the alerts point at, in the common schema.
- processes.jsonl: the programs started in each log, for rarity features.

Prints raw counts for each rule on the development split only, so that rules are never adjusted to
the test split. `make eval` reports the test split.
"""

import csv
import json
import sys
import time
from collections import Counter, defaultdict
from collections.abc import Iterator
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path
from typing import TextIO

from chaukas_sarthi.detect.engine import Detector
from chaukas_sarthi.detect.sigma_loader import load_rules
from chaukas_sarthi.eval.labels import Verdict, judge, same_technique
from chaukas_sarthi.features.build import program_name
from chaukas_sarthi.ingest import IngestError, read_events
from chaukas_sarthi.schema import Event

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "data" / "raw"
LABELS = ROOT / "data" / "processed" / "labels.csv"
OUTPUT = ROOT / "data" / "processed"
WORKERS = 4
PROCESS_STARTS = {(1, "microsoft-windows-sysmon/operational"), (4688, "security")}
COLUMNS = ("true pos.", "FP attack", "FP benign", "not judged", "files found")


@dataclass
class FileResult:
    """What detection produced for one log file."""

    events: int = 0
    errors: int = 0
    alerts: list[str] = field(default_factory=list)
    # Rule titles, once per alert.
    titles: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    processes: str = ""


@cache
def _detector() -> Detector:
    return Detector(load_rules())


def detect_file(name: str) -> FileResult:
    result = FileResult()
    started: set[tuple[str, str]] = set()

    def events() -> Iterator[Event]:
        for item in read_events(RAW / name, name):
            if isinstance(item, IngestError):
                result.errors += 1
            else:
                result.events += 1
                source = (item.event_id, (item.channel or "").lower())
                if source in PROCESS_STARTS and item.process_image:
                    parent, child = (
                        program_name(item.parent_image),
                        program_name(item.process_image),
                    )
                    started.add((parent or "", child))
                yield item

    cited = {}
    for alert, evidence in _detector().detections(events()):
        result.alerts.append(alert.model_dump_json())
        result.titles.append(alert.rule_title)
        cited |= {event.raw_ref: event for event in evidence}
    result.evidence = [event.model_dump_json(exclude_none=True) for event in cited.values()]
    result.processes = json.dumps({"file": name, "started": sorted(started)})
    return result


def _open(name: str) -> TextIO:
    return (OUTPUT / name).open("w", encoding="utf-8", newline="\n")


def _column(verdict: Verdict, label: str) -> str:
    if verdict is Verdict.FALSE_POSITIVE:
        return f"FP {label}"
    return "true pos." if verdict is Verdict.TRUE_POSITIVE else "not judged"


def main() -> int:
    if not LABELS.exists():
        print("data/processed/labels.csv is missing; run `make data`", file=sys.stderr)
        return 1
    with LABELS.open(encoding="utf-8", newline="") as file:
        rows = list(csv.DictReader(file))
    if "split" not in rows[0]:
        print("data/processed/labels.csv is out of date; run `make data`", file=sys.stderr)
        return 1

    rules = {rule.title: rule.techniques[0] for rule in load_rules()}
    counts: dict[str, Counter[str]] = defaultdict(Counter)
    totals: Counter[str] = Counter()
    started = time.perf_counter()
    with (
        ProcessPoolExecutor(WORKERS) as pool,
        _open("alerts.jsonl") as alerts,
        _open("evidence.jsonl") as evidence,
        _open("processes.jsonl") as processes,
    ):
        # Largest first, so that the longest log does not start last.
        by_size = sorted(rows, key=lambda row: -(RAW / row["file"]).stat().st_size)
        running = {row["file"]: pool.submit(detect_file, row["file"]) for row in by_size}
        for row in rows:
            result = running.pop(row["file"]).result()
            alerts.writelines(f"{line}\n" for line in result.alerts)
            evidence.writelines(f"{line}\n" for line in result.evidence)
            processes.write(f"{result.processes}\n")
            totals.update(events=result.events, errors=result.errors, alerts=len(result.alerts))
            if row["split"] != "dev":
                continue
            techniques = row["techniques"].split(";") if row["techniques"] else []
            for title in result.titles:
                verdict = judge(rules[title], row["label"], techniques)
                counts[title][_column(verdict, row["label"])] += 1
            for title, technique in rules.items():
                if any(same_technique(technique, other) for other in techniques):
                    counts[title]["files"] += 1
                    counts[title]["found"] += title in result.titles
    seconds = time.perf_counter() - started

    print(f"{totals['events']:,} events in {len(rows):,} files", end="")
    print(f", {totals['errors']:,} unreadable records")
    print(f"{seconds:.0f} s, {totals['events'] / seconds:,.0f} events/s with {WORKERS} processes")
    print(f"{totals['alerts']:,} alerts written to {OUTPUT / 'alerts.jsonl'}\n")
    print("Development split. FP: false positives. files found: files labelled with the rule's")
    print("technique that it fired on, out of all such files.\n")
    print(f"{'Rule':50}" + "".join(f"{column:>13}" for column in COLUMNS))
    for title in rules:
        count = counts[title]
        cells = [f"{count[column]:,}" for column in COLUMNS[:-1]]
        cells.append(f"{count['found']}/{count['files']}")
        print(f"{title:50}" + "".join(f"{cell:>13}" for cell in cells))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
