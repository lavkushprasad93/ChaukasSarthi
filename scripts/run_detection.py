"""Run every rule over the labelled logs.

Writes data/processed/alerts.jsonl and prints how many alerts each rule raised on attack and benign
files. These are raw rule counts. The evaluation in M5 turns them into metrics.
"""

import csv
import sys
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path

from soc_copilot.detect.engine import Detector
from soc_copilot.detect.sigma_loader import load_rules
from soc_copilot.ingest import IngestError, read_events

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "data" / "raw"
LABELS = ROOT / "data" / "processed" / "labels.csv"
OUTPUT = ROOT / "data" / "processed" / "alerts.jsonl"
WORKERS = 4
KINDS = ("same technique", "other technique", "unknown technique", "benign")


@dataclass
class FileResult:
    """What detection produced for one log file."""

    events: int = 0
    errors: int = 0
    alerts: list[str] = field(default_factory=list)
    counts: Counter[tuple[str, str]] = field(default_factory=Counter)


@cache
def _detector() -> Detector:
    return Detector(load_rules())


def _kind(row: dict[str, str], rule_techniques: tuple[str, ...]) -> str:
    if row["label"] == "benign":
        return "benign"
    if not row["techniques"]:
        return "unknown technique"
    same = set(rule_techniques) & set(row["techniques"].split(";"))
    return "same technique" if same else "other technique"


def detect_file(row: dict[str, str]) -> FileResult:
    result = FileResult()
    for item in read_events(RAW / row["file"], row["file"]):
        if isinstance(item, IngestError):
            result.errors += 1
            continue
        result.events += 1
        for alert in _detector().detect(item):
            result.alerts.append(alert.model_dump_json())
            result.counts[alert.rule_title, _kind(row, alert.techniques)] += 1
    return result


def main() -> int:
    if not LABELS.exists():
        print("data/processed/labels.csv is missing; run `make data`", file=sys.stderr)
        return 1
    with LABELS.open(encoding="utf-8", newline="") as file:
        rows = list(csv.DictReader(file))

    started = time.perf_counter()
    events = errors = alerts = 0
    counts: Counter[tuple[str, str]] = Counter()
    with (
        ProcessPoolExecutor(WORKERS) as pool,
        OUTPUT.open("w", encoding="utf-8", newline="\n") as output,
    ):
        for result in pool.map(detect_file, rows):
            events += result.events
            errors += result.errors
            alerts += len(result.alerts)
            counts += result.counts
            output.writelines(f"{line}\n" for line in result.alerts)
    seconds = time.perf_counter() - started

    print(f"{events:,} events in {len(rows):,} files, {errors:,} unreadable records")
    print(f"{seconds:.0f} s, {events / seconds:,.0f} events/s with {WORKERS} processes")
    print(f"{alerts:,} alerts written to {OUTPUT}\n")
    print(f"{'Rule':46}" + "".join(f"{kind:>19}" for kind in KINDS))
    for rule in load_rules():
        print(f"{rule.title:46}" + "".join(f"{counts[rule.title, k]:>19,}" for k in KINDS))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
