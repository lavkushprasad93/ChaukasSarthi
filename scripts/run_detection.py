"""Run every rule over the labelled logs.

Writes every alert to data/processed/alerts.jsonl. Prints raw counts for each rule on the
development split only, so that rules are never adjusted to the test split. `make eval` (M5) reports
the test split.
"""

import csv
import sys
import time
from collections import Counter, defaultdict
from collections.abc import Iterator
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path

from soc_copilot.detect.engine import Detector
from soc_copilot.detect.sigma_loader import load_rules
from soc_copilot.eval.labels import Verdict, judge, same_technique
from soc_copilot.ingest import IngestError, read_events
from soc_copilot.schema import Event

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "data" / "raw"
LABELS = ROOT / "data" / "processed" / "labels.csv"
OUTPUT = ROOT / "data" / "processed" / "alerts.jsonl"
WORKERS = 4
COLUMNS = ("true pos.", "FP attack", "FP benign", "not judged", "files found")


@dataclass
class FileResult:
    """What detection produced for one log file."""

    events: int = 0
    errors: int = 0
    alerts: list[str] = field(default_factory=list)
    # Rule titles, once per alert.
    titles: list[str] = field(default_factory=list)


@cache
def _detector() -> Detector:
    return Detector(load_rules())


def detect_file(name: str) -> FileResult:
    result = FileResult()

    def events() -> Iterator[Event]:
        for item in read_events(RAW / name, name):
            if isinstance(item, IngestError):
                result.errors += 1
            else:
                result.events += 1
                yield item

    for alert in _detector().run(events()):
        result.alerts.append(alert.model_dump_json())
        result.titles.append(alert.rule_title)
    return result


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
        OUTPUT.open("w", encoding="utf-8", newline="\n") as output,
    ):
        results = pool.map(detect_file, [row["file"] for row in rows])
        for row, result in zip(rows, results, strict=True):
            output.writelines(f"{line}\n" for line in result.alerts)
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
    print(f"{totals['alerts']:,} alerts written to {OUTPUT}\n")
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
