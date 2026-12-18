"""Write data/processed/labels.csv: one row per downloaded log file with its ground truth."""

import csv
import hashlib
import sys
from collections import Counter, defaultdict
from pathlib import Path

from download_datasets import LOG_SUFFIXES, RAW, ROOT, Entry, load_manifest

OUTPUT = ROOT / "data" / "processed" / "labels.csv"
CAMPAIGN_BASIS = "emulation_plan"
COLUMNS = ("file", "source", "group", "label", "techniques", "label_basis", "split")


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def assign_splits(entries: list[Entry]) -> dict[str, str]:
    """Put each group in "dev" or "test", so that both hold about half of every technique.

    Groups with the same label and techniques are put in hash order and dealt out alternately. The
    hash also decides which split gets the first one. Recordings of whole campaigns get a split of
    their own: nothing is trained or tuned on them.
    """
    strata: dict[str, set[str]] = defaultdict(set)
    splits = {e.group: "campaign" for e in entries if e.label_basis == CAMPAIGN_BASIS}
    for entry in entries:
        if entry.group in splits:
            continue
        strata[f"{entry.label}|{entry.techniques}"].add(entry.group)
    for stratum, groups in strata.items():
        first = int(_digest(stratum), 16) % 2
        for index, group in enumerate(sorted(groups, key=_digest)):
            split = ("dev", "test")[(first + index) % 2]
            if splits.setdefault(group, split) != split:
                raise ValueError(f"group {group} has more than one label")
    return splits


def label_rows(entries: list[Entry], raw: Path = RAW) -> list[dict[str, str]]:
    """Expand manifest entries to the log files on disk. Raises if any are missing."""
    splits = assign_splits(entries)
    rows = []
    for entry in entries:
        path = entry.log_path(raw)
        files = [p for p in path.rglob("*") if p.is_file() and p.suffix.lower() in LOG_SUFFIXES]
        if path.is_file():
            files = [path]
        if not files:
            raise FileNotFoundError(f"{entry.source}/{entry.path} is missing; run `make data`")
        rows += [
            {
                "file": file.relative_to(raw).as_posix(),
                "source": entry.source,
                "group": entry.group,
                "label": entry.label,
                "techniques": entry.techniques,
                "label_basis": entry.label_basis,
                "split": splits[entry.group],
            }
            for file in files
        ]
    return sorted(rows, key=lambda row: row["file"])


def main() -> int:
    try:
        rows = label_rows(load_manifest())
    except FileNotFoundError as exc:
        print(exc, file=sys.stderr)
        return 1
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    with OUTPUT.open("w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, COLUMNS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    print(f"{len(rows)} log files labelled in {OUTPUT}")
    counts = Counter((r["source"], r["label"], r["label_basis"], r["split"]) for r in rows)
    for (source, label, basis, split), count in sorted(counts.items()):
        print(f"  {source:22} {label:7} {basis:22} {split:5} {count:5}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
