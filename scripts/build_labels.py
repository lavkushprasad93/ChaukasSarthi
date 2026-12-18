"""Write data/processed/labels.csv: one row per downloaded log file with its ground truth."""

import csv
import sys
from collections import Counter
from pathlib import Path

from download_datasets import LOG_SUFFIXES, RAW, ROOT, Entry, load_manifest

OUTPUT = ROOT / "data" / "processed" / "labels.csv"
COLUMNS = ("file", "source", "group", "label", "techniques", "label_basis")


def label_rows(entries: list[Entry], raw: Path = RAW) -> list[dict[str, str]]:
    """Expand manifest entries to the log files on disk. Raises if any are missing."""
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
    for (source, label, basis), count in sorted(
        Counter((r["source"], r["label"], r["label_basis"]) for r in rows).items()
    ):
        print(f"  {source:22} {label:7} {basis:22} {count:5}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
