"""Log ingestion and normalisation."""

from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from pydantic import ValidationError

from chaukas_sarthi.ingest.evtx import read_evtx
from chaukas_sarthi.ingest.json_logs import read_json
from chaukas_sarthi.ingest.normalise import normalise
from chaukas_sarthi.ingest.records import IngestError, RawRecord
from chaukas_sarthi.ingest.xml_logs import read_xml
from chaukas_sarthi.schema import Event

_READERS: dict[str, Callable[[Path, str], Iterator[RawRecord | IngestError]]] = {
    ".evtx": read_evtx,
    ".json": read_json,
    ".jsonl": read_json,
    ".log": read_xml,
}


@dataclass(slots=True)
class IngestResult:
    """Events read from a file, plus every record that could not be read."""

    events: list[Event] = field(default_factory=list)
    errors: list[IngestError] = field(default_factory=list)


def read_events(path: Path, name: str | None = None) -> Iterator[Event | IngestError]:
    """Read and normalise one log file, yielding one item per source record.

    `name` prefixes every raw_ref. Pass the path relative to the dataset folder when reading
    several files, because different datasets reuse the same file names.
    """
    reader = _READERS.get(path.suffix.lower())
    if reader is None:
        raise ValueError(f"unsupported log format: {path.name}")
    for item in reader(path, name or path.name):
        if isinstance(item, IngestError):
            yield item
            continue
        try:
            yield normalise(item)
        except ValidationError as exc:
            yield IngestError(item.raw_ref, str(exc))


def ingest_file(path: Path, name: str | None = None) -> IngestResult:
    """Collect `read_events` into lists. Prefer `read_events` for large files."""
    result = IngestResult()
    for item in read_events(path, name):
        if isinstance(item, IngestError):
            result.errors.append(item)
        else:
            result.events.append(item)
    return result
