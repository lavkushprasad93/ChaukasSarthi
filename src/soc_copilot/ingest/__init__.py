"""Log ingestion and normalisation."""

from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from pydantic import ValidationError

from soc_copilot.ingest.evtx import read_evtx
from soc_copilot.ingest.json_logs import read_json
from soc_copilot.ingest.normalise import normalise
from soc_copilot.ingest.records import IngestError, RawRecord
from soc_copilot.ingest.xml_logs import read_xml
from soc_copilot.schema import Event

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


def ingest_file(path: Path, name: str | None = None) -> IngestResult:
    """Read and normalise one log file.

    `name` prefixes every raw_ref. Pass the path relative to the dataset folder when reading
    several files, because different datasets reuse the same file names.
    """
    reader = _READERS.get(path.suffix.lower())
    if reader is None:
        raise ValueError(f"unsupported log format: {path.name}")
    result = IngestResult()
    for item in reader(path, name or path.name):
        if isinstance(item, IngestError):
            result.errors.append(item)
            continue
        try:
            result.events.append(normalise(item))
        except ValidationError as exc:
            result.errors.append(IngestError(item.raw_ref, str(exc)))
    return result
