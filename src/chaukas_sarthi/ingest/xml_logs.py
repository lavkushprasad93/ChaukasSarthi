"""Reader for text files of rendered event XML, the layout used by Splunk attack_data."""

import re
from collections.abc import Iterator
from pathlib import Path

from chaukas_sarthi.ingest.evtx import parse_event_xml
from chaukas_sarthi.ingest.records import IngestError, RawRecord

_EVENT = re.compile(rb"<Event[ >].*?</Event>", re.DOTALL)


def read_xml(path: Path, name: str) -> Iterator[RawRecord | IngestError]:
    """Yield one item per event, plus an error for any text that is not part of one."""
    content = path.read_bytes()
    position = 0
    for number, match in enumerate(_EVENT.finditer(content), start=1):
        raw_ref = f"{name}#{number}"
        if content[position : match.start()].strip():
            yield IngestError(raw_ref, "unrecognised text before this event")
        position = match.end()
        try:
            yield parse_event_xml(match[0].decode("utf-8"), raw_ref)
        except (SyntaxError, ValueError) as exc:  # ElementTree's ParseError is a SyntaxError
            yield IngestError(raw_ref, f"{type(exc).__name__}: {exc}")
    if content[position:].strip():
        yield IngestError(f"{name}#end", "unrecognised text at end of file")
