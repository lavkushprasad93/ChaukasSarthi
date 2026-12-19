"""EVTX file reader."""

import xml.etree.ElementTree as ET
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

from evtx import PyEvtxParser

from chaukas_sarthi.ingest.records import IngestError, RawRecord

_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


def read_evtx(path: Path, name: str) -> Iterator[RawRecord | IngestError]:
    """Yield one item per source record: the record, or the reason it could not be read."""
    try:
        records = iter(PyEvtxParser(str(path)).records())
    except RuntimeError as exc:
        raise ValueError(f"{name} is not an EVTX file") from exc

    position = 0
    while True:
        position += 1
        # The parser raises for a damaged record or chunk and then carries on with the next one.
        try:
            record = next(records)
        except StopIteration:
            return
        except RuntimeError as exc:
            yield IngestError(f"{name}#position{position}", str(exc))
            continue
        raw_ref = f"{name}#{record['event_record_id']}"
        try:
            yield parse_event_xml(record["data"], raw_ref)
        except (SyntaxError, ValueError) as exc:  # ElementTree's ParseError is a SyntaxError
            yield IngestError(raw_ref, f"{type(exc).__name__}: {exc}")


def parse_event_xml(xml: str, raw_ref: str) -> RawRecord:
    """Parse one rendered Windows event."""
    # Log content is untrusted. Real events never carry a DTD, so refuse entity definitions.
    if "<!DOCTYPE" in xml:
        raise ValueError("event XML contains a DTD")
    root = ET.fromstring(xml)  # noqa: S314 - DTDs rejected above
    system = root.find(f"{_NS}System")
    if system is None:
        raise ValueError("event has no System element")

    provider = system.find(f"{_NS}Provider")
    created = system.find(f"{_NS}TimeCreated")
    system_time = created.get("SystemTime", "") if created is not None else ""
    # A few published logs write "2023-03-08 22:03:08.241719 UTC" instead of ISO 8601.
    timestamp = datetime.fromisoformat(system_time.removesuffix(" UTC"))
    return RawRecord(
        raw_ref=raw_ref,
        # SystemTime is UTC by definition.
        timestamp=timestamp if timestamp.tzinfo else timestamp.replace(tzinfo=UTC),
        timestamp_source="recorded",
        host=system.findtext(f"{_NS}Computer", ""),
        event_id=int(system.findtext(f"{_NS}EventID", "")),
        channel=system.findtext(f"{_NS}Channel"),
        provider=provider.get("Name") if provider is not None else None,
        data=_event_data(root),
    )


def _event_data(root: ET.Element) -> dict[str, str]:
    pairs: list[tuple[str, str]] = []
    for position, element in enumerate(root.iterfind(f"{_NS}EventData/*")):
        name = element.get("Name") or f"{_local_name(element)}{position}"
        pairs.append((name, element.text or ""))
    # Some events, such as 1102 "log cleared", use provider-specific elements in UserData.
    for element in root.iterfind(f"{_NS}UserData//*"):
        if len(element) == 0:
            pairs.append((_local_name(element), element.text or ""))

    data: dict[str, str] = {}
    for name, value in pairs:
        data[name] = f"{data[name]}\n{value}" if name in data else value
    return data


def _local_name(element: ET.Element) -> str:
    return element.tag.rpartition("}")[2]
