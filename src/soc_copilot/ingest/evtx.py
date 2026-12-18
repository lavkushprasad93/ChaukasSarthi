"""EVTX file reader."""

import re
import xml.etree.ElementTree as ET
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

from Evtx.Evtx import ChunkHeader, Evtx

from soc_copilot.ingest.records import IngestError, RawRecord

_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
_PADDED_HEX = re.compile(r"0x0+([0-9a-f]+)")
_RECORD_MAGIC = 0x00002A2A
# A 64 KiB chunk cannot hold more records than this (24-byte minimum record size).
_MAX_CHUNK_RECORDS = 0x10000 // 24


def read_evtx(path: Path, name: str) -> Iterator[RawRecord | IngestError]:
    """Yield one item per source record: the record, or the reason it could not be read."""
    with Evtx(str(path)) as log:
        header = log.get_file_header()
        if not header.check_magic():
            raise ValueError(f"{name} is not an EVTX file")
        # A log copied from a running system is "dirty": its header undercounts the chunks, so
        # read to the end of the file. The space after the last used chunk has no signature.
        declared = header.chunk_count()
        for index, chunk in enumerate(header.chunks(include_inactive=header.is_dirty())):
            if index >= declared and not chunk.check_magic():
                continue
            yield from _read_chunk(chunk, name, index)


def _read_chunk(chunk: ChunkHeader, source: str, index: int) -> Iterator[RawRecord | IngestError]:
    where = f"{source}#chunk{index}"
    if not chunk.check_magic():
        yield IngestError(where, "invalid chunk header")
        return

    seen = 0
    # python-evtx raises many unrelated exception types on corrupt input, so catch them all.
    try:
        for record in chunk.records():
            seen += 1
            raw_ref = f"{source}#{record.record_num()}"
            try:
                # python-evtx does not check these itself and would return a damaged record.
                if record.magic() != _RECORD_MAGIC or record.size() != record.size2():
                    raise ValueError("invalid record header")
                yield parse_event_xml(record.xml(), raw_ref)
            except Exception as exc:
                yield IngestError(raw_ref, f"{type(exc).__name__}: {exc}")
    except Exception as exc:
        yield IngestError(where, f"chunk unreadable after {seen} records: {exc}")
        seen += 1

    # The library stops quietly at a corrupt record; the header says how many to expect.
    expected = chunk.log_last_record_number() - chunk.log_first_record_number() + 1
    if 0 < expected <= _MAX_CHUNK_RECORDS:
        for missing in range(seen, expected):
            yield IngestError(f"{where}/{missing}", "record missing or corrupt")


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
        value = _strip_hex_padding(value)
        data[name] = f"{data[name]}\n{value}" if name in data else value
    return data


def _local_name(element: ET.Element) -> str:
    return element.tag.rpartition("}")[2]


def _strip_hex_padding(value: str) -> str:
    """Undo python-evtx zero-padding: Windows shows 0x1fffff, the library 0x001fffff."""
    match = _PADDED_HEX.fullmatch(value)
    return f"0x{match[1]}" if match else value
