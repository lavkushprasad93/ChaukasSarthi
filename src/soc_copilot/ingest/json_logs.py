"""Reader for the JSON-lines Windows logs in OTRF Security-Datasets.

Most files are flat. Older ones use the nested Winlogbeat 6 layout, which is flattened first.
"""

import json
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from soc_copilot.ingest.records import IngestError, RawRecord

_UTC_KEYS = ("UtcTime", "@timestamp")
_LOCAL_KEYS = ("TimeCreated", "EventTime")
_HOST_KEYS = ("Hostname", "Computer")
_PROVIDER_KEYS = ("SourceName", "ProviderName")
_SYSTEM_KEYS = {"EventID", "Channel", "Message", *_LOCAL_KEYS, *_HOST_KEYS, *_PROVIDER_KEYS}

# Winlogbeat 6 name -> flat name
_WINLOGBEAT_KEYS = {
    "event_id": "EventID",
    "log_name": "Channel",
    "source_name": "SourceName",
    "computer_name": "Hostname",
    "@timestamp": "@timestamp",
}

_OFFSET_STEP = timedelta(minutes=15)
_OFFSET_TOLERANCE = timedelta(minutes=2)


def read_json(path: Path, name: str) -> Iterator[RawRecord | IngestError]:
    """Yield one item per non-blank line: the record, or the reason it could not be read."""
    parsed: list[tuple[str, dict[str, Any] | IngestError]] = []
    with path.open("rb") as lines:
        for number, line in enumerate(lines, start=1):
            if not line.strip():
                continue
            raw_ref = f"{name}#{number}"
            try:
                record = json.loads(line.decode("utf-8-sig"))
                if not isinstance(record, dict):
                    raise ValueError("line is not a JSON object")
                parsed.append((raw_ref, _flatten(record)))
            except ValueError as exc:
                parsed.append((raw_ref, IngestError(raw_ref, str(exc))))

    offset = _utc_offset([record for _, record in parsed if isinstance(record, dict)])
    for raw_ref, record in parsed:
        if isinstance(record, IngestError):
            yield record
            continue
        try:
            yield _to_raw(record, raw_ref, offset)
        except (KeyError, TypeError, ValueError) as exc:
            yield IngestError(raw_ref, f"{type(exc).__name__}: {exc}")


def _flatten(record: dict[str, Any]) -> dict[str, Any]:
    if "event_id" not in record:
        return record
    system = {flat: record[key] for key, flat in _WINLOGBEAT_KEYS.items() if key in record}
    return {**(record.get("event_data") or {}), **(record.get("user_data") or {}), **system}


def _to_raw(record: dict[str, Any], raw_ref: str, offset: timedelta | None) -> RawRecord:
    timestamp, timestamp_source = _timestamp(record, offset)
    return RawRecord(
        raw_ref=raw_ref,
        timestamp=timestamp,
        timestamp_source=timestamp_source,
        host=_first(record, _HOST_KEYS) or "",
        event_id=int(record["EventID"]),
        channel=_first(record, ("Channel",)),
        provider=_first(record, _PROVIDER_KEYS),
        data={k: _text(v) for k, v in record.items() if k not in _SYSTEM_KEYS},
    )


def _timestamp(
    record: dict[str, Any], offset: timedelta | None
) -> tuple[datetime, Literal["recorded", "inferred", "assumed_utc"]]:
    if utc := _first(record, _UTC_KEYS):
        return _parse_utc(utc), "recorded"
    local = _first(record, _LOCAL_KEYS)
    if local is None:
        raise ValueError("record has no timestamp")
    parsed = datetime.fromisoformat(local)
    if parsed.tzinfo:
        return parsed.astimezone(UTC), "recorded"
    if offset is None:
        return parsed.replace(tzinfo=UTC), "assumed_utc"
    return parsed.replace(tzinfo=UTC) + offset, "inferred"


def _utc_offset(records: list[dict[str, Any]]) -> timedelta | None:
    """Find the file's local-to-UTC offset from records that carry both times.

    OTRF exports write local time without a zone, and on a 12-hour clock without AM/PM, so the
    local value alone is ambiguous. Returns None unless every usable record agrees.
    """
    offsets: set[timedelta] = set()
    for record in records:
        utc, local = _first(record, _UTC_KEYS), _first(record, _LOCAL_KEYS)
        if utc is None or local is None:
            continue
        try:
            naive = datetime.fromisoformat(local)
            if naive.tzinfo:
                continue
            exact = _parse_utc(utc) - naive.replace(tzinfo=UTC)
        except ValueError:
            continue
        rounded = round(exact / _OFFSET_STEP) * _OFFSET_STEP
        if abs(exact - rounded) > _OFFSET_TOLERANCE:
            return None
        offsets.add(rounded)
    return offsets.pop() if len(offsets) == 1 else None


def _parse_utc(value: str) -> datetime:
    parsed = datetime.fromisoformat(value)
    return parsed.astimezone(UTC) if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _first(record: dict[str, Any], keys: tuple[str, ...]) -> str | None:
    return next((str(record[key]) for key in keys if record.get(key)), None)


def _text(value: object) -> str:
    if value is None:
        return ""
    return value if isinstance(value, str) else json.dumps(value)
