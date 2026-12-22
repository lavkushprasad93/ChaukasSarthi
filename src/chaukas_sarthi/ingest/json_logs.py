"""Reader for Windows logs in JSON lines, from OTRF Security-Datasets and from Wazuh.

Most OTRF files are flat. Older ones use the nested Winlogbeat 6 layout, and a Wazuh manager nests
events in its archives.json and alerts.json. Both are flattened first.
"""

import json
import re
from collections import Counter
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from chaukas_sarthi.ingest.records import IngestError, RawRecord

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

# Name in "data.win.system" of a Wazuh record -> flat name. systemTime is UTC.
_WAZUH_KEYS = {
    "eventID": "EventID",
    "channel": "Channel",
    "providerName": "ProviderName",
    "computer": "Hostname",
    "systemTime": "@timestamp",
}

_OFFSET_STEP = timedelta(minutes=15)
_OFFSET_TOLERANCE = timedelta(minutes=2)
_OFFSET_AGREEMENT = 0.9


def read_json(path: Path, name: str) -> Iterator[RawRecord | IngestError]:
    """Yield one item per non-blank line: the record, or the reason it could not be read.

    Reads the file twice instead of keeping it in memory, because some logs are over 1 GB.
    """
    offset = _utc_offset(path)
    with path.open("rb") as lines:
        for number, line in enumerate(lines, start=1):
            if not line.strip():
                continue
            raw_ref = f"{name}#{number}"
            try:
                yield _to_raw(_parse(line), raw_ref, offset)
            except (KeyError, TypeError, ValueError) as exc:
                yield IngestError(raw_ref, f"{type(exc).__name__}: {exc}")


def _parse(line: bytes) -> dict[str, Any]:
    record = json.loads(line.decode("utf-8-sig"))
    if not isinstance(record, dict):
        raise ValueError("line is not a JSON object")
    return _flatten(record)


def _flatten(record: dict[str, Any]) -> dict[str, Any]:
    if "agent" in record and "data" in record and "win" in record["data"]:
        return _flatten_wazuh(record["data"]["win"])
    if "event_id" not in record:
        return record
    system = {flat: record[key] for key, flat in _WINLOGBEAT_KEYS.items() if key in record}
    return {**(record.get("event_data") or {}), **(record.get("user_data") or {}), **system}


def _flatten_wazuh(win: dict[str, Any]) -> dict[str, Any]:
    system = {flat: win["system"][key] for key, flat in _WAZUH_KEYS.items() if key in win["system"]}
    # "eventdata", or a section named after the event, such as "logFileCleared".
    sections = [section for name, section in win.items() if name != "system"]
    data = {
        _windows_name(key): _unescape(value)
        for section in sections
        for key, value in section.items()
    }
    return {**data, **system}


_XML_ENTITIES = {"&lt;": "<", "&gt;": ">", "&quot;": '"', "&apos;": "'", "&amp;": "&"}


def _unescape(value: Any) -> Any:  # noqa: ANN401
    """Undo Wazuh's escaping of the event's values.

    Its Windows reader puts a backslash before backslashes and quotes, and keeps XML entities.
    """
    if not isinstance(value, str):
        return value
    value = re.sub(r"\\(.)", r"\1", value, flags=re.DOTALL)
    return re.sub("|".join(_XML_ENTITIES), lambda found: _XML_ENTITIES[found[0]], value)


def _windows_name(name: str) -> str:
    """Undo Wazuh's lower-case first letter. Only param1, param2 and so on really start with one."""
    return name if re.fullmatch(r"param\d+", name) else name[:1].upper() + name[1:]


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
    if utc := _first(record, ("UtcTime",)):
        return _parse_utc(utc), "recorded"
    local = _first(record, _LOCAL_KEYS)
    if local and offset is not None:
        return _parse_utc(local) + offset, "inferred"
    if local and datetime.fromisoformat(local).tzinfo:
        return _parse_utc(local), "recorded"
    if collected := _first(record, ("@timestamp",)):
        # The event's own time in the Winlogbeat layout, which has no local time.
        return _parse_utc(collected), "assumed_utc" if local else "recorded"
    if local is None:
        raise ValueError("record has no timestamp")
    return _parse_utc(local), "assumed_utc"


def _utc_offset(path: Path) -> timedelta | None:
    """Find the file's local-to-UTC offset from records that carry both times.

    OTRF exports write local time without a zone, and on a 12-hour clock without AM/PM, so the
    local value alone is ambiguous. Many files even mark it as UTC, which Sysmon's own UtcTime
    shows to be wrong. `@timestamp` does not help either: it is the same local time, or when a
    collector got the event. Returns None unless nearly all usable records agree. A few may not,
    because they were written late while logging was stopped.
    """
    offsets: Counter[timedelta] = Counter()
    usable = 0
    with path.open("rb") as lines:
        for line in lines:
            if b'"UtcTime"' not in line:
                continue
            try:
                record = _parse(line)
                utc, local = _first(record, ("UtcTime",)), _first(record, _LOCAL_KEYS)
                if utc is None or local is None:
                    continue
                exact = _parse_utc(utc) - _parse_utc(local)
            except ValueError:
                continue
            usable += 1
            rounded = round(exact / _OFFSET_STEP) * _OFFSET_STEP
            if abs(exact - rounded) <= _OFFSET_TOLERANCE:
                offsets[rounded] += 1
    if not offsets:
        return None
    offset, count = offsets.most_common(1)[0]
    return offset if count >= _OFFSET_AGREEMENT * usable else None


def _parse_utc(value: str) -> datetime:
    parsed = datetime.fromisoformat(value)
    return parsed.astimezone(UTC) if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _first(record: dict[str, Any], keys: tuple[str, ...]) -> str | None:
    return next((str(record[key]) for key in keys if record.get(key)), None)


def _text(value: object) -> str:
    if value is None:
        return ""
    return value if isinstance(value, str) else json.dumps(value)
