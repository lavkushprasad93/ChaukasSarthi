"""JSON-lines parsing and UTC recovery."""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from chaukas_sarthi.ingest import ingest_file

SYSMON = {
    "EventID": 1,
    "Channel": "Microsoft-Windows-Sysmon/Operational",
    "Hostname": "HOST1",
    "TimeCreated": "2024-01-02 07:50:05.917",
    "UtcTime": "2024-01-02 23:50:05.910",
    "Image": "C:\\a.exe",
}
SECURITY = {
    "EventID": 4689,
    "Channel": "Security",
    "Hostname": "HOST1",
    "TimeCreated": "2024-01-02 07:50:06.010",
}


def write(tmp_path: Path, *records: dict[str, Any] | str) -> Path:
    path = tmp_path / "log.json"
    lines = [r if isinstance(r, str) else json.dumps(r) for r in records]
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def test_utc_is_inferred_from_events_that_record_it(tmp_path: Path) -> None:
    sysmon, security = ingest_file(write(tmp_path, SYSMON, SECURITY)).events
    assert sysmon.timestamp == datetime(2024, 1, 2, 23, 50, 5, 910000, tzinfo=UTC)
    assert sysmon.timestamp_source == "recorded"
    assert security.timestamp == datetime(2024, 1, 2, 23, 50, 6, 10000, tzinfo=UTC)
    assert security.timestamp_source == "inferred"


@pytest.mark.parametrize("others", [[], [SYSMON, {**SYSMON, "UtcTime": "2024-01-02 11:50:05.910"}]])
def test_utc_is_flagged_when_it_cannot_be_inferred(
    tmp_path: Path, others: list[dict[str, Any]]
) -> None:
    event = ingest_file(write(tmp_path, *others, SECURITY)).events[-1]
    assert event.timestamp == datetime(2024, 1, 2, 7, 50, 6, 10000, tzinfo=UTC)
    assert event.timestamp_source == "assumed_utc"


@pytest.mark.parametrize(
    "extra",
    [
        {"TimeCreated": "2024-01-02T07:50:06.010Z"},
        {"@timestamp": "2024-01-02T07:50:06.010Z"},
        {"@timestamp": "2024-01-03T00:20:00.000Z"},
    ],
    ids=["local time marked as UTC", "the same in @timestamp", "collected half an hour later"],
)
def test_sysmon_overrules_other_claims_of_utc(tmp_path: Path, extra: dict[str, str]) -> None:
    event = ingest_file(write(tmp_path, {**SYSMON, **extra}, {**SECURITY, **extra})).events[1]
    assert event.timestamp == datetime(2024, 1, 2, 23, 50, 6, 10000, tzinfo=UTC)
    assert event.timestamp_source == "inferred"


@pytest.mark.parametrize(("normal", "source"), [(9, "inferred"), (8, "assumed_utc")])
def test_a_few_late_records_do_not_hide_the_offset(
    tmp_path: Path, normal: int, source: str
) -> None:
    late = {**SYSMON, "TimeCreated": "2024-01-04 11:13:00"}
    events = ingest_file(write(tmp_path, *[SYSMON] * normal, late, SECURITY)).events
    assert events[-1].timestamp_source == source


def test_bad_lines_are_reported_not_dropped(tmp_path: Path) -> None:
    no_host = {k: v for k, v in SYSMON.items() if k != "Hostname"}
    no_id = {k: v for k, v in SYSMON.items() if k != "EventID"}
    path = write(tmp_path, SYSMON, "{broken", "[1]", "", no_host, no_id)
    result = ingest_file(path)
    assert [e.raw_ref for e in result.events] == ["log.json#1"]
    assert sorted(e.raw_ref for e in result.errors) == [f"log.json#{n}" for n in (2, 3, 5, 6)]


def test_unsupported_format(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="unsupported"):
        ingest_file(tmp_path / "log.csv")


def test_winlogbeat_layout(tmp_path: Path) -> None:
    record = {
        "@timestamp": "2019-05-18T20:36:46.254Z",
        "event_id": 4688,
        "log_name": "Security",
        "source_name": "Microsoft-Windows-Security-Auditing",
        "computer_name": "HOST1",
        "host": {"name": "COLLECTOR"},
        "event_data": {"NewProcessName": "C:\\a.exe"},
    }
    event = ingest_file(write(tmp_path, record)).events[0]
    assert (event.host, event.event_id, event.channel) == ("HOST1", 4688, "Security")
    assert event.process_image == "C:\\a.exe"
    assert event.timestamp == datetime(2019, 5, 18, 20, 36, 46, 254000, tzinfo=UTC)
