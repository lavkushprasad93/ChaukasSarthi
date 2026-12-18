"""JSON-lines parsing and UTC recovery."""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from soc_copilot.ingest import ingest_file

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
