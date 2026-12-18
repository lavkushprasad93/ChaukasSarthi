"""EVTX record parsing, using hand-written events."""

from datetime import UTC, datetime
from pathlib import Path

import pytest

from soc_copilot.ingest.evtx import parse_event_xml, read_evtx

NS = "http://schemas.microsoft.com/win/2004/08/events/event"


def event_xml(body: str, event_id: int = 10) -> str:
    return f"""<Event xmlns="{NS}"><System><Provider Name="Test-Provider"></Provider>
<EventID Qualifiers="">{event_id}</EventID>
<TimeCreated SystemTime="2024-01-02 03:04:05.678901+00:00"></TimeCreated>
<Channel>Test</Channel><Computer>HOST1</Computer></System>{body}</Event>"""


def test_system_fields() -> None:
    record = parse_event_xml(event_xml(""), "a.evtx#1")
    assert record.raw_ref == "a.evtx#1"
    assert record.timestamp == datetime(2024, 1, 2, 3, 4, 5, 678901, tzinfo=UTC)
    assert (record.host, record.event_id, record.channel) == ("HOST1", 10, "Test")
    assert record.provider == "Test-Provider"
    assert record.data == {}


def test_utc_suffix_timestamp() -> None:
    xml = event_xml("").replace("05.678901+00:00", "05.678901 UTC")
    expected = datetime(2024, 1, 2, 3, 4, 5, 678901, tzinfo=UTC)
    assert parse_event_xml(xml, "r").timestamp == expected


@pytest.mark.parametrize(
    ("rendered", "expected"),
    [
        ("0x001fffff", "0x1fffff"),
        ("0x0000000000000000", "0x0"),
        ("0x1010", "0x1010"),
        ("run 0x0012", "run 0x0012"),
    ],
)
def test_hex_padding_is_removed(rendered: str, expected: str) -> None:
    body = f'<EventData><Data Name="GrantedAccess">{rendered}</Data></EventData>'
    assert parse_event_xml(event_xml(body), "r").data == {"GrantedAccess": expected}


def test_user_data_events() -> None:
    body = """<UserData><LogFileCleared xmlns="http://example.test/other">
<SubjectUserName>alice</SubjectUserName></LogFileCleared></UserData>"""
    assert parse_event_xml(event_xml(body, 1102), "r").data == {"SubjectUserName": "alice"}


def test_unnamed_and_repeated_data_are_kept() -> None:
    body = '<EventData><Data>x</Data><Data Name="A">1</Data><Data Name="A">2</Data></EventData>'
    assert parse_event_xml(event_xml(body), "r").data == {"Data0": "x", "A": "1\n2"}


def test_dtd_is_rejected() -> None:
    with pytest.raises(ValueError, match="DTD"):
        parse_event_xml('<!DOCTYPE x [<!ENTITY a "b">]>' + event_xml(""), "r")


def test_non_evtx_file_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "fake.evtx"
    path.write_bytes(b"not an event log" * 1000)
    with pytest.raises(ValueError, match="not an EVTX file"):
        list(read_evtx(path, "fake.evtx"))
