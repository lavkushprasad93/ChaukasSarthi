"""Rendered event XML, as published by Splunk attack_data."""

from pathlib import Path

from chaukas_sarthi.ingest import ingest_file

EVENT = (
    "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
    "<Provider Name='P'/><EventID>{}</EventID>"
    "<TimeCreated SystemTime='2022-01-12T16:25:27.967136500Z'/><Computer>HOST1</Computer>"
    "</System><EventData><Data Name='CommandLine'>a\nb</Data></EventData></Event>"
)


def test_events_may_span_lines(tmp_path: Path) -> None:
    path = tmp_path / "windows-sysmon.log"
    path.write_text(EVENT.format(1) + "\n" + EVENT.format(2) + "\n", encoding="utf-8")
    result = ingest_file(path, "splunk/T1/windows-sysmon.log")
    assert result.errors == []
    assert [e.event_id for e in result.events] == [1, 2]
    assert result.events[1].raw_ref == "splunk/T1/windows-sysmon.log#2"
    assert result.events[0].process_commandline == "a\nb"


def test_unreadable_parts_are_reported(tmp_path: Path) -> None:
    path = tmp_path / "x.log"
    path.write_text(f"{EVENT.format(1)}junk{EVENT.format('bad')}\n<Event xmlns=", encoding="utf-8")
    result = ingest_file(path)
    assert len(result.events) == 1
    assert [e.raw_ref for e in result.errors] == ["x.log#2", "x.log#2", "x.log#end"]
