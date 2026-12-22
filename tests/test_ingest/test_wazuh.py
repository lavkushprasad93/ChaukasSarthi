"""Windows events as a Wazuh manager stores them in archives.json and alerts.json."""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from chaukas_sarthi.detect.engine import Detector
from chaukas_sarthi.detect.sigma_loader import load_rules
from chaukas_sarthi.ingest import ingest_file


def wazuh(event_id: int, channel: str, **data: str) -> dict[str, Any]:
    """A record as the manager writes it, with the escaping of its Windows event reader."""
    data = {key: wazuh_escape(value) for key, value in data.items()}
    return {
        "timestamp": "2026-12-19T12:00:09.000+0000",
        "agent": {"id": "001", "name": "lab-windows", "ip": "192.168.56.30"},
        "manager": {"name": "wazuh"},
        "decoder": {"name": "windows_eventchannel"},
        "location": "EventChannel",
        "data": {
            "win": {
                "system": {
                    "providerName": "Provider",
                    "eventID": str(event_id),
                    "systemTime": "2026-12-19T12:00:05.1234567Z",
                    "channel": channel,
                    "computer": "LAB",
                    "message": '"Process Create"',
                },
                "eventdata": data,
            }
        },
    }


def wazuh_escape(value: str) -> str:
    """Seen in archives.json: XML entities are kept, and backslashes and quotes get a backslash."""
    for character, entity in (("&", "&amp;"), ("<", "&lt;"), (">", "&gt;")):
        value = value.replace(character, entity)
    return value.replace("\\", "\\\\").replace('"', '\\"')


def ingest(tmp_path: Path, *records: dict[str, Any]) -> Any:  # noqa: ANN401
    path = tmp_path / "archives.json"
    path.write_text("\n".join(map(json.dumps, records)), encoding="utf-8")
    return ingest_file(path)


def test_fields_get_their_windows_names_back(tmp_path: Path) -> None:
    record = wazuh(
        4688,
        "Security",
        newProcessName="C:\\Windows\\System32\\net.exe",
        commandLine="net  user",
        subjectUserName="admin",
        subjectDomainName="LAB",
        newProcessId="0x10",
        processId="0x20",
    )
    (event,) = ingest(tmp_path, record).events
    assert event.raw_ref == "archives.json#1"
    assert event.timestamp == datetime(2026, 12, 19, 12, 0, 5, 123456, tzinfo=UTC)
    assert event.timestamp_source == "recorded"
    assert (event.host, event.channel, event.provider) == ("LAB", "Security", "Provider")
    assert event.process_image == "C:\\Windows\\System32\\net.exe"
    assert (event.process_id, event.parent_process_id) == (16, 32)
    assert event.user == "LAB\\admin"
    assert event.fields["CommandLine"] == "net  user"


def test_doubled_backslashes_are_undone(tmp_path: Path) -> None:
    record = wazuh(5145, "Security", shareName="\\\\*\\C$", relativeTargetName="a\\b.txt")
    (event,) = ingest(tmp_path, record).events
    assert event.fields["ShareName"] == "\\\\*\\C$"
    assert event.fields["RelativeTargetName"] == "a\\b.txt"


def test_quotes_and_entities_are_undone(tmp_path: Path) -> None:
    command = '"cmd.exe" /c net user /add "Admin" & mshta "about:<hta>"'
    (event,) = ingest(tmp_path, wazuh(1, "Sysmon", commandLine=command)).events
    assert event.process_commandline == command


def test_numbered_parameters_keep_their_name(tmp_path: Path) -> None:
    (event,) = ingest(tmp_path, wazuh(7040, "System", param1="Windows Defender")).events
    assert event.fields["param1"] == "Windows Defender"


def test_events_with_other_data_sections(tmp_path: Path) -> None:
    record = wazuh(1102, "Security")
    record["data"]["win"]["logFileCleared"] = {"subjectUserName": "admin"}
    del record["data"]["win"]["eventdata"]
    (event,) = ingest(tmp_path, record).events
    assert event.user == "admin"


def test_records_of_other_systems_are_reported(tmp_path: Path) -> None:
    result = ingest(tmp_path, {"timestamp": "x", "full_log": "ossec: started", "agent": {}})
    assert not result.events
    assert [error.raw_ref for error in result.errors] == ["archives.json#1"]


def test_rules_fire_on_wazuh_events(tmp_path: Path) -> None:
    record = wazuh(
        1,
        "Microsoft-Windows-Sysmon/Operational",
        utcTime="2026-12-19 12:00:05.120",
        image="C:\\Windows\\System32\\vssadmin.exe",
        originalFileName="VSSADMIN.EXE",
        commandLine="vssadmin.exe delete shadows /all /quiet",
    )
    alerts = Detector(load_rules()).run(ingest(tmp_path, record).events)
    assert [alert.techniques for alert in alerts] == [("T1490",)]
