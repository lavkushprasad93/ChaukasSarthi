"""The comparison of the live lab's logs with what was run there."""

import json
from datetime import UTC, datetime
from pathlib import Path

from chaukas_sarthi.detect.engine import Detection
from chaukas_sarthi.eval.run_lab import (
    CONTROL_COMMAND,
    Run,
    WazuhAlert,
    compare,
    is_control,
    load_runs,
    render,
    wazuh_alerts,
)
from chaukas_sarthi.schema import Alert, Event

RUNS = """kind,technique,test,name,start,end
ordinary,,,Open Notepad,2026-12-19T12:00:00.1234567Z,2026-12-19T12:00:03.0000000Z
attack,T1136.001,8,Create a user,2026-12-19T12:01:00.0000000Z,2026-12-19T12:01:04.0000000Z
attack,T1490,1,Delete shadows,2026-12-19T12:02:00.0000000Z,2026-12-19T12:02:04.0000000Z
"""


def at(minute: int, second: int = 0) -> datetime:
    return datetime(2026, 12, 19, 12, minute, second, tzinfo=UTC)


def detection(number: int, technique: str, *times: datetime) -> Detection:
    events = tuple(
        Event(
            raw_ref=f"log#{number}.{index}",
            timestamp=time,
            timestamp_source="recorded",
            host="LAB",
            event_id=1,
        )
        for index, time in enumerate(times)
    )
    alert = Alert(
        alert_id=f"a{number}",
        rule_id="r",
        rule_title=f"Rule for {technique}",
        severity="high",
        techniques=(technique,),
        timestamp=times[0],
        host="LAB",
        evidence=tuple(event.raw_ref for event in events),
    )
    return Detection(alert, events)


def runs(tmp_path: Path) -> list[Run]:
    path = tmp_path / "runs.csv"
    # PowerShell writes a byte order mark.
    path.write_text(RUNS, encoding="utf-8-sig")
    return load_runs(path)


def test_each_run_lasts_until_the_next_one(tmp_path: Path) -> None:
    ordinary, first, last = runs(tmp_path)
    assert ordinary.covers(at(0, 59))
    assert not ordinary.covers(at(1))
    assert first.covers(at(1))
    assert last.covers(at(4, 3))
    assert not last.covers(at(4, 4))


def test_a_test_is_found_by_an_alert_for_its_technique(tmp_path: Path) -> None:
    found = [
        # Repeats are merged into one alert, which then belongs to several runs.
        detection(1, "T1136.001", at(0, 30), at(1, 5)),
        detection(2, "T1059.001", at(2, 5)),
    ]
    wazuh = [WazuhAlert(at(2, 6), "1", 12, "Shadows"), WazuhAlert(at(2, 7), "2", 3, "Other")]
    ordinary, user, shadows = compare(runs(tmp_path), found, {"a1"}, wazuh)
    assert ordinary["other_alerts"] == ["Rule for T1136.001"]
    assert (user["found"], user["shown"], user["wazuh_level"]) == (True, True, 0)
    assert (shadows["found"], shadows["shown"], shadows["wazuh_level"]) == (False, False, 12)
    assert shadows["other_alerts"] == ["Rule for T1059.001"]

    report = {
        "events": 1,
        "control_events": 0,
        "alerts": 2,
        "incidents": [{}],
        "runs": [ordinary, user, shadows],
    }
    text = render(report)
    assert "alert for their technique: 1 of 2" in text
    assert "| T1490 | Delete shadows | **missed** |" in text


def test_only_wazuh_alerts_about_windows_events_count() -> None:
    def line(level: int, win: bool = True) -> str:
        data = {"win": {"system": {"systemTime": "2026-12-19T12:00:00.1234567Z"}}} if win else {}
        rule = {"level": level, "id": "60000", "description": "Something"}
        return json.dumps({"rule": rule, "data": data})

    found = wazuh_alerts([line(5), line(2), line(9, win=False), json.dumps({"data": {}})])
    assert [(alert.level, alert.rule) for alert in found] == [(5, "60000")]


def test_commands_that_ran_the_lab_are_told_apart() -> None:
    def process(command: str, parent: str = "") -> Event:
        return Event(
            raw_ref="log#1",
            timestamp=at(0),
            timestamp_source="recorded",
            host="LAB",
            event_id=1,
            process_commandline=command,
            parent_commandline=parent,
        )

    control = f"powershell -encodedcommand {CONTROL_COMMAND}AbCd"
    assert is_control(process(control))
    assert is_control(process("whoami.exe", parent=control))
    assert not is_control(process("powershell -encodedcommand SQBFAFgA"))
    block = process("").model_copy(update={"event_id": 4104})
    assert is_control(
        block.model_copy(update={"script_block": "$ProgressPreference = 'SilentlyContinue'\nls"})
    )
    assert not is_control(block.model_copy(update={"script_block": "Invoke-AtomicTest T1047"}))
