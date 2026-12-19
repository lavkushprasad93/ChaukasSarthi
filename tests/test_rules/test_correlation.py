"""Correlation rules: the brute-force rules and the engine behind them."""

import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from chaukas_sarthi.detect.engine import Detector
from chaukas_sarthi.detect.sigma_eval import SigmaError
from chaukas_sarthi.detect.sigma_loader import RULES_DIR, load_rule_file
from chaukas_sarthi.ingest.normalise import normalise
from chaukas_sarthi.ingest.records import RawRecord
from chaukas_sarthi.schema import Alert, Event

RULE_FILE = RULES_DIR / "win_security_logon_brute_force.yml"
BURST = "Burst of Failed Logons"
NO_ADDRESS = "Burst of Failed Logons Without a Source Address"
SUCCESS = "Successful Logon After a Burst of Failures"
START = datetime(2024, 1, 1, tzinfo=UTC)


def logon(
    second: float, event_id: int = 4625, ip: str = "10.0.0.5", host: str = "HOST1", **data: str
) -> Event:
    timestamp = START + timedelta(seconds=second)
    ref = f"r#{event_id}-{host}-{ip}-{second}"
    fields = {"IpAddress": ip, "TargetUserName": "alice", **data}
    raw = RawRecord(ref, timestamp, "recorded", host, event_id, "Security", "Test", fields)
    return normalise(raw)


def run(events: list[Event]) -> list[Alert]:
    return Detector(load_rule_file(RULE_FILE)).run(events)


def titles(events: list[Event]) -> list[str]:
    return [alert.rule_title for alert in run(events)]


def test_burst_is_one_alert_with_the_events_that_reached_the_count() -> None:
    events = [logon(i) for i in range(50)]
    (alert,) = run(events)
    assert alert.rule_title == BURST
    assert alert.evidence == tuple(event.raw_ref for event in events[:10])
    assert alert.timestamp == events[9].timestamp
    assert (alert.host, alert.user) == ("HOST1", "alice")


def test_success_after_a_burst_is_a_second_alert() -> None:
    success = logon(60, 4624)
    burst, followed = run([*(logon(i) for i in range(12)), success])
    assert (burst.rule_title, followed.rule_title) == (BURST, SUCCESS)
    assert followed.evidence == (*burst.evidence, success.raw_ref)
    assert followed.timestamp == success.timestamp


def test_out_of_order_logs_give_the_same_alerts() -> None:
    events = [*(logon(i) for i in range(12)), logon(60, 4624)]
    assert run(events[::-1]) == run(events)


def test_kerberos_failures_count_too() -> None:
    assert titles([logon(i, 4771, "::ffff:10.0.0.5", Status="0x18") for i in range(10)]) == [BURST]
    assert titles([logon(i, 4771, Status="0x12") for i in range(10)]) == []


@pytest.mark.parametrize(
    "events",
    [
        pytest.param([logon(i) for i in range(9)], id="too few"),
        pytest.param([logon(i * 70) for i in range(30)], id="too slow"),
        pytest.param([logon(i, ip=f"10.0.0.{i}") for i in range(20)], id="many addresses"),
        pytest.param([logon(i, ip="-") for i in range(20)], id="no address or workstation"),
        pytest.param([logon(i, 4624) for i in range(20)], id="only successes"),
    ],
)
def test_no_burst(events: list[Event]) -> None:
    assert titles(events) == []


@pytest.mark.parametrize(
    "success",
    [
        pytest.param(logon(5, 4624), id="before the count was reached"),
        pytest.param(logon(11 + 601, 4624), id="too late"),
        pytest.param(logon(60, 4624, ip="10.0.0.6"), id="other address"),
        pytest.param(logon(60, 4624, TargetUserName="HOST1$"), id="computer account"),
        pytest.param(logon(60, 4624, TargetUserSid="S-1-5-7"), id="anonymous"),
    ],
)
def test_success_unrelated_to_the_burst(success: Event) -> None:
    assert titles([*(logon(i) for i in range(12)), success]) == [BURST]


def test_one_address_trying_many_computers() -> None:
    failures = [logon(i, host=f"HOST{i}") for i in range(10)]
    assert titles([*failures, logon(60, 4624, host="HOST20")]) == [BURST, SUCCESS]


def test_failures_without_an_address_are_grouped_by_workstation() -> None:
    failures = [logon(i, ip="-", WorkstationName="WS1") for i in range(10)]
    assert titles(failures) == [NO_ADDRESS]
    assert titles([logon(i, ip="-", WorkstationName=f"WS{i % 3}") for i in range(20)]) == []
    assert titles([logon(i, WorkstationName="WS1") for i in range(10)]) == [BURST]


def test_window_edges() -> None:
    # Ten failures exactly 600 s from first to last are within 10 minutes.
    assert titles([*(logon(i) for i in range(9)), logon(600)]) == [BURST]
    assert titles([*(logon(i) for i in range(9)), logon(601)]) == []
    # The success window starts at the last failure, not at the one that reached the count.
    long_burst = [logon(i * 30) for i in range(60)]
    assert titles([*long_burst, logon(59 * 30 + 600, 4624)]) == [BURST, SUCCESS]


def test_a_new_burst_after_a_pause_is_a_new_alert() -> None:
    later = [logon(5000 + i) for i in range(10)]
    first, second = run([*(logon(i) for i in range(10)), *later])
    assert first.alert_id != second.alert_id
    assert second.evidence == tuple(event.raw_ref for event in later)
    # A few failures after the pause are not a new burst.
    assert titles([*(logon(i) for i in range(10)), *later[:9]]) == [BURST]


def test_runs_do_not_share_events() -> None:
    detector = Detector(load_rule_file(RULE_FILE))
    assert not detector.run([logon(i) for i in range(9)])
    assert not detector.run([logon(9)])


VALID = RULE_FILE.read_text(encoding="utf-8")


@pytest.mark.parametrize(
    ("pattern", "replacement", "message"),
    [
        ("timespan: 10m", "timespan: 10 minutes", "timespan"),
        ("timespan: 10m", "timespan: 0m", "timespan"),
        ("gte: 10", "gte: 1", "gte"),
        ("gte: 10", "lte: 10", "gte"),
        ("type: event_count", "type: value_count", "type"),
        ("    - failed_logon\n", "    - missing\n", "unknown rules"),
        ("    - failed_logon_burst", "    - failed_logon", "must be an event_count"),
        ("  group-by:\n    - IpAddress\n", "", "group-by"),
        ("name: successful_logon", "name: failed_logon", "unique"),
        ("    EventID: 4624", "    EventID|nope: 4624", "nope"),
        (r"(?s)---\ntitle: Successful Logon After.*?(?=---)", "", "not used"),
    ],
)
def test_broken_correlations_are_rejected(
    tmp_path: Path, pattern: str, replacement: str, message: str
) -> None:
    broken, count = re.subn(pattern, replacement, VALID, count=1)
    assert count == 1
    path = tmp_path / "broken.yml"
    path.write_text(broken, encoding="utf-8")
    with pytest.raises(SigmaError, match=message):
        load_rule_file(path)


def test_both_steps_must_group_by_as_many_fields(tmp_path: Path) -> None:
    head, tail = VALID.rsplit("    - IpAddress\n", 1)
    head += "    - IpAddress\n    - Computer\n"
    path = tmp_path / "broken.yml"
    path.write_text(head + tail, encoding="utf-8")
    with pytest.raises(SigmaError, match="as many fields"):
        load_rule_file(path)
