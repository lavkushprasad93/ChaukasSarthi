"""Merging of repeated matches into one alert."""

from datetime import UTC, datetime, timedelta

from chaukas_sarthi.detect.engine import Detector
from chaukas_sarthi.detect.sigma_loader import RULES_DIR, load_rule_file
from chaukas_sarthi.ingest.normalise import normalise
from chaukas_sarthi.ingest.records import RawRecord
from chaukas_sarthi.schema import Event

START = datetime(2024, 1, 1, tzinfo=UTC)
DETECTOR = Detector(load_rule_file(RULES_DIR / "proc_creation_user_folder.yml"))


def started(minute: int, program: str = "a.exe", host: str = "H1", parent: str = "p.exe") -> Event:
    data = {"Image": f"C:\\Users\\x\\Downloads\\{program}", "ParentImage": parent}
    channel = "Microsoft-Windows-Sysmon/Operational"
    timestamp = START + timedelta(minutes=minute)
    ref = f"r#{minute}-{program}-{host}-{parent}"
    return normalise(RawRecord(ref, timestamp, "recorded", host, 1, channel, "Sysmon", data))


def test_repeats_within_an_hour_are_one_alert() -> None:
    events = [started(0), started(30), started(60)]
    (detection,) = DETECTOR.detections(events)
    assert detection.alert.evidence == tuple(event.raw_ref for event in events)
    assert detection.alert.timestamp == START
    assert detection.events == tuple(events)


def test_the_hour_starts_at_the_first_match() -> None:
    assert [len(a.evidence) for a in DETECTOR.run([started(0), started(40), started(80)])] == [2, 1]


def test_other_programs_parents_and_computers_are_separate() -> None:
    events = [started(0), started(1, "b.exe"), started(2, host="H2"), started(3, parent="q.exe")]
    assert len(DETECTOR.run(events)) == 4
    assert len(DETECTOR.run([started(0), started(1, "A.EXE")])) == 1


def test_event_order_does_not_matter() -> None:
    events = [started(i * 7, f"{'ab'[i % 2]}.exe") for i in range(30)]
    alerts = DETECTOR.run(events)
    assert DETECTOR.run(events[::-1]) == alerts
    assert [a.timestamp for a in alerts] == sorted(a.timestamp for a in alerts)
