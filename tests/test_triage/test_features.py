"""Alert features and the baseline rankings built on them."""

import math
from dataclasses import asdict, replace
from datetime import UTC, datetime, timedelta

import pytest

from chaukas_sarthi.features.build import AlertFeatures, AlertRecord, Rarity, build_features
from chaukas_sarthi.schema import Alert, Event, Severity
from chaukas_sarthi.triage.baseline import RuleHistory, heuristic_score, severity_score

START = datetime(2024, 1, 1, tzinfo=UTC)
TOOL = "C:\\Users\\a\\AppData\\Local\\Tool.exe"
RARITY = Rarity(
    [
        ("g1", [("explorer.exe", "tool.exe"), ("", "cmd.exe")]),
        ("g2", [("cmd.exe", "tool.exe")]),
        ("g2", [("cmd.exe", "tool.exe")]),
        ("g3", [("cmd.exe", "other.exe")]),
    ]
)


def record(
    name: str, minute: float = 0, *, group: str = "new", host: str = "H", rule: str = "r1",
    tactics: tuple[str, ...] = ("execution",), refs: int = 1, **event: str,
) -> AlertRecord:  # fmt: skip
    time = START + timedelta(minutes=minute)
    evidence = tuple(f"{name}#{i}" for i in range(refs))
    alert = Alert(
        alert_id=name, rule_id=rule, rule_title=rule, severity=Severity.HIGH,
        techniques=("T1047",), tactics=tactics, timestamp=time, host=host, evidence=evidence,
    )  # fmt: skip
    source = Event(
        raw_ref=evidence[0], timestamp=time, timestamp_source="recorded", host=host, event_id=1,
        **event,
    )  # fmt: skip
    return AlertRecord(alert, source, group)


def features(*records: AlertRecord) -> AlertFeatures:
    """Features of the first record."""
    return build_features(records, RARITY)[0]


def test_event_features() -> None:
    result = features(
        record("a", refs=3, process_image=TOOL, parent_image="C:\\Windows\\cmd.exe",
               process_commandline="aabb", user="NT AUTHORITY\\SYSTEM")
    )  # fmt: skip
    assert result.program_share == pytest.approx(2 / 3)
    assert result.parent_child_share == pytest.approx(1 / 3)
    assert (result.program_folder, result.user_type) == ("user", "system")
    assert (result.command_length, result.command_entropy) == (4, 1.0)
    assert (result.severity, result.tactic, result.repeats) == (3, "execution", 3)


def test_missing_values_are_none_not_zero() -> None:
    result = features(record("a"))
    assert result.program_share is result.parent_child_share is None
    assert result.command_length is result.command_entropy is None
    assert (result.program_folder, result.user_type) == ("none", "none")


@pytest.mark.parametrize(
    ("image", "folder"),
    [
        ("C:\\Windows\\System32\\cmd.exe", "windows"),
        ("C:\\Windows\\Temp\\a.exe", "user"),
        ("C:\\Program Files (x86)\\A\\a.exe", "program files"),
        ("D:\\tools\\a.exe", "other"),
    ],
)
def test_program_folder(image: str, folder: str) -> None:
    assert features(record("a", process_image=image)).program_folder == folder


@pytest.mark.parametrize(("user", "kind"), [("D\\HOST$", "computer"), ("D\\alice", "person")])
def test_user_type(user: str, kind: str) -> None:
    assert features(record("a", user=user)).user_type == kind


def test_rarity_ignores_the_alerts_own_group() -> None:
    assert RARITY.program_share("tool.exe", "g1") == 1 / 2
    assert RARITY.program_share("cmd.exe", "g1") == 0
    assert RARITY.program_share("cmd.exe", "g2") == 1 / 2
    assert Rarity([]).program_share("cmd.exe", "g1") == 0


def test_context_counts_only_the_same_computer_and_time() -> None:
    result = features(
        record("a"),
        record("b", 5, rule="r2", tactics=("persistence", "execution")),
        record("c", -10, rule="r2", tactics=("impact",)),
        record("d", 10),
        record("e", 59),
        record("f", 61),
        record("g", 11, rule="r3", tactics=("discovery",)),
        record("h", 1, host="OTHER", rule="r4"),
        record("i", 1, group="other", rule="r4"),
    )
    assert (result.alerts_nearby, result.tactics_nearby) == (3, 2)
    assert result.same_rule_nearby == 2


def test_features_do_not_reveal_the_recording() -> None:
    """Names, dates and the group must not change anything."""
    event = {"process_image": TOOL, "process_commandline": "tool /x"}

    def both(host: str, group: str, days: int, user: str) -> list[AlertFeatures]:
        minutes = days * 24 * 60 + 137
        return build_features(
            [
                record("a", minutes, host=host, group=group, user=user, **event),
                record("b", minutes + 3, host=host, group=group, user=user, rule="r2"),
            ],
            RARITY,
        )

    assert both("H1", "x", 0, "D\\alice") == both("H2", "y", 300, "E\\bob")


BASE = features(record("a"))


def test_rule_history_orders_alerts_of_one_severity() -> None:
    history = RuleHistory([("good", "g1", True), ("bad", "g1", False)])

    def score(**change: object) -> float:
        return history.severity_first(replace(BASE, **change), "g2")

    assert score(rule="good") > score(rule="bad")
    assert score(rule="bad", severity=4) > score(rule="good", severity=3)


def test_severity_baseline_uses_nothing_else() -> None:
    changed = replace(BASE, tactics_nearby=3, program_share=0.0, program_folder="user")
    assert severity_score(changed) == severity_score(BASE) == 3
    assert asdict(changed) != asdict(BASE)


@pytest.mark.parametrize(
    ("change", "difference"),
    [
        ({"severity": 4}, 1),
        ({"tactics_nearby": 2}, 1),
        ({"tactics_nearby": 9}, 1.5),
        ({"program_share": 0.25}, 0.75),
        ({"program_folder": "user"}, 0.5),
        ({"same_rule_nearby": 9}, -0.5),
    ],
)
def test_heuristic_baseline(change: dict, difference: float) -> None:
    score = heuristic_score(replace(BASE, **change)) - heuristic_score(BASE)
    assert math.isclose(score, difference)


def test_rule_history_leaves_out_the_alerts_own_group() -> None:
    history = RuleHistory([("r1", "g1", True), ("r1", "g2", True), ("r2", "g2", False)] * 2)
    average = 2 / 3
    assert history.score("r1", "new") == pytest.approx((4 + average) / 5)
    assert history.score("r1", "g1") == pytest.approx((2 + average) / 3)
    assert history.score("r2", "new") == pytest.approx(average / 3)
    # Nothing is known about a rule that only fired in the alert's own group, or never.
    assert history.score("r2", "g2") == history.score("r3", "new") == pytest.approx(average)
