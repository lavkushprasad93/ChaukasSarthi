"""Sigma-subset evaluator: field matching, modifiers, conditions and log sources."""

from datetime import UTC, datetime
from typing import Any

import pytest

from chaukas_sarthi.detect.sigma_eval import SigmaError, compile_detection, compile_logsource
from chaukas_sarthi.schema import Event

SYSMON = "Microsoft-Windows-Sysmon/Operational"


def make_event(**values: Any) -> Event:  # noqa: ANN401 - any schema field
    defaults: dict[str, Any] = {
        "raw_ref": "r#1",
        "timestamp": datetime(2024, 1, 1, tzinfo=UTC),
        "timestamp_source": "recorded",
        "host": "HOST1",
        "event_id": 1,
        "channel": SYSMON,
    }
    return Event(**(defaults | values))


def matches(selection: object, **values: Any) -> bool:  # noqa: ANN401
    detection = {"sel": selection, "condition": "sel"}
    return compile_detection(detection)(make_event(**values))


@pytest.mark.parametrize(
    ("selection", "commandline", "expected"),
    [
        ({"CommandLine": "whoami /all"}, "WHOAMI /ALL", True),
        ({"CommandLine": "whoami"}, "whoami /all", False),
        ({"CommandLine|contains": "/ALL"}, "whoami /all", True),
        ({"CommandLine|startswith": "who"}, "whoami /all", True),
        ({"CommandLine|startswith": "all"}, "whoami /all", False),
        ({"CommandLine|endswith": "/all"}, "whoami /all", True),
        ({"CommandLine|endswith": "who"}, "whoami /all", False),
        ({"CommandLine|contains": ["net", "who"]}, "whoami /all", True),
        ({"CommandLine|contains": ["net", "user"]}, "whoami /all", False),
        ({"CommandLine|contains|all": ["who", "/all"]}, "whoami /all", True),
        ({"CommandLine|contains|all": ["who", "user"]}, "whoami /all", False),
        ({"CommandLine|re": r"who\w+\s/a"}, "whoami /all", True),
        ({"CommandLine|re": "WHOAMI"}, "whoami /all", False),
        ({"CommandLine|contains": "x"}, None, False),
        ({"CommandLine": None}, None, True),
        ({"CommandLine": None}, "whoami", False),
        ({"CommandLine": ""}, None, True),
        ({"CommandLine": [None, "whoami"]}, "whoami", True),
    ],
)
def test_modifiers(selection: dict[str, Any], commandline: str | None, expected: bool) -> None:
    assert matches(selection, process_commandline=commandline) is expected


@pytest.mark.parametrize(
    ("pattern", "value", "expected"),
    [
        (r"C:\\*\a.exe", r"c:\x\y\a.exe", True),
        (r"C:\\*\a.exe", r"c:\x\y\b.exe", False),
        ("a?c", "abc", True),
        ("a?c", "abbc", False),
        (r"a\*c", "a*c", True),
        (r"a\*c", "abc", False),
        (r"a\\*", r"a\bc", True),
        (r"a\\b", r"a\b", True),
        (r"C:\Windows\x", r"C:\Windows\x", True),
        ("a.c", "abc", False),
        ("line*end", "line\nend", True),
    ],
)
def test_wildcards_and_escapes(pattern: str, value: str, expected: bool) -> None:
    assert matches({"CommandLine": pattern}, process_commandline=value) is expected


def test_wildcards_combine_with_modifiers() -> None:
    assert matches({"CommandLine|contains": "a*c"}, process_commandline="xx abbc yy")
    assert matches({"CommandLine|endswith": "a?c"}, process_commandline="xx abc")
    assert not matches({"CommandLine|startswith": "a*c"}, process_commandline="x abc")


def test_fields_in_a_map_are_anded_and_a_list_of_maps_is_ored() -> None:
    both = {"Image|endswith": "a.exe", "CommandLine|contains": "x"}
    assert matches(both, process_image="a.exe", process_commandline="x")
    assert not matches(both, process_image="a.exe", process_commandline="y")
    either = [{"Image|endswith": "a.exe"}, {"CommandLine|contains": "x"}]
    assert matches(either, process_image="b.exe", process_commandline="x")
    assert not matches(either, process_image="b.exe", process_commandline="y")


def test_numbers_and_unmapped_source_fields() -> None:
    assert matches({"EventID": 4688}, event_id=4688)
    assert matches({"EventID": [1, 2]}, event_id=2)
    assert not matches({"EventID": 468}, event_id=4688)
    assert matches({"OriginalFileName": "cmd.exe"}, fields={"OriginalFileName": "Cmd.Exe"})
    assert matches({"OriginalFileName": None}, fields={"OriginalFileName": "-"})
    assert not matches({"OriginalFileName": "cmd.exe"})


def test_mapped_field_never_falls_back_to_the_raw_value() -> None:
    """In event 4688 the raw ProcessId is the parent, so it must not answer for ProcessId."""
    event = {"event_id": 4688, "process_id": None, "fields": {"ProcessId": "0x20"}}
    assert not matches({"ProcessId": "0x20"}, **event)


@pytest.mark.parametrize(
    ("condition", "expected"),
    [
        ("yes_a", True),
        ("no_a", False),
        ("not no_a", True),
        ("not not yes_a", True),
        ("yes_a and no_a", False),
        ("yes_a or no_a", True),
        ("yes_a or yes_b and no_a", True),
        ("(yes_a or yes_b) and no_a", False),
        ("not no_a and yes_a", True),
        ("not (no_a or yes_a)", False),
        ("yes_a AND NOT no_a", True),
        ("1 of yes_*", True),
        ("1 of no_*", False),
        ("any of no_*", False),
        ("all of yes_*", True),
        ("all of them", False),
        ("1 of them", True),
        ("yes_a and not 1 of no_*", True),
    ],
)
def test_conditions(condition: str, expected: bool) -> None:
    detection = {
        "yes_a": {"EventID": 1},
        "yes_b": {"Computer": "host1"},
        "no_a": {"EventID": 2},
        "no_b": {"Computer": "other"},
        "condition": condition,
    }
    assert compile_detection(detection)(make_event()) is expected


def test_them_skips_underscore_selections() -> None:
    detection = {"a": {"EventID": 1}, "_b": {"EventID": 2}, "condition": "all of them"}
    assert compile_detection(detection)(make_event())


@pytest.mark.parametrize(
    "detection",
    [
        {"sel": {"EventID": 1}},
        {"condition": "sel"},
        {"sel": {"EventID": 1}, "condition": ""},
        {"sel": {"EventID": 1}, "condition": "other"},
        {"sel": {"EventID": 1}, "condition": "1 of other_*"},
        {"sel": {"EventID": 1}, "condition": "sel and"},
        {"sel": {"EventID": 1}, "condition": "sel sel"},
        {"sel": {"EventID": 1}, "condition": "(sel"},
        {"sel": {"EventID": 1}, "condition": "sel)"},
        {"sel": {"EventID": 1}, "condition": "1 of"},
        {"sel": {"EventID": 1}, "condition": "sel | count() > 5"},
        {"sel": {"EventID": 1}, "condition": ["sel"]},
        {"sel": {"EventID": 1}, "timeframe": "5m", "condition": "sel"},
        {"sel": {}, "condition": "sel"},
        {"sel": [], "condition": "sel"},
        {"sel": ["keyword"], "condition": "sel"},
        {"sel": "keyword", "condition": "sel"},
        {"sel": {"CommandLine": []}, "condition": "sel"},
        {"sel": {"CommandLine": {"a": 1}}, "condition": "sel"},
        {"sel": {"CommandLine|nope": "x"}, "condition": "sel"},
        {"sel": {"CommandLine|contains|endswith": "x"}, "condition": "sel"},
        {"sel": {"CommandLine|contains|all": "x"}, "condition": "sel"},
        {"sel": {"CommandLine|contains": None}, "condition": "sel"},
        {"sel": {"CommandLine|contains": ""}, "condition": "sel"},
        {"sel": {"CommandLine|re": "("}, "condition": "sel"},
    ],
)
def test_invalid_or_unsupported_rules_are_rejected(detection: dict[str, Any]) -> None:
    """A rule we cannot evaluate faithfully must fail to load, not silently never match."""
    with pytest.raises(SigmaError):
        compile_detection(detection)


@pytest.mark.parametrize(
    ("logsource", "channel", "event_id", "expected"),
    [
        ({"category": "process_creation"}, SYSMON, 1, True),
        ({"category": "process_creation"}, "Security", 4688, True),
        ({"category": "process_creation"}, "Security", 1, False),
        ({"category": "process_creation"}, SYSMON, 10, False),
        ({"category": "process_access"}, SYSMON, 10, True),
        ({"category": "registry_set"}, SYSMON, 13, True),
        ({"category": "registry_set"}, SYSMON, 12, False),
        ({"service": "security"}, "security", 4624, True),
        ({"service": "security"}, "System", 4624, False),
        ({"service": "sysmon", "category": "process_creation"}, "Security", 4688, False),
        ({}, None, 5, True),
    ],
)
def test_logsource(
    logsource: dict[str, str], channel: str | None, event_id: int, expected: bool
) -> None:
    matcher = compile_logsource({"product": "windows", **logsource})
    assert matcher(make_event(channel=channel, event_id=event_id)) is expected


@pytest.mark.parametrize(
    "logsource",
    [
        {"product": "linux"},
        {"category": "process_creation"},
        {"product": "windows", "category": "nope"},
        {"product": "windows", "service": "nope"},
        {"product": "windows", "typo": "x"},
    ],
)
def test_unsupported_logsource_is_rejected(logsource: dict[str, str]) -> None:
    with pytest.raises(SigmaError):
        compile_logsource(logsource)
