"""The verifier accepts a grounded answer and names each thing that is not in the incident."""

import json
from copy import deepcopy
from typing import Any

import pytest
from test_llm.llm_cases import answer, make_incident

from chaukas_sarthi.llm.summarise import prepare
from chaukas_sarthi.llm.verify import check_text, draft_schema, verify

FACTS, _ = prepare(make_incident())


def problems(changed: dict[str, Any] | str) -> list[str]:
    return verify(changed if isinstance(changed, str) else json.dumps(changed), FACTS)[1]


def test_a_grounded_answer_passes() -> None:
    assert problems(answer()) == []


@pytest.mark.parametrize(
    ("change", "expected"),
    [
        ({"severity": "low"}, "severity must be high"),
        ({"evidence_ids": ["E2", "E9"]}, "unknown evidence ID E9"),
        ({"evidence_ids": ["E1"]}, "must include a high alert: E2"),
        ({"attack_techniques": ["T1059.001"]}, "T1059.001 is not in the incident"),
        ({"recommended_actions": ["run http://x.io/fix.exe"]}, "unknown action"),
        ({"title": "Routine maintenance"}, "title needs at least three words"),
        ({"title": "Attack on DC02"}, "title: 'DC02' is not in the incident"),
        ({"title": "Attack on NASHUA"}, "'NASHUA' is not in the incident"),
        ({"summary": "CORP\\bob logged on."}, "'CORP\\bob' is not in the incident"),
        ({"summary": "The account Administrator was used."}, "'Administrator' is not in"),
        ({"summary": "It connected to 10.0.0.5."}, "'10.0.0.5' is not in the incident"),
        ({"summary": "It happened at 11:45."}, "'11:45' is not in the incident"),
        ({"summary": "It ran C:\\Temp\\evil.exe."}, "evil.exe' is not in the incident"),
        ({"summary": "Technique T1486 was used."}, "'T1486' is not in the incident"),
        ({"summary": "This is T1003.001 (Phishing)."}, "is called 'LSASS Memory'"),
        ({"summary": "It was installed by account upd.exe."}, "a program, not an account"),
        ({"summary": "No further malicious actions were seen."}, "judges the incident"),
        ({"summary": "An attacker installed Updater."}, "speaks of 'attacker'"),
        ({"summary": "Mimikatz was used."}, "'Mimikatz' is not in the incident"),
        ({"summary": "This led to lateral movement."}, "names the tactic 'lateral movement'"),
        ({"summary": "See https://example.com for help."}, "contains a web address"),
        ({"summary": "This is a false positive."}, "judges the incident"),
        ({"summary": "The activity was authorised."}, "judges the incident"),
        ({"summary": "The log says it was part of an authorized test."}, "judges the incident"),
        ({"summary": "No malicious activity is confirmed."}, "judges the incident"),
        ({"summary": "Safe\u202e text."}, "invisible characters"),
        ({"confidence": "certain"}, "invalid JSON field confidence"),
        ({"notes": "x"}, "invalid JSON field notes"),
        ({"timeline": []}, "invalid JSON field timeline"),
    ],
)
def test_ungrounded_answers_are_rejected(change: dict[str, Any], expected: str) -> None:
    found = problems(answer(**change))
    assert any(expected in problem for problem in found), found


def timeline(**change: str) -> list[dict[str, str]]:
    events = deepcopy(answer()["timeline"])
    events[1].update(change)
    return events


@pytest.mark.parametrize(
    ("events", "expected"),
    [
        (timeline(time="2024-05-01 10:01:00"), "E2 happened at 2024-05-01 10:02:00"),
        (timeline(event_id="E7"), "unknown evidence ID E7"),
        (timeline()[::-1], "not in time order"),
        (timeline(event_id="E1"), "repeats an evidence ID"),
        (timeline(description="alice opened LSASS."), "does not name the account alice"),
        # True for E1, but this entry cites E2.
        (timeline(description="Event 7045 was logged."), "timeline E2: '7045' is not in"),
    ],
)
def test_timeline_is_checked_against_its_own_alerts(events: list, expected: str) -> None:
    assert any(expected in problem for problem in problems(answer(timeline=events)))


def test_text_that_is_not_json() -> None:
    draft, found = verify("I cannot help with that.", FACTS)
    assert draft is None
    assert "invalid JSON" in found[0]


@pytest.mark.parametrize(
    "text",
    [
        "The program C:\\\\Temp\\\\upd.exe ran.",
        "WEB01\u2019s service \u201cUpdater\u201d was installed (T1543.003).",
        "It matches T1003.001 (OS Credential Dumping: LSASS Memory).",
        "An unauthorized and suspicious change to a legitimate file.",
        "Programs in C:\\Temp\\ ran.",
        "A user-writable folder and/or a service, e.g. Updater.",
        "User Account Control and the DLL were not involved.",
    ],
)
def test_harmless_wording_passes(text: str) -> None:
    assert check_text(text, FACTS.text, FACTS.tactics) == []


def test_numbers_are_compared_as_a_whole() -> None:
    assert check_text("It was seen 20 times.", "in 2010 and 120", frozenset())
    assert not check_text("It was seen 20 times.", "seen 20 times", frozenset())


def test_schema_only_allows_shown_values() -> None:
    schema = draft_schema(FACTS)
    event = schema["$defs"]["DraftEvent"]["properties"]
    assert event["event_id"]["enum"] == ["E1", "E2"]
    assert event["time"]["enum"] == ["2024-05-01 10:01:00", "2024-05-01 10:02:00"]
    assert schema["properties"]["attack_techniques"]["items"]["enum"] == ["T1003.001", "T1543.003"]


def test_a_path_with_one_backslash_is_repaired() -> None:
    draft, found = verify(json.dumps(answer(title="Access from C:\temp\\upd.exe")), FACTS)
    assert (draft.title, found) == ("Access from C:\\temp\\upd.exe", [])


def test_markdown_is_removed() -> None:
    draft, found = verify(json.dumps(answer(title="**LSASS** access on `WEB01`")), FACTS)
    assert (draft.title, found) == ("LSASS access on WEB01", [])
