"""Grouping alerts into incidents, and measuring incidents against an attack plan."""

import json
import re
from datetime import UTC, datetime, timedelta

import pytest

from chaukas_sarthi.correlate.incidents import MAX_VALUE, ScoredAlert, correlate, describe
from chaukas_sarthi.eval import run_incidents
from chaukas_sarthi.eval.dataset import Example
from chaukas_sarthi.eval.labels import Verdict
from chaukas_sarthi.schema import Alert, Event, Incident, Severity

START = datetime(2024, 1, 1, tzinfo=UTC)


def scored(
    name: str, minute: float, score: float = 0.5, *, host: str = "H1", user: str | None = "a",
    severity: Severity = Severity.LOW, technique: str = "T1047", tactic: str = "execution",
) -> ScoredAlert:  # fmt: skip
    time = START + timedelta(minutes=minute)
    alert = Alert(
        alert_id=name, rule_id="r", rule_title=f"rule {name}", severity=severity,
        techniques=(technique,), tactics=(tactic,), timestamp=time, host=host, user=user,
        evidence=(f"log#{name}",),
    )  # fmt: skip
    event = Event(
        raw_ref=f"log#{name}", timestamp=time, timestamp_source="recorded", host=host, event_id=1,
        process_image="C:\\a.exe",
    )  # fmt: skip
    return ScoredAlert(alert, event, score)


def names(alerts: list[ScoredAlert]) -> list[list[str]]:
    return [[entry.alert_id for entry in i.timeline] for i in correlate(alerts)]


def test_a_gap_of_more_than_an_hour_starts_a_new_incident() -> None:
    alerts = [scored("a", 0, 0.9), scored("b", 60), scored("c", 120), scored("d", 180.1)]
    assert names(alerts) == [["a", "b", "c"], ["d"]]
    assert names(alerts[::-1]) == [["a", "b", "c"], ["d"]]
    assert correlate([]) == []


def test_hosts_are_separate_and_users_are_not() -> None:
    alerts = [scored("a", 0, 0.9), scored("b", 1, host="H2"), scored("c", 2, host="h1", user="b")]
    first, second = correlate(alerts)
    assert (first.host, first.users) == ("H1", ("a", "b"))
    assert [entry.alert_id for entry in first.timeline] == ["a", "c"]
    assert second.host == "H2"


def test_incident_summarises_its_alerts() -> None:
    incident = correlate(
        [
            scored("late", 5, 0.2, technique="T1490", tactic="impact"),
            scored("early", 0, 0.7, severity=Severity.HIGH),
            scored("middle", 3, 0.4, user=None, technique="T1003", tactic="credential-access"),
        ]
    )[0]
    assert [entry.alert_id for entry in incident.timeline] == ["early", "middle", "late"]
    assert (incident.score, incident.severity) == (0.7, Severity.HIGH)
    assert incident.tactics == ("execution", "credential-access", "impact")
    assert incident.techniques == ("T1003", "T1047", "T1490")
    assert (incident.start, incident.end) == (START, START + timedelta(minutes=5))
    assert incident.timeline[0].description == "event 1; program: C:\\a.exe"
    assert incident.timeline[0].evidence == ("log#early",)


def test_most_urgent_incident_comes_first_and_ids_are_stable() -> None:
    alerts = [scored("a", 0, 0.2), scored("b", 0, 0.8, host="H2"), scored("c", 0, 0.5, host="H3")]
    incidents = correlate(alerts)
    assert [i.score for i in incidents] == [0.8, 0.5, 0.2]
    assert incidents == correlate(alerts[::-1])
    assert len({i.incident_id for i in incidents}) == 3


def test_description_shortens_long_values() -> None:
    event = scored("a", 0).event.model_copy(update={"script_block": "x \n" * 500})
    text = describe(event)
    assert "\n" not in text
    assert text.endswith("...")
    assert len(text) < MAX_VALUE + 60


def example(item: ScoredAlert, group: str, verdict: Verdict, split: str = "test") -> Example:
    return Example(
        alert=item.alert, event=item.event, features=None, verdict=verdict, label="attack",
        source="s", group=group, split=split,
    )  # fmt: skip


TRUE, FALSE, UNKNOWN = Verdict.TRUE_POSITIVE, Verdict.FALSE_POSITIVE, Verdict.NOT_JUDGED


def test_incidents_are_judged_and_measured() -> None:
    data = [
        (scored("a", 0, 0.9), "g1", TRUE),
        (scored("b", 1, 0.2), "g1", FALSE),
        (scored("c", 0, 0.8), "g2", FALSE),
        (scored("d", 0, 0.1), "g3", TRUE),
        (scored("e", 0, 0.7), "g4", UNKNOWN),
    ]
    examples = [example(*row) for row in data]
    scores = {item.alert.alert_id: item.score for item, *_ in data}
    cases = run_incidents.build_cases(examples, scores)
    assert [case.verdict for case in cases] == [TRUE, FALSE, TRUE, UNKNOWN]
    report = run_incidents.measure(cases, {"Model": scores}, {"Model": 0.5})
    assert (report["alerts"], report["incidents"], report["attack_incidents"]) == (4, 3, 2)
    model = report["rankings"]["Model"]
    assert model["confusion"] == {"tp": 1, "fp": 1, "fn": 1, "tn": 0}
    assert (model["shown"], model["precision"], model["recall"]) == (2, 0.5, 0.5)
    assert model["pr_auc"] == pytest.approx((1 + 2 / 3) / 2, abs=1e-6)


def test_campaign_is_compared_with_the_plan() -> None:
    data = [
        scored("a", 0, 0.9, host="PC1.lab.local"),
        # The right technique on the wrong host matches nothing.
        scored("b", 0, 0.1, host="PC2.lab.local"),
    ]
    examples = [example(item, "g", TRUE) for item in data]
    cases = run_incidents.build_cases(examples, {i.alert.alert_id: i.score for i in data})
    steps = [
        {"step": "1", "hosts": "PC1;PC3", "techniques": "T1047;T1005", "summary": "x"},
        {"step": "2", "hosts": "PC1", "techniques": "T1005", "summary": "y"},
    ]
    result = run_incidents.measure_campaign(
        cases, steps, 0.5, {"T1047"}, {"PC1", "PC4"}, [0.05, 0.5, 0.9]
    )
    hosts = {
        name: (h["attacked"], h["alerts_matching_a_step"], h["incidents"], h["incidents_shown"])
        for name, h in result["hosts"].items()
    }
    assert hosts == {
        "PC1": (True, 1, 1, 1),
        "PC2": (False, 0, 1, 0),
        "PC3": (True, 0, 0, 0),
        "PC4": (False, 0, 0, 0),
    }
    assert [h["false_positives_below"] for h in result["hosts"].values()] == [2, 1, None, None]
    assert [s["matching_alerts"] for s in result["steps"]] == [["rule a"], []]
    assert [s["covered_by_a_rule"] for s in result["steps"]] == [True, False]


def test_campaign_steps_are_well_formed() -> None:
    steps = run_incidents.load_steps()
    assert {group: len(rows) for group, rows in steps.items()} == {
        "otrf:apt29-day1": 25,
        "otrf:apt29-day2": 24,
    }
    for rows in steps.values():
        for row in rows:
            assert all(re.fullmatch(r"T\d{4}(\.\d{3})?", t) for t in row["techniques"].split(";"))
            assert set(row["hosts"].split(";")) <= {"SCRANTON", "NASHUA", "UTICA", "NEWYORK"}


def test_committed_reports_agree() -> None:
    reports = run_incidents.REPORTS
    report = json.loads((reports / "incidents.json").read_text(encoding="utf-8"))
    rendered = (reports / "incidents.md").read_text(encoding="utf-8")
    assert rendered == run_incidents.render(report)
    timelines = json.loads((reports / "campaign_timelines.json").read_text(encoding="utf-8"))
    assert timelines.keys() == report["campaigns"].keys()
    for group, incidents in timelines.items():
        hosts = report["campaigns"][group]["hosts"].values()
        assert len(incidents) == sum(host["incidents"] for host in hosts)
        for item in incidents:
            incident = Incident.model_validate(item)
            times = [entry.time for entry in incident.timeline]
            assert times == sorted(times)
            assert (incident.start, incident.end) == (times[0], times[-1])
            assert incident.score == max(entry.score for entry in incident.timeline)


def test_readme_shows_the_committed_incident_results() -> None:
    report = json.loads((run_incidents.REPORTS / "incidents.json").read_text(encoding="utf-8"))
    readme = " ".join((run_incidents.ROOT / "README.md").read_text(encoding="utf-8").split())
    for group, campaign in report["campaigns"].items():
        for name, host in campaign["hosts"].items():
            if host["attacked"]:
                shown = "shown" if host["incidents_shown"] else "**hidden**"
                cells = f"| {group[-1]} | {name} | {host['alerts']} | {host['incidents']} |"
                assert f"{cells} {host['highest_score']:.2f} | {shown} |" in readme
        seen = sum(bool(step["matching_alerts"]) for step in campaign["steps"])
        assert f"{seen} of {len(campaign['steps'])} steps on day {group[-1]}" in readme
    below = [
        host["false_positives_below"]
        for campaign in report["campaigns"].values()
        for host in campaign["hosts"].values()
        if host["attacked"]
    ]
    total = campaign["false_positives"]
    assert f"between {min(below)} and {max(below)} of the {total} false" in readme
