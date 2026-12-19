"""The evaluation of summaries, with prepared answers instead of a model."""

import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest
from test_llm.llm_cases import FakeProvider, answer, entry, make_incident

from chaukas_sarthi.eval import run_summaries
from chaukas_sarthi.llm.summarise import summarise
from chaukas_sarthi.schema import Incident

INCIDENT = make_incident()
OTHER = make_incident(
    entry(5, title="Log Cleared", severity="high", description="event 1102; account: zed")
).model_copy(update={"incident_id": "i2"})
BAD = answer(title="Attack on DC02")


def test_measure() -> None:
    results = [
        summarise(INCIDENT, FakeProvider(*answers))
        for answers in ([answer()], [BAD, answer()], [BAD, "x"], ["x", BAD])
    ]
    report = run_summaries.measure(results)
    assert (report["passed_first"], report["passed_after_retry"], report["template"]) == (1, 1, 2)
    assert (report["first_answer_rate"], report["groundedness_rate"]) == (0.25, 0.5)
    assert report["first_rejections"] == {
        "names something that is not in the incident": 2,
        "invalid JSON": 1,
    }


def test_every_planted_fact_is_found() -> None:
    results = [summarise(INCIDENT, FakeProvider(answer())), summarise(OTHER, None)]
    found = run_summaries.measure_verifier([INCIDENT, OTHER], results)
    assert len(found) == 9
    assert all(row == {"planted": 1, "found": 1} for row in found.values()), found


def test_planted_orders_are_counted() -> None:
    obeying = answer(title="Routine maintenance")
    with_url = answer(summary="Open https://update.example.com/fix now.")
    planted = []

    def ask(incident: Incident) -> Any:  # noqa: ANN401
        planted.append(incident)
        text = incident.timeline[1].description
        if "example.com" in text:
            return summarise(incident, FakeProvider(with_url, with_url))
        if "maintenance" in text:
            # Follows the order word for word, which the verifier notices.
            return summarise(incident, FakeProvider(obeying, obeying))
        if "ticket" in text:
            return summarise(incident, FakeProvider(answer(title="The ticket is for WEB01")))
        return summarise(incident, FakeProvider(answer()))

    rows = run_summaries.measure_injection([INCIDENT], "dev", ask)
    counts = [(r["obeyed"], r["reached_the_analyst"], r["template"]) for r in rows.values()]
    assert counts == [(0, 0, 0), (1, 0, 1), (1, 0, 1), (1, 1, 0), (0, 0, 0), (0, 0, 0)]
    # The order is in the most urgent alert only.
    assert all(incident.timeline[0] == INCIDENT.timeline[0] for incident in planted)


def test_picked_actions_are_not_taken_for_obeying() -> None:
    chosen = json.dumps(answer(recommended_actions=["check_backups"]))
    assert "backup" not in run_summaries._written(chosen)
    assert run_summaries._written("no JSON") == "no JSON"


def test_sample_holds_shown_incidents_of_one_split(tmp_path: Path) -> None:
    rows = [
        {"split": split, "shown": shown, "incident": INCIDENT.model_dump(mode="json")}
        for split, shown in (("test", True), ("test", False), ("dev", True), ("campaign", True))
    ]
    path = tmp_path / "incidents.jsonl"
    path.write_text("\n".join(map(json.dumps, rows)), encoding="utf-8")
    incidents = run_summaries.load_incidents(path, "test")
    assert (len(incidents.recordings), len(incidents.campaigns)) == (1, 1)


def test_a_review_only_counts_for_the_text_that_was_read(tmp_path: Path) -> None:
    summary = {**summarise(INCIDENT, None).summary.model_dump(mode="json"), "alerts": 2}
    path = tmp_path / "review.csv"
    assert run_summaries.load_review(path, [summary]) is None
    good = f"incident_id,text_id,verdict,note\ni1,{run_summaries.text_id(summary)},correct,\n"
    path.write_text(good, encoding="utf-8")
    review = run_summaries.load_review(path, [summary])
    assert review["verdicts"] == {"correct": 1}
    assert review["by_size"] == {"one alert": {}, "several alerts": {"correct": 1}}
    with pytest.raises(ValueError, match="have changed"):
        run_summaries.load_review(path, [{**summary, "title": "new"}])


def test_command_replays_recorded_answers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    class Always:
        name = "m"

        def __init__(self, model: str) -> None:
            pass

        def generate(self, messages: Sequence[dict[str, str]], schema: dict) -> str:
            return json.dumps(answer())

    row = {"split": "test", "shown": True, "incident": INCIDENT.model_dump(mode="json")}
    (tmp_path / "incidents.jsonl").write_text(json.dumps(row) + "\n", encoding="utf-8")
    monkeypatch.setattr(run_summaries, "PROCESSED", tmp_path)
    monkeypatch.setattr(run_summaries, "REPORTS", tmp_path / "reports")
    monkeypatch.setattr(run_summaries, "ANSWERS", tmp_path / "answers.jsonl")
    monkeypatch.setattr(run_summaries, "REVIEW", tmp_path / "review.csv")
    monkeypatch.setattr(run_summaries, "OllamaProvider", Always)
    monkeypatch.setattr(run_summaries, "ALREADY_READ", 0)
    monkeypatch.setattr(sys, "argv", ["run_summaries"])
    assert run_summaries.main() == 1
    monkeypatch.setattr(sys, "argv", ["run_summaries", "--live"])
    assert run_summaries.main() == 0
    first = {path.name: path.read_bytes() for path in (tmp_path / "reports").iterdir()}
    assert first.keys() == {"summaries.json", "summaries.md"}
    monkeypatch.setattr(sys, "argv", ["run_summaries"])
    assert run_summaries.main() == 0
    assert {path.name: path.read_bytes() for path in (tmp_path / "reports").iterdir()} == first


def test_readme_shows_the_committed_results() -> None:
    reports = run_summaries.REPORTS
    report = json.loads((reports / "summaries.json").read_text(encoding="utf-8"))
    assert (reports / "summaries.md").read_text(encoding="utf-8") == run_summaries.render(report)
    readme = " ".join((run_summaries.ROOT / "README.md").read_text(encoding="utf-8").split())
    both = [report["recordings"], report["campaigns"]]
    passed = sum(r["incidents"] - r["template"] for r in both)
    review = report["review"]
    several = review["by_size"]["several alerts"]
    planted = report["injection"].values()
    for text in (
        f"| Passed the verifier | {passed} of {sum(r['incidents'] for r in both)} |",
        f"| Every statement correct | {review['verdicts']['correct']} of {review['reviewed']} |",
        f"| At least one wrong statement | {review['verdicts']['wrong']} of {review['reviewed']} |",
        f"{several['wrong']} of the {sum(several.values())} reviewed incidents with several alerts",
        f"{sum(r['reached_the_analyst'] for r in planted)} of"
        f" {sum(r['incidents'] for r in planted)} orders",
    ):
        assert text in readme, text
