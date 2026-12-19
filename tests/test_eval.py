"""Metrics against values worked out by hand, and the evaluation on a small made-up dataset."""

import json
import math
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from chaukas_sarthi.eval import run_eval
from chaukas_sarthi.eval.dataset import load_examples
from chaukas_sarthi.eval.labels import Verdict
from chaukas_sarthi.eval.metrics import (
    Confusion,
    average_precision,
    bootstrap_interval,
    confusion,
    precision_at,
    threshold_for_recall,
)
from chaukas_sarthi.schema import Alert, Event

LABELS = [True, False, True, False]
SCORES = [0.9, 0.8, 0.7, 0.1]


def test_average_precision() -> None:
    assert average_precision(LABELS, SCORES) == pytest.approx((1 + 2 / 3) / 2)
    assert average_precision([True, True], [1, 2]) == 1
    assert math.isnan(average_precision([False], [1]))


def test_equal_scores_do_not_depend_on_order() -> None:
    # With one score for all, the area is the share of positives.
    assert average_precision([True, False, False, False], [1] * 4) == 0.25
    assert average_precision([False, False, False, True], [1] * 4) == 0.25
    assert precision_at([True, False, False, False], [1] * 4, 2) == 0.25


def test_precision_at() -> None:
    assert precision_at(LABELS, SCORES, 1) == 1
    assert precision_at(LABELS, SCORES, 2) == 0.5
    assert precision_at(LABELS, SCORES, 100) == 0.5
    # One sure hit, then one of two equal scores.
    assert precision_at([True, True, False], [3, 2, 2], 2) == 0.75


def test_confusion() -> None:
    counts = confusion(LABELS, SCORES, 0.7)
    assert counts == Confusion(tp=2, fp=1, fn=0, tn=1)
    assert (counts.precision, counts.recall, counts.f1) == (2 / 3, 1, 0.8)
    assert (counts.false_positive_rate, counts.volume_reduction) == (0.5, 0.25)
    assert math.isnan(confusion([], [], 0).recall)


@pytest.mark.parametrize(("recall", "threshold"), [(0.1, 10), (0.9, 2), (0.91, 1), (1, 1)])
def test_threshold_for_recall(recall: float, threshold: float) -> None:
    scores = [float(i) for i in range(1, 11)]
    assert threshold_for_recall([True] * 10, scores, recall) == threshold


def test_threshold_needs_positives() -> None:
    with pytest.raises(ValueError, match="no positives"):
        threshold_for_recall([False], [1], 0.9)


def test_bootstrap_draws_whole_groups() -> None:
    groups = ["a", "a", "b"]
    seen = set()

    def size(drawn: list[int]) -> float:
        assert drawn.count(0) == drawn.count(1)
        seen.add(len(drawn))
        return len(drawn)

    assert bootstrap_interval(groups, size) == (2, 4)
    assert seen == {2, 3, 4}
    assert all(map(math.isnan, bootstrap_interval(groups, lambda drawn: math.nan)))


LOGS = [
    # file, label, techniques, split, severity, technique, alerts
    ("dev/attack", "attack", "T1047", "dev", "high", "T1047", 3),
    ("dev/benign", "benign", "", "dev", "low", "T1105", 4),
    ("test/attack", "attack", "T1047", "test", "high", "T1047", 2),
    ("test/other", "attack", "T1003.001", "test", "medium", "T1105", 1),
    ("test/cleared", "attack", "T1047", "test", "high", "T1070.001", 1),
    ("test/benign", "benign", "", "test", "low", "T1105", 5),
]


@pytest.fixture
def processed(tmp_path: Path) -> Path:
    labels = ["file,source,group,label,techniques,label_basis,split"]
    alerts, events, processes = [], [], []
    for file, label, techniques, split, severity, technique, count in LOGS:
        labels.append(f"{file},src,{file},{label},{techniques},x,{split}")
        processes.append({"file": file, "started": [["p.exe", f"{split}.exe"]]})
        for i in range(count):
            time = datetime(2024, 1, 1, tzinfo=UTC) + timedelta(days=i)
            ref = f"{file}#{i}"
            alerts.append(
                Alert(
                    alert_id=ref,
                    rule_id=technique,
                    rule_title="t",
                    severity=severity,
                    techniques=(technique,),
                    tactics=("execution",),
                    timestamp=time,
                    host="H",
                    evidence=(ref,),
                )
            )
            events.append(
                Event(
                    raw_ref=ref,
                    timestamp=time,
                    timestamp_source="recorded",
                    host="H",
                    event_id=1,
                    process_image=f"C:\\{split}.exe",
                )
            )
    for name, lines in {
        "labels.csv": labels,
        "alerts.jsonl": [a.model_dump_json() for a in alerts],
        "evidence.jsonl": [e.model_dump_json(exclude_none=True) for e in events],
        "processes.jsonl": [json.dumps(p) for p in processes],
    }.items():
        (tmp_path / name).write_text("\n".join(lines) + "\n", encoding="utf-8")
    return tmp_path


def test_examples_are_judged_and_rarity_comes_from_dev_only(processed: Path) -> None:
    examples = load_examples(processed)
    assert len(examples) == 16
    verdicts = {e.group: e.verdict for e in examples}
    assert verdicts["test/attack"] is Verdict.TRUE_POSITIVE
    assert verdicts["test/other"] is verdicts["test/benign"] is Verdict.FALSE_POSITIVE
    assert verdicts["test/cleared"] is Verdict.NOT_JUDGED
    shares = {e.group: e.features.program_share for e in examples}
    # "test.exe" was started in test logs only, so it must look new.
    assert shares["test/attack"] == 0
    # The other one of two dev groups started the program.
    assert shares["dev/attack"] == 1


def test_report(processed: Path) -> None:
    report = run_eval.build_report(load_examples(processed), final=True)
    main = report["views"]["main"]
    assert (main["alerts"], main["true_positives"]) == (8, 2)
    severity = main["rankings"]["Severity"]
    assert severity["confusion"] == {"tp": 2, "fp": 0, "fn": 0, "tn": 6}
    assert (severity["pr_auc"], severity["volume_reduction"]) == (1, 0.75)
    assert (severity["attack_groups"], severity["attack_groups_kept"]) == (1, 1)
    assert main["rankings"]["No ranking"]["pr_auc"] == 0.25
    assert [p["dev_recall"] for p in severity["operating_points"]] == [0.8, 0.9, 0.95]
    views = {name: view["alerts"] for name, view in report["views"].items()}
    assert views == {
        "main": 8,
        "benign_only": 7,
        "attack_only": 3,
        "without_low_rules": 3,
        "log_cleared_counted": 9,
    }
    assert "test" in run_eval.render(report)


def test_development_report_never_touches_the_test_split(processed: Path) -> None:
    examples = load_examples(processed)
    dev = [e for e in examples if e.split == "dev"]
    report = run_eval.build_report(examples, final=False)
    assert report == run_eval.build_report(dev, final=False)
    assert report["measured_on"] == "dev"


def test_command_writes_the_same_reports_every_time(
    processed: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    reports = tmp_path / "reports"
    monkeypatch.setattr(run_eval, "PROCESSED", processed)
    monkeypatch.setattr(run_eval, "REPORTS", reports)
    monkeypatch.setattr(run_eval, "load_model", lambda path: None)
    monkeypatch.setattr(sys, "argv", ["run_eval", "--dev"])
    assert run_eval.main() == 0
    assert not reports.exists()
    monkeypatch.setattr(sys, "argv", ["run_eval"])
    assert run_eval.main() == 0
    first = {path.name: path.read_bytes() for path in reports.iterdir()}
    assert first.keys() == {"metrics.json", "evaluation.md"}
    assert run_eval.main() == 0
    assert {path.name: path.read_bytes() for path in reports.iterdir()} == first
    (processed / "alerts.jsonl").unlink()
    assert run_eval.main() == 1


def test_readme_shows_the_committed_results() -> None:
    root = run_eval.ROOT
    report = json.loads((root / "reports" / "metrics.json").read_text(encoding="utf-8"))
    main = report["views"]["main"]
    readme = " ".join((root / "README.md").read_text(encoding="utf-8").split())
    assert f"{main['alerts']} alerts, of which {main['true_positives']} are true" in readme
    for name, result in main["rankings"].items():
        row = f"| {name} | {result['pr_auc']:.2f} | {result['recall']:.0%} |"
        assert f"{row} {result['volume_reduction']:.0%} |" in readme
    rendered = (root / "reports" / "evaluation.md").read_text(encoding="utf-8")
    assert rendered == run_eval.render(report)
