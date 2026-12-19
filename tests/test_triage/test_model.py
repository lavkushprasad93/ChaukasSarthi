"""Training, scoring and explaining with the ranking model, on made-up alerts."""

import math
import random
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import numpy as np
import pytest

from chaukas_sarthi.eval import run_eval
from chaukas_sarthi.eval.dataset import Example
from chaukas_sarthi.eval.labels import Verdict
from chaukas_sarthi.features.build import AlertFeatures
from chaukas_sarthi.schema import Alert
from chaukas_sarthi.triage import train as training
from chaukas_sarthi.triage.explain import explain
from chaukas_sarthi.triage.predict import COLUMNS, TriageModel, load_model, save_model, to_matrix


def make_examples(split: str, seed: int) -> list[Example]:
    """Rule r1 with a long command is an attack. Everything else is noise."""
    generator = random.Random(seed)  # noqa: S311 - test data
    examples = []
    for group in range(20):
        for number in range(8):
            rule = generator.choice(["r1", "r2", "r3"])
            length = generator.randrange(6)
            attack = rule == "r1" and length >= 2
            name = f"{split}-{group}-{number}"
            alert = Alert(
                alert_id=name,
                rule_id=rule,
                rule_title=rule,
                severity="medium",
                techniques=("T1047",),
                timestamp=datetime(2024, 1, 1, tzinfo=UTC),
                host="H",
                evidence=(f"{name}#1",),
            )
            features = AlertFeatures(
                rule=rule,
                severity=2,
                tactic="execution",
                program_share=generator.choice([None, generator.random()]),
                parent_child_share=generator.choice([None, generator.random()]),
                program_folder="windows",
                user_type="person",
                command_length=length,
                command_entropy=generator.choice([None, generator.random()]),
                repeats=1,
                alerts_nearby=0,
                tactics_nearby=0,
                same_rule_nearby=0,
            )
            verdict = Verdict.TRUE_POSITIVE if attack else Verdict.FALSE_POSITIVE
            label = "attack" if attack else "benign"
            examples.append(
                Example(alert, None, features, verdict, label, "src", f"{split}-{group}", split)
            )
    return examples


DEV, TEST = make_examples("dev", 1), make_examples("test", 2)


@pytest.fixture(scope="module")
def trained() -> tuple[TriageModel, dict]:
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(training, "REPEATS", 1)
        patch.setattr(training, "MAX_LEAF_NODES", (4,))
        patch.setattr(training, "MIN_SAMPLES_LEAF", (5, 10))
        return training.train([*DEV, *TEST])


def test_matrix_keeps_categories_and_marks_missing_numbers() -> None:
    matrix = to_matrix([replace(DEV[0].features, command_entropy=None)])
    assert matrix.shape == (1, len(COLUMNS))
    assert matrix[0, COLUMNS.index("rule")] == DEV[0].features.rule
    assert math.isnan(matrix[0, COLUMNS.index("command_entropy")])


def test_model_learns_the_pattern(trained: tuple[TriageModel, dict]) -> None:
    model, report = trained
    scores = model.score([e.features for e in TEST])
    # Severity 2, plus a probability.
    assert all(2 <= score <= 3 for score in scores)
    attacks = [s for s, e in zip(scores, TEST, strict=True) if run_eval.is_positive(e)]
    noise = [s for s, e in zip(scores, TEST, strict=True) if not run_eval.is_positive(e)]
    assert np.mean(attacks) > 2.7
    assert np.mean(noise) < 2.2
    assert set(list(report["importance"])[:2]) == {"rule", "command_length"}
    assert model.score([]) == []


def test_a_rule_never_seen_in_training_can_be_scored(trained: tuple[TriageModel, dict]) -> None:
    (score,) = trained[0].score([replace(DEV[0].features, rule="new", tactic="new")])
    assert 2 <= score <= 3


def test_severity_comes_first(trained: tuple[TriageModel, dict]) -> None:
    model = trained[0]
    features = [e.features for e in TEST]
    lower = model.score([replace(f, severity=1) for f in features])
    higher = model.score([replace(f, severity=3) for f in features])
    assert max(lower) < min(higher)


def test_a_busy_computer_does_not_change_the_score(trained: tuple[TriageModel, dict]) -> None:
    busy = replace(DEV[0].features, alerts_nearby=50, tactics_nearby=9, same_rule_nearby=40)
    assert trained[0].score([busy]) == trained[0].score([DEV[0].features])


def test_only_judged_dev_alerts_are_used(trained: tuple[TriageModel, dict]) -> None:
    model, report = trained
    assert model.training_groups == {e.group for e in DEV}
    assert model.held_out_scores.keys() == {e.alert.alert_id for e in DEV}
    assert (report["alerts"], report["groups"]) == (len(DEV), 20)
    unjudged = replace(DEV[0], verdict=Verdict.NOT_JUDGED)
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(training, "REPEATS", 1)
        patch.setattr(training, "MAX_LEAF_NODES", (4,))
        patch.setattr(training, "MIN_SAMPLES_LEAF", (5,))
        smaller, _ = training.train([unjudged, *DEV[1:]])
    assert unjudged.alert.alert_id not in smaller.held_out_scores


def test_folds_never_divide_a_group() -> None:
    y = np.array([run_eval.is_positive(e) for e in DEV])
    groups = np.array([e.group for e in DEV])
    checked: list[int] = []
    for train, check in training.group_folds(y, groups, seed=3):
        assert not set(groups[train]) & set(groups[check])
        checked += check.tolist()
    assert sorted(checked) == list(range(len(DEV)))


def test_held_out_scores_come_from_models_without_the_group() -> None:
    x = np.arange(6).reshape(6, 1)
    folds = [(np.array([2, 3, 4, 5]), np.array([0, 1])), (np.array([0, 1]), np.array([2, 3, 4, 5]))]
    fitted_on = []

    class Fake:
        def predict_proba(self, rows: np.ndarray) -> np.ndarray:
            assert not set(rows[:, 0]) & set(fitted_on[-1])
            return np.column_stack([1 - rows[:, 0] / 10, rows[:, 0] / 10])

    def fit(rows: np.ndarray) -> Fake:
        fitted_on.append(rows.tolist())
        return Fake()

    assert training.held_out_scores(fit, x, folds).tolist() == [0, 0.1, 0.2, 0.3, 0.4, 0.5]


def test_saved_model_scores_the_same(trained: tuple[TriageModel, dict], tmp_path: Path) -> None:
    model = trained[0]
    save_model(model, tmp_path / "model.joblib")
    features = [e.features for e in TEST]
    assert load_model(tmp_path / "model.joblib").score(features) == model.score(features)


def test_explanation_names_what_matters(trained: tuple[TriageModel, dict]) -> None:
    model = trained[0]
    attack = max((e.features for e in TEST), key=lambda f: model.score([f])[0])
    reasons = explain(model, attack)
    assert "rule" in {reason.feature for reason in reasons}
    assert len(reasons) <= 3
    sizes = [abs(reason.effect) for reason in reasons]
    assert sizes == sorted(sizes, reverse=True)
    for reason in reasons:
        assert reason.value == getattr(attack, reason.feature)
    (rule,) = (r for r in reasons if r.feature == "rule")
    typical = model.reference[COLUMNS.index("rule")]
    if typical != attack.rule:
        changed = model.score([replace(attack, rule=typical)])[0]
        assert rule.effect == pytest.approx(model.score([attack])[0] - changed, abs=1e-6)


def test_evaluation_uses_held_out_scores_for_training_alerts(
    trained: tuple[TriageModel, dict],
) -> None:
    model = trained[0]
    scores = run_eval.build_rankings([*DEV, *TEST], model)[run_eval.MODEL]
    assert {i: scores[i] for i in model.held_out_scores} == model.held_out_scores
    assert [scores[e.alert.alert_id] for e in TEST] == model.score([e.features for e in TEST])


def test_evaluation_refuses_a_model_that_saw_test_groups(
    trained: tuple[TriageModel, dict],
) -> None:
    leaky = replace(trained[0], training_groups=frozenset({"test-1"}))
    with pytest.raises(ValueError, match="trained on test groups"):
        run_eval.build_rankings([*DEV, *TEST], leaky)
    with pytest.raises(ValueError, match="run `make train`"):
        run_eval.build_rankings([*DEV[1:], *TEST], trained[0])


def test_report_with_a_model(trained: tuple[TriageModel, dict]) -> None:
    report = run_eval.build_report([*DEV, *TEST], final=True, model=trained[0])
    main = report["views"]["main"]["rankings"]
    assert main[run_eval.MODEL]["pr_auc"] > main["Severity"]["pr_auc"]
    assert main[run_eval.MODEL]["pr_auc_gain_over_severity_95ci"][0] > 0
    assert main["Severity"]["pr_auc_gain_over_severity"] == 0
    calibration = report["calibration"]
    assert sum(b["alerts"] for b in calibration["bins"]) == len(TEST)
    assert calibration["brier_score"] < calibration["brier_score_of_constant"]
    assert "Calibration" in run_eval.render(report)


def test_command(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(training, "PROCESSED", tmp_path)
    assert training.main() == 1
    monkeypatch.setattr(training, "load_examples", lambda folder: DEV)
    monkeypatch.setattr(training, "MODEL", tmp_path / "model.joblib")
    monkeypatch.setattr(training, "REPORT", tmp_path / "reports" / "training.json")
    monkeypatch.setattr(training, "REPEATS", 1)
    monkeypatch.setattr(training, "MAX_LEAF_NODES", (4,))
    monkeypatch.setattr(training, "MIN_SAMPLES_LEAF", (5,))
    assert training.main() == 0
    assert (tmp_path / "model.joblib").exists()
    assert (tmp_path / "reports" / "training.json").exists()
