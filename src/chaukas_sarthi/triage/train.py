"""Train the ranking model on the development split. Run it with `make train`.

Groups of logs are never divided between training and checking. The test split is not read.
"""

import json
import sys
from collections import Counter
from collections.abc import Callable, Sequence
from itertools import product
from pathlib import Path
from typing import Any

import numpy as np
from joblib import Parallel, delayed, parallel_config
from numpy.typing import NDArray
from sklearn.calibration import CalibratedClassifierCV
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, OrdinalEncoder, StandardScaler

from chaukas_sarthi.eval.dataset import Example, load_examples
from chaukas_sarthi.eval.labels import Verdict
from chaukas_sarthi.eval.metrics import average_precision
from chaukas_sarthi.triage.baseline import RuleHistory, severity_score
from chaukas_sarthi.triage.predict import (
    CATEGORICAL,
    COLUMNS,
    NEARBY,
    TriageModel,
    save_model,
    severity_first,
    to_matrix,
)

ROOT = Path(__file__).resolve().parents[3]
PROCESSED = ROOT / "data" / "processed"
MODEL = PROCESSED / "model.joblib"
REPORT = ROOT / "reports" / "training.json"

FOLDS = 5
# Each setting is checked with several divisions into folds, because one is too noisy.
REPEATS = 5
# Repeats run in separate processes, which does not change the results.
PROCESSES = 4
MAX_LEAF_NODES = (4, 8, 16)
MIN_SAMPLES_LEAF = (5, 10, 20)

Matrix = NDArray[Any]
Split = tuple[NDArray[np.intp], NDArray[np.intp]]
Factory = Callable[[], Any]


def gradient_boosting(max_leaf_nodes: int, min_samples_leaf: int) -> Pipeline:
    encode = OrdinalEncoder(handle_unknown="use_encoded_value", unknown_value=np.nan)
    boost = HistGradientBoostingClassifier(
        learning_rate=0.05,
        max_iter=150,
        max_leaf_nodes=max_leaf_nodes,
        min_samples_leaf=min_samples_leaf,
        l2_regularization=1.0,
        categorical_features=list(range(len(CATEGORICAL))),
        early_stopping=False,
        random_state=0,
    )
    return Pipeline([("columns", _columns(encode, "passthrough")), ("model", boost)])


def logistic_regression() -> Pipeline:
    """A simpler model, only to see whether boosting is worth it."""
    numbers = Pipeline([("fill", SimpleImputer()), ("scale", StandardScaler())])
    columns = _columns(OneHotEncoder(handle_unknown="ignore"), numbers)
    return Pipeline([("columns", columns), ("model", LogisticRegression(max_iter=2000))])


def _columns(categorical: Any, numeric: Any) -> ColumnTransformer:  # noqa: ANN401
    count = len(CATEGORICAL)
    return ColumnTransformer(
        [
            ("categorical", categorical, list(range(count))),
            ("numeric", numeric, slice(count, None)),
        ]
    )


def calibrated(factory: Factory, x: Matrix, y: NDArray[np.bool_], groups: NDArray[Any]) -> Any:  # noqa: ANN401
    """Fit a model whose scores are probabilities.

    Each part is fitted on some groups and calibrated on the others, and the parts are averaged.
    """
    classifier = CalibratedClassifierCV(
        factory(), method="sigmoid", cv=group_folds(y, groups, seed=0)
    )
    return classifier.fit(x, y)


def group_folds(y: NDArray[np.bool_], groups: NDArray[Any], seed: int) -> list[Split]:
    folds = StratifiedGroupKFold(FOLDS, shuffle=True, random_state=seed)
    return list(folds.split(np.zeros(len(y)), y, groups))


def held_out_scores(
    fit: Callable[[NDArray[np.intp]], Any], x: Matrix, folds: Sequence[Split]
) -> NDArray[np.float64]:
    """Score every row with a model fitted without its group."""
    scores = np.zeros(len(x))
    for train, check in folds:
        scores[check] = fit(train).predict_proba(x[check])[:, 1]
    return scores


def cross_validate(
    factory: Factory,
    x: Matrix,
    y: NDArray[np.bool_],
    groups: NDArray[Any],
    score: Callable[[Matrix, NDArray[np.float64]], NDArray[np.float64]] = severity_first,
) -> list[float]:
    """PR-AUC on held-out groups, once per repeat. `score` turns probabilities into scores."""

    def area(seed: int) -> float:
        probabilities = held_out_scores(
            lambda rows: factory().fit(x[rows], y[rows]), x, group_folds(y, groups, seed)
        )
        return average_precision(y.tolist(), score(x, probabilities).tolist())

    return _every_repeat(area)


def _every_repeat(task: Callable[[int], Any]) -> list[Any]:
    # One thread per process: more only get in each other's way on this little data.
    with parallel_config("loky", inner_max_num_threads=1):
        workers = Parallel(n_jobs=min(PROCESSES, REPEATS))
        return workers(delayed(task)(seed) for seed in range(REPEATS))


def _probability_only(_: Matrix, probabilities: NDArray[np.float64]) -> NDArray[np.float64]:
    return probabilities


def importance(
    factory: Factory, x: Matrix, y: NDArray[np.bool_], groups: NDArray[Any]
) -> dict[str, float]:
    """How much held-out PR-AUC falls when the values of one feature are shuffled."""

    def drops(seed: int) -> dict[str, float]:
        folds = group_folds(y, groups, seed)
        models = [factory().fit(x[train], y[train]) for train, _ in folds]
        generator = np.random.default_rng(seed)

        def area(values: Matrix) -> float:
            scores = np.zeros(len(values))
            for model, (_, check) in zip(models, folds, strict=True):
                scores[check] = model.predict_proba(values[check])[:, 1]
            return average_precision(y.tolist(), severity_first(values, scores).tolist())

        full = area(x)
        fallen = {}
        for column, name in enumerate(COLUMNS):
            shuffled = x.copy()
            shuffled[:, column] = generator.permutation(shuffled[:, column])
            fallen[name] = full - area(shuffled)
        return fallen

    repeats = _every_repeat(drops)
    means = {name: float(np.mean([repeat[name] for repeat in repeats])) for name in COLUMNS}
    return dict(sorted(means.items(), key=lambda item: -item[1]))


def train(examples: Sequence[Example]) -> tuple[TriageModel, dict[str, Any]]:
    """Choose settings, fit the model and describe the result. Uses judged `dev` alerts only."""
    examples = [e for e in examples if e.split == "dev" and e.verdict is not Verdict.NOT_JUDGED]
    x = to_matrix([e.features for e in examples])
    y = np.array([e.verdict is Verdict.TRUE_POSITIVE for e in examples])
    groups = np.array([e.group for e in examples])

    severity = average_precision(y.tolist(), [severity_score(e.features) for e in examples])
    candidates = []
    for leaves, samples in product(MAX_LEAF_NODES, MIN_SAMPLES_LEAF):
        areas = cross_validate(lambda n=leaves, m=samples: gradient_boosting(n, m), x, y, groups)
        settings = {"max_leaf_nodes": leaves, "min_samples_leaf": samples}
        wins = sum(area > severity for area in areas)
        candidates.append({**settings, **_summary(areas), "repeats_above_severity": wins})
    best = max(candidates, key=lambda candidate: candidate["pr_auc"])

    def factory() -> Pipeline:
        return gradient_boosting(best["max_leaf_nodes"], best["min_samples_leaf"])

    def fit(rows: NDArray[np.intp]) -> Any:  # noqa: ANN401
        return calibrated(factory, x[rows], y[rows], groups[rows])

    scores = severity_first(x, held_out_scores(fit, x, group_folds(y, groups, seed=0)))
    model = TriageModel(
        classifier=fit(np.arange(len(y))),
        reference=tuple(_typical(x[:, i], name) for i, name in enumerate(COLUMNS)),
        held_out_scores={
            e.alert.alert_id: round(float(s), 9) for e, s in zip(examples, scores, strict=True)
        },
        training_groups=frozenset(groups.tolist()),
    )
    with_nearby = to_matrix([e.features for e in examples], (*COLUMNS, *NEARBY))
    history = RuleHistory(
        (e.features.rule, e.group, bool(hit)) for e, hit in zip(examples, y, strict=True)
    )
    by_history = [history.severity_first(e.features, e.group) for e in examples]
    return model, {
        "split": "dev",
        "alerts": len(y),
        "true_positives": int(y.sum()),
        "groups": len(set(groups.tolist())),
        "folds": FOLDS,
        "repeats": REPEATS,
        "severity_pr_auc": round(severity, 6),
        "severity_then_rule_history_pr_auc": round(average_precision(y.tolist(), by_history), 6),
        "logistic_regression": _summary(cross_validate(logistic_regression, x, y, groups)),
        "gradient_boosting": candidates,
        "chosen": best,
        # The chosen settings without severity first, and also with the features in NEARBY.
        "probability_only": _summary(cross_validate(factory, x, y, groups, _probability_only)),
        "probability_only_with_nearby_alerts": _summary(
            cross_validate(factory, with_nearby, y, groups, _probability_only)
        ),
        "importance": {
            name: round(drop, 6) for name, drop in importance(factory, x, y, groups).items()
        },
    }


def _summary(areas: list[float]) -> dict[str, float]:
    return {
        "pr_auc": round(float(np.mean(areas)), 6),
        "lowest": round(min(areas), 6),
        "highest": round(max(areas), 6),
    }


def _typical(values: NDArray[Any], name: str) -> Any:  # noqa: ANN401
    """The most common category, or the median of the known numbers."""
    if name in CATEGORICAL:
        counts = Counter(values.tolist())
        return min(counts, key=lambda value: (-counts[value], value))
    return float(np.nanmedian(values.astype(float)))


def main() -> int:
    try:
        examples = load_examples(PROCESSED)
    except FileNotFoundError as exc:
        print(f"{exc.filename} is missing; run `make data` and `make detect`", file=sys.stderr)
        return 1
    model, report = train(examples)
    save_model(model, MODEL)
    REPORT.parent.mkdir(exist_ok=True)
    REPORT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")
    chosen = report["chosen"]
    print(f"{report['alerts']} alerts from {report['groups']} groups of the dev split")
    print(
        f"PR-AUC on held-out groups: {chosen['pr_auc']:.3f}"
        f" ({chosen['lowest']:.3f} to {chosen['highest']:.3f} over {REPEATS} repeats);"
        f" severity alone: {report['severity_pr_auc']:.3f}"
    )
    print(f"wrote {MODEL}\nwrote {REPORT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
