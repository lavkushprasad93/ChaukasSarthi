"""Evaluate alert rankings and write reports/metrics.json and reports/evaluation.md.

Run it with `make eval`, which runs detection and training first. docs/EVAL_PROTOCOL.md explains the
method.
"""

import argparse
import json
import math
import sys
from collections import Counter
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from chaukas_sarthi.eval.dataset import Example, load_examples
from chaukas_sarthi.eval.labels import LOG_CLEARED, Verdict
from chaukas_sarthi.eval.metrics import (
    Confusion,
    average_precision,
    bootstrap_interval,
    brier_score,
    confusion,
    precision_at,
    threshold_for_recall,
)
from chaukas_sarthi.features.build import SEVERITY_RANK
from chaukas_sarthi.schema import Severity
from chaukas_sarthi.triage.baseline import RuleHistory, heuristic_score, severity_score
from chaukas_sarthi.triage.predict import TriageModel, load_model

ROOT = Path(__file__).resolve().parents[3]
PROCESSED = ROOT / "data" / "processed"
REPORTS = ROOT / "reports"
TARGET_RECALL = 0.95
OPERATING_POINTS = (0.8, 0.9, 0.95)
TOP_K = (10, 25, 50)
LOOKUP = "Severity, then rule history"
MODEL = "Severity, then model"

# Ranking name -> score of every alert, by alert ID.
Rankings = dict[str, dict[str, float]]


def is_positive(example: Example) -> bool:
    return example.verdict is Verdict.TRUE_POSITIVE


def _judged(example: Example) -> bool:
    return example.verdict is not Verdict.NOT_JUDGED


# Which alerts each view covers. The first one is the main result.
VIEWS: dict[str, tuple[str, Callable[[Example], bool]]] = {
    "main": ("All judged alerts", _judged),
    "benign_only": (
        "False positives from benign logs only",
        lambda e: _judged(e) and (is_positive(e) or e.label == "benign"),
    ),
    "attack_only": (
        "False positives from attack logs only",
        lambda e: _judged(e) and e.label == "attack",
    ),
    "without_low_rules": (
        "Without the low-severity rules",
        lambda e: _judged(e) and e.features.severity > SEVERITY_RANK[Severity.LOW],
    ),
    "log_cleared_counted": (
        "Log-cleared alerts counted as false positives",
        lambda e: _judged(e) or (e.technique == LOG_CLEARED and e.label == "attack"),
    ),
}


def build_rankings(examples: Sequence[Example], model: TriageModel | None) -> Rankings:
    """Score every alert with every ranking.

    Alerts the model was trained on get the score of a model that did not see their group.
    Thresholds chosen on them would be too optimistic otherwise.
    """
    ids = [example.alert.alert_id for example in examples]
    features = [example.features for example in examples]
    rankings = {
        "No ranking": dict.fromkeys(ids, 0.0),
        "Severity": dict(zip(ids, map(severity_score, features), strict=True)),
        "Heuristic": dict(zip(ids, map(heuristic_score, features), strict=True)),
    }
    history = RuleHistory(
        (e.features.rule, e.group, is_positive(e))
        for e in examples
        if e.split == "dev" and _judged(e)
    )
    rankings["Rule history"] = {
        e.alert.alert_id: history.score(e.features.rule, e.group) for e in examples
    }
    rankings[LOOKUP] = {
        e.alert.alert_id: history.severity_first(e.features, e.group) for e in examples
    }
    if model:
        _check_model(examples, model)
        rankings[MODEL] = dict(zip(ids, model.score(features), strict=True))
        rankings[MODEL] |= model.held_out_scores
    return rankings


def _check_model(examples: Sequence[Example], model: TriageModel) -> None:
    if leaked := model.training_groups & {e.group for e in examples if e.split == "test"}:
        raise ValueError(f"the model was trained on test groups: {sorted(leaked)}")
    trained_on = {e.alert.alert_id for e in examples if e.split == "dev" and _judged(e)}
    if trained_on != model.held_out_scores.keys():
        raise ValueError("the model was trained on other alerts; run `make train`")


def evaluate(
    dev: Sequence[Example], test: Sequence[Example], name: str, rankings: Rankings
) -> dict[str, Any]:
    """Choose the threshold of ranking `name` on `dev`, then measure on `test`."""
    scores_by_id = rankings[name]
    dev_scores = [scores_by_id[example.alert.alert_id] for example in dev]
    threshold = threshold_for_recall([is_positive(e) for e in dev], dev_scores, TARGET_RECALL)
    labels = [is_positive(example) for example in test]
    scores = [scores_by_id[example.alert.alert_id] for example in test]
    groups = [example.group for example in test]

    def interval(metric: Callable[[list[bool], list[float]], float]) -> list[float]:
        low, high = bootstrap_interval(
            groups, lambda drawn: metric([labels[i] for i in drawn], [scores[i] for i in drawn])
        )
        return [_round(low), _round(high)]

    def gain_over(baseline: str) -> tuple[float | None, list[float | None]]:
        other = [rankings[baseline][example.alert.alert_id] for example in test]

        def gain(drawn: list[int]) -> float:
            drawn_labels = [labels[i] for i in drawn]
            return average_precision(drawn_labels, [scores[i] for i in drawn]) - average_precision(
                drawn_labels, [other[i] for i in drawn]
            )

        low, high = bootstrap_interval(groups, gain)
        return _round(gain(list(range(len(test))))), [_round(low), _round(high)]

    over_severity = gain_over("Severity")
    over_lookup = gain_over(LOOKUP)

    attacks = {e.group for e in test if is_positive(e)}
    kept = {e.group for e, s in zip(test, scores, strict=True) if is_positive(e) and s >= threshold}
    return {
        "pr_auc": _round(average_precision(labels, scores)),
        "pr_auc_95ci": interval(average_precision),
        "pr_auc_gain_over_severity": over_severity[0],
        "pr_auc_gain_over_severity_95ci": over_severity[1],
        "pr_auc_gain_over_lookup": over_lookup[0],
        "pr_auc_gain_over_lookup_95ci": over_lookup[1],
        "threshold": _round(threshold),
        **_at_threshold(confusion(labels, scores, threshold)),
        "recall_95ci": interval(lambda y, s: confusion(y, s, threshold).recall),
        "volume_reduction_95ci": interval(lambda y, s: confusion(y, s, threshold).volume_reduction),
        "attack_groups": len(attacks),
        "attack_groups_kept": len(kept),
        "operating_points": [
            _operating_point(dev, dev_scores, labels, scores, recall) for recall in OPERATING_POINTS
        ],
        "precision_at": {str(k): _round(precision_at(labels, scores, k)) for k in TOP_K},
    }


def _operating_point(
    dev: Sequence[Example],
    dev_scores: list[float],
    labels: list[bool],
    scores: list[float],
    recall: float,
) -> dict[str, Any]:
    threshold = threshold_for_recall([is_positive(e) for e in dev], dev_scores, recall)
    counts = confusion(labels, scores, threshold)
    return {
        "dev_recall": recall,
        "recall": _round(counts.recall),
        "volume_reduction": _round(counts.volume_reduction),
    }


def _at_threshold(counts: Confusion) -> dict[str, Any]:
    return {
        "precision": _round(counts.precision),
        "recall": _round(counts.recall),
        "f1": _round(counts.f1),
        "false_positive_rate": _round(counts.false_positive_rate),
        "volume_reduction": _round(counts.volume_reduction),
        "confusion": {"tp": counts.tp, "fp": counts.fp, "fn": counts.fn, "tn": counts.tn},
    }


def _breakdown(
    examples: Sequence[Example],
    rankings: Rankings,
    thresholds: dict[str, float],
    key: Callable[[Example], str],
) -> dict[str, dict[str, Any]]:
    """Alerts per value of `key`, and how many true positives each ranking keeps."""
    result = {}
    for value in sorted({key(example) for example in examples}):
        part = [example for example in examples if key(example) == value]
        positives = [example for example in part if is_positive(example)]
        result[value] = {
            "alerts": len(part),
            "true_positives": len(positives),
            "kept": {
                name: {
                    "alerts": sum(rankings[name][e.alert.alert_id] >= t for e in part),
                    "true_positives": sum(rankings[name][e.alert.alert_id] >= t for e in positives),
                }
                for name, t in thresholds.items()
            },
        }
    return result


def _calibration(examples: Sequence[Example], scores: dict[str, float]) -> dict[str, Any]:
    """Whether the model's probabilities match how often it is right.

    `scores` hold severity plus probability.
    """
    labels = [is_positive(e) for e in examples]
    values = [scores[e.alert.alert_id] - severity_score(e.features) for e in examples]
    share = sum(labels) / len(labels)
    bins = []
    for low in (0.0, 0.2, 0.4, 0.6, 0.8):
        inside = [
            (label, value)
            for label, value in zip(labels, values, strict=True)
            if low <= value < low + 0.2 or (low == 0.8 and value == 1)
        ]
        bins.append(
            {
                "from": low,
                "to": round(low + 0.2, 1),
                "alerts": len(inside),
                "mean_score": _round(sum(v for _, v in inside) / len(inside)) if inside else None,
                "true_positive_share": (
                    _round(sum(label for label, _ in inside) / len(inside)) if inside else None
                ),
            }
        )
    return {
        "brier_score": _round(brier_score(labels, values)),
        "brier_score_of_constant": _round(brier_score(labels, [share] * len(labels))),
        "bins": bins,
    }


def build_report(
    examples: Sequence[Example], final: bool, model: TriageModel | None = None
) -> dict[str, Any]:
    """All metrics. Without `final` the test split is not touched."""
    if not final:
        examples = [e for e in examples if e.split == "dev"]
    rankings = build_rankings(examples, model)
    report: dict[str, Any] = {
        "target_recall": TARGET_RECALL,
        "measured_on": "test" if final else "dev",
        "data": _describe(examples),
        "views": {},
    }
    for view, (title, include) in VIEWS.items():
        dev = [e for e in examples if e.split == "dev" and include(e)]
        measured = [e for e in examples if e.split == "test" and include(e)] if final else dev
        report["views"][view] = {
            "title": title,
            "alerts": len(measured),
            "true_positives": sum(map(is_positive, measured)),
            "rankings": {name: evaluate(dev, measured, name, rankings) for name in rankings},
        }
        if view == "main":
            thresholds = {
                name: threshold_for_recall(
                    [is_positive(e) for e in dev], [s[e.alert.alert_id] for e in dev], TARGET_RECALL
                )
                for name, s in rankings.items()
            }
            report["by_technique"] = _breakdown(
                measured, rankings, thresholds, lambda e: e.technique
            )
            report["by_source"] = _breakdown(measured, rankings, thresholds, lambda e: e.source)
            if model:
                report["calibration"] = _calibration(measured, rankings[MODEL])
    return report


def _describe(examples: Sequence[Example]) -> dict[str, Any]:
    return {
        split: {
            "alerts": sum(e.split == split for e in examples),
            "groups_with_alerts": len({e.group for e in examples if e.split == split}),
            **{
                name: count
                for name, count in sorted(
                    Counter(
                        f"false positive on {e.label} logs"
                        if e.verdict is Verdict.FALSE_POSITIVE
                        else str(e.verdict)
                        for e in examples
                        if e.split == split
                    ).items()
                )
            },
        }
        for split in sorted({e.split for e in examples})
    }


def render(report: dict[str, Any]) -> str:
    """The report as Markdown."""
    split = report["measured_on"]
    lines = [
        "# Evaluation",
        "",
        "Written by `make eval`. Do not edit. The method is in"
        " [EVAL_PROTOCOL.md](../docs/EVAL_PROTOCOL.md).",
        "",
        f"The threshold of each ranking keeps {report['target_recall']:.0%} of the true positives"
        f" on the development split. All numbers below are measured on the **{split}** split."
        " Brackets hold 95% intervals from drawing whole log groups again. The lookup table is"
        f' the ranking "{LOOKUP}".',
        "",
        "## Alerts",
        "",
    ]
    columns = list(dict.fromkeys(key for row in report["data"].values() for key in row))
    lines += _table(
        ["Split", *(column.replace("_", " ").capitalize() for column in columns)],
        [[name, *(str(row.get(c, 0)) for c in columns)] for name, row in report["data"].items()],
    )
    for view in report["views"].values():
        lines += [
            "",
            f"## {view['title']}",
            "",
            f"{view['alerts']} alerts, {view['true_positives']} true positives.",
            "",
        ]
        lines += _table(
            [
                *("Ranking", "PR-AUC", "Gain over severity", "Gain over lookup table"),
                *("Recall", "Volume reduction", "Precision", "F1", "FP rate"),
                *("Attack groups kept", *(f"Precision at {k}" for k in TOP_K)),
            ],
            [
                [
                    name,
                    _with_interval(r, "pr_auc", "{:.3f}"),
                    _with_interval(r, "pr_auc_gain_over_severity", "{:+.3f}"),
                    _with_interval(r, "pr_auc_gain_over_lookup", "{:+.3f}"),
                    _with_interval(r, "recall", "{:.0%}"),
                    _with_interval(r, "volume_reduction", "{:.0%}"),
                    _format(r["precision"], "{:.0%}"),
                    _format(r["f1"], "{:.2f}"),
                    _format(r["false_positive_rate"], "{:.0%}"),
                    f"{r['attack_groups_kept']}/{r['attack_groups']}",
                    *(_format(r["precision_at"][str(k)], "{:.0%}") for k in TOP_K),
                ]
                for name, r in view["rankings"].items()
            ],
        )
    rankings = report["views"]["main"]["rankings"]
    lines += ["", "## Other thresholds", ""]
    lines += [
        "Main view. Recall and volume reduction when the threshold keeps the given share of the"
        " true positives on the development split.",
        "",
    ]
    lines += _table(
        ["Ranking", *(f"{recall:.0%} on dev" for recall in OPERATING_POINTS)],
        [
            [
                name,
                *(
                    f"{_format(p['recall'], '{:.0%}')} recall,"
                    f" {_format(p['volume_reduction'], '{:.0%}')} reduction"
                    for p in r["operating_points"]
                ),
            ]
            for name, r in rankings.items()
        ],
    )
    lines += ["", "## Confusion matrices", "", "Main view. Kept alerts are the ones shown.", ""]
    lines += _table(
        [
            *("Ranking", "Attack, kept", "Attack, hidden"),
            *("False positive, kept", "False positive, hidden"),
        ],
        [
            [name, *(str(r["confusion"][key]) for key in ("tp", "fn", "fp", "tn"))]
            for name, r in rankings.items()
        ],
    )
    if calibration := report.get("calibration"):
        lines += [
            "",
            "## Calibration of the model",
            "",
            f"Brier score {calibration['brier_score']:.3f}. Giving every alert the share of true"
            f" positives would score {calibration['brier_score_of_constant']:.3f}. Less is better.",
            "",
        ]
        lines += _table(
            ["Probability", "Alerts", "Mean probability", "Actual true positives"],
            [
                [
                    f"{b['from']:.0%} to {b['to']:.0%}",
                    str(b["alerts"]),
                    _format(b["mean_score"], "{:.0%}"),
                    _format(b["true_positive_share"], "{:.0%}"),
                ]
                for b in calibration["bins"]
            ],
        )
    for key, title in (("by_technique", "By rule technique"), ("by_source", "By data source")):
        ranked = [name for name in rankings if name != "No ranking"]
        lines += ["", f"## {title}", "", "Main view. True positives kept, out of all.", ""]
        lines += _table(
            [title.removeprefix("By ").capitalize(), "Alerts", "True positives"]
            + [f"{name}: {what}" for name in ranked for what in ("true positives", "alerts")],
            [
                [value, str(row["alerts"]), str(row["true_positives"])]
                + [
                    f"{row['kept'][name][what]}/{row[what]}"
                    for name in ranked
                    for what in ("true_positives", "alerts")
                ]
                for value, row in report[key].items()
            ],
        )
    return "\n".join([*lines, ""])


def _table(header: list[str], rows: list[list[str]]) -> list[str]:
    return [
        "| " + " | ".join(header) + " |",
        "|" + "---|" * len(header),
        *("| " + " | ".join(row) + " |" for row in rows),
    ]


def _with_interval(result: dict[str, Any], key: str, form: str) -> str:
    low, high = result[f"{key}_95ci"]
    return f"{_format(result[key], form)} [{_format(low, form)}, {_format(high, form)}]"


def _format(value: float | None, form: str) -> str:
    return "n/a" if value is None else form.format(value)


def _round(value: float) -> float | None:
    """Six digits, so that reports are stable. None where a metric is undefined."""
    return None if math.isnan(value) else round(value, 6)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dev", action="store_true", help="print results on the development split, write nothing"
    )
    dev_only = parser.parse_args().dev
    try:
        # Campaigns are measured as incidents, by run_incidents.py.
        examples = [e for e in load_examples(PROCESSED) if e.split != "campaign"]
        model = load_model(PROCESSED / "model.joblib")
    except FileNotFoundError as exc:
        print(f"{exc.filename} is missing; run `make data` and `make train`", file=sys.stderr)
        return 1
    report = build_report(examples, final=not dev_only, model=model)
    if dev_only:
        print(render(report))
        return 0
    REPORTS.mkdir(exist_ok=True)
    for name, text in (
        ("metrics.json", json.dumps(report, indent=2) + "\n"),
        ("evaluation.md", render(report)),
    ):
        (REPORTS / name).write_text(text, encoding="utf-8", newline="\n")
        print(f"wrote {REPORTS / name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
