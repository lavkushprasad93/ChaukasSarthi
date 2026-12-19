"""Build incidents and measure them. Run it with `make eval`; docs/EVAL_PROTOCOL.md has the method.

Writes data/processed/incidents.jsonl, reports/incidents.json, reports/incidents.md and
reports/campaign_timelines.json.
"""

import argparse
import csv
import json
import sys
from collections import defaultdict
from collections.abc import Sequence
from pathlib import Path
from typing import Any, NamedTuple

from chaukas_sarthi.correlate.incidents import ScoredAlert, correlate
from chaukas_sarthi.detect.sigma_loader import load_rules
from chaukas_sarthi.eval.dataset import Example, load_examples
from chaukas_sarthi.eval.labels import Verdict, same_technique
from chaukas_sarthi.eval.metrics import (
    average_precision,
    bootstrap_interval,
    confusion,
    threshold_for_recall,
)
from chaukas_sarthi.eval.run_eval import (
    LOOKUP,
    MODEL,
    PROCESSED,
    REPORTS,
    ROOT,
    TARGET_RECALL,
    VIEWS,
    Rankings,
    _format,
    _round,
    _table,
    build_rankings,
    is_positive,
)
from chaukas_sarthi.schema import Incident
from chaukas_sarthi.triage.predict import load_model

STEPS = ROOT / "data" / "campaign_steps.csv"
RANKINGS = ("Severity", LOOKUP, MODEL)


class Case(NamedTuple):
    """An incident with the recording it came from and the judged alerts behind it."""

    group: str
    split: str
    incident: Incident
    examples: tuple[Example, ...]

    @property
    def verdict(self) -> Verdict:
        """True positive if any alert is one; not judged if no alert was judged."""
        verdicts = {example.verdict for example in self.examples}
        for verdict in (Verdict.TRUE_POSITIVE, Verdict.FALSE_POSITIVE):
            if verdict in verdicts:
                return verdict
        return Verdict.NOT_JUDGED

    def score(self, scores: dict[str, float]) -> float:
        return max(scores[example.alert.alert_id] for example in self.examples)


def build_cases(examples: Sequence[Example], scores: dict[str, float]) -> list[Case]:
    """Correlate each recording on its own, because recordings come from different networks."""
    groups: dict[str, list[Example]] = defaultdict(list)
    for example in examples:
        groups[example.group].append(example)
    cases = []
    for group, members in sorted(groups.items()):
        by_id = {example.alert.alert_id: example for example in members}
        alerts = [ScoredAlert(e.alert, e.event, scores[e.alert.alert_id]) for e in members]
        cases += [
            Case(group, members[0].split, i, tuple(by_id[entry.alert_id] for entry in i.timeline))
            for i in correlate(alerts)
        ]
    return cases


def thresholds_from_dev(examples: Sequence[Example], rankings: Rankings) -> dict[str, float]:
    """The alert thresholds of the main view in reports/evaluation.md."""
    dev = [e for e in examples if e.split == "dev" and VIEWS["main"][1](e)]
    labels = [is_positive(example) for example in dev]
    return {
        name: threshold_for_recall(
            labels, [rankings[name][e.alert.alert_id] for e in dev], TARGET_RECALL
        )
        for name in RANKINGS
    }


def measure(
    cases: Sequence[Case], rankings: Rankings, thresholds: dict[str, float]
) -> dict[str, Any]:
    """Judge every incident. One is shown if at least one of its alerts reaches the threshold."""
    judged = [case for case in cases if case.verdict is not Verdict.NOT_JUDGED]
    labels = [case.verdict is Verdict.TRUE_POSITIVE for case in judged]
    groups = [case.group for case in judged]
    report: dict[str, Any] = {
        "alerts": sum(len(case.examples) for case in judged),
        "incidents": len(judged),
        "attack_incidents": sum(labels),
        "rankings": {},
    }
    for name, threshold in thresholds.items():
        scores = [case.score(rankings[name]) for case in judged]
        counts = confusion(labels, scores, threshold)

        def pr_auc(drawn: list[int], scores: list[float] = scores) -> float:
            return average_precision([labels[i] for i in drawn], [scores[i] for i in drawn])

        report["rankings"][name] = {
            "pr_auc": _round(average_precision(labels, scores)),
            "pr_auc_95ci": [_round(v) for v in bootstrap_interval(groups, pr_auc)],
            "shown": counts.tp + counts.fp,
            "precision": _round(counts.precision),
            "recall": _round(counts.recall),
            "confusion": {"tp": counts.tp, "fp": counts.fp, "fn": counts.fn, "tn": counts.tn},
        }
    return report


def load_steps(path: Path = STEPS) -> dict[str, list[dict[str, str]]]:
    """The emulation plan's steps, by recording."""
    steps: dict[str, list[dict[str, str]]] = defaultdict(list)
    with path.open(encoding="utf-8", newline="") as file:
        for row in csv.DictReader(file):
            steps[row["group"]].append(row)
    return steps


def measure_campaign(
    cases: Sequence[Case],
    steps: Sequence[dict[str, str]],
    threshold: float,
    covered: set[str],
    computers: set[str],
    false_positives: Sequence[float],
) -> dict[str, Any]:
    """Compare the incidents of one campaign with the attacker's plan.

    `computers` are all recorded ones, and `false_positives` the scores of other incidents without
    an attack, for comparison.
    """

    def matches(example: Example, step: dict[str, str]) -> bool:
        return _host(example.alert.host) in step["hosts"].split(";") and any(
            same_technique(example.technique, t) for t in step["techniques"].split(";")
        )

    attacked = {host for step in steps for host in step["hosts"].split(";")}
    hosts = {}
    for host in sorted(computers | attacked | {_host(case.incident.host) for case in cases}):
        own = [case for case in cases if _host(case.incident.host) == host]
        alerts = [example for case in own for example in case.examples]
        best = max((case.incident.score for case in own), default=None)
        hosts[host] = {
            "attacked": host in attacked,
            "alerts": len(alerts),
            "alerts_matching_a_step": sum(any(matches(e, s) for s in steps) for e in alerts),
            "incidents": len(own),
            "incidents_shown": sum(case.incident.score >= threshold for case in own),
            "highest_score": best,
            "false_positives_below": (
                None if best is None else sum(score < best for score in false_positives)
            ),
            "tactics": max((len(case.incident.tactics) for case in own), default=0),
        }
    rows = []
    for step in steps:
        techniques = step["techniques"].split(";")
        found = [e for case in cases for e in case.examples if matches(e, step)]
        rows.append(
            {
                "step": step["step"],
                "hosts": step["hosts"],
                "summary": step["summary"],
                "covered_by_a_rule": any(
                    same_technique(rule, t) for rule in covered for t in techniques
                ),
                "matching_alerts": sorted({e.alert.rule_title for e in found}),
            }
        )
    return {"hosts": hosts, "false_positives": len(false_positives), "steps": rows}


def true_positives_by_neighbours(examples: Sequence[Example]) -> list[dict[str, Any]]:
    """How often alerts with few or many others nearby are true positives."""
    rows = []
    for low, high in ((0, 2), (3, 9), (10, None)):
        inside = [
            example
            for example in examples
            if VIEWS["main"][1](example)
            and low <= example.features.alerts_nearby <= (high or sys.maxsize)
        ]
        rows.append(
            {
                "nearby": f"{low} to {high}" if high else f"{low} or more",
                "alerts": len(inside),
                "true_positives": sum(map(is_positive, inside)),
            }
        )
    return rows


def _host(name: str) -> str:
    return name.split(".")[0].upper()


def render(report: dict[str, Any]) -> str:
    """The report as Markdown."""
    result = report["recordings"]
    lines = [
        "# Incidents",
        "",
        "Written by `make eval`. Do not edit. The method is in"
        " [EVAL_PROTOCOL.md](../docs/EVAL_PROTOCOL.md).",
        "",
        f"## Single recordings, {report['measured_on']} split",
        "",
        f"{result['alerts']} alerts form {result['incidents']} incidents, of which"
        f" {result['attack_incidents']} hold a true positive. An incident is shown if one of its"
        " alerts reaches the alert threshold.",
        "",
    ]
    lines += _table(
        [
            *("Ranking", "PR-AUC", "Incidents shown", "Precision", "Recall"),
            *("Attack, hidden", "False positive, shown"),
        ],
        [
            [
                name,
                f"{_format(r['pr_auc'], '{:.3f}')} [{_format(r['pr_auc_95ci'][0], '{:.3f}')},"
                f" {_format(r['pr_auc_95ci'][1], '{:.3f}')}]",
                str(r["shown"]),
                _format(r["precision"], "{:.0%}"),
                _format(r["recall"], "{:.0%}"),
                str(r["confusion"]["fn"]),
                str(r["confusion"]["fp"]),
            ]
            for name, r in result["rankings"].items()
        ],
    )
    for group, campaign in report.get("campaigns", {}).items():
        steps = campaign["steps"]
        covered = [step for step in steps if step["covered_by_a_rule"]]
        seen = [step for step in steps if step["matching_alerts"]]
        lines += [
            "",
            f"## Campaign {group}",
            "",
            "Full timelines: [campaign_timelines.json](campaign_timelines.json).",
            "",
        ]
        lines += _table(
            [
                *("Host", "Attacked", "Alerts", "Matching a step", "Incidents"),
                *("Shown", "Highest score", "False-positive incidents below it"),
                "Most tactics in one",
            ],
            [
                [
                    host,
                    "yes" if row["attacked"] else "no",
                    str(row["alerts"]),
                    str(row["alerts_matching_a_step"]),
                    str(row["incidents"]),
                    str(row["incidents_shown"]),
                    _format(row["highest_score"], "{:.2f}"),
                    "n/a"
                    if row["false_positives_below"] is None
                    else f"{row['false_positives_below']} of {campaign['false_positives']}",
                    str(row["tactics"]),
                ]
                for host, row in campaign["hosts"].items()
            ],
        )
        lines += [
            "",
            f"{len(seen)} of {len(steps)} steps have a matching alert: one on the step's host for"
            f" one of its techniques. {len(covered)} steps use a technique that a rule covers.",
            "",
        ]
        lines += _table(
            ["Step", "Host", "What the attacker did", "Covered", "Matching alerts"],
            [
                [
                    step["step"],
                    step["hosts"].replace(";", ", "),
                    step["summary"],
                    "yes" if step["covered_by_a_rule"] else "no",
                    "; ".join(step["matching_alerts"]) or "none",
                ]
                for step in steps
            ],
        )
    if neighbours := report.get("development_alerts_by_neighbours"):
        lines += [
            "",
            "## Why the model ignores how busy a computer is",
            "",
            "Judged alerts of the development split, which the model learned from, by the number of"
            " other alerts on the same computer within ten minutes. Training recordings mostly show"
            " one technique each, so a busy computer looks like false positives. In an attack with"
            " many steps it means the opposite, so the model is not given this number.",
            "",
        ]
        lines += _table(
            ["Other alerts nearby", "Alerts", "True positives"],
            [[r["nearby"], str(r["alerts"]), str(r["true_positives"])] for r in neighbours],
        )
    return "\n".join([*lines, ""])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dev", action="store_true", help="print results on the development split, write nothing"
    )
    dev_only = parser.parse_args().dev
    try:
        examples = load_examples(PROCESSED)
        model = load_model(PROCESSED / "model.joblib")
    except FileNotFoundError as exc:
        print(f"{exc.filename} is missing; run `make data` and `make train`", file=sys.stderr)
        return 1
    if dev_only:
        examples = [e for e in examples if e.split == "dev"]
    rankings = build_rankings(examples, model)
    thresholds = thresholds_from_dev(examples, rankings)
    cases = build_cases(examples, rankings[MODEL])
    split = "dev" if dev_only else "test"
    report: dict[str, Any] = {
        "measured_on": split,
        "threshold": _round(thresholds[MODEL]),
        "recordings": measure([c for c in cases if c.split == split], rankings, thresholds),
    }
    if dev_only:
        print(render(report))
        return 0
    report["development_alerts_by_neighbours"] = true_positives_by_neighbours(
        [example for example in examples if example.split == "dev"]
    )
    covered = {rule.techniques[0] for rule in load_rules()}
    steps = load_steps()
    computers = {h for rows in steps.values() for row in rows for h in row["hosts"].split(";")}
    false_positives = [
        case.incident.score
        for case in cases
        if case.split == "test" and case.verdict is Verdict.FALSE_POSITIVE
    ]
    campaigns = {group: [case for case in cases if case.group == group] for group in sorted(steps)}
    report["campaigns"] = {
        group: measure_campaign(
            found, steps[group], thresholds[MODEL], covered, computers, false_positives
        )
        for group, found in campaigns.items()
    }
    timelines = {
        group: [case.incident.model_dump(mode="json") for case in found]
        for group, found in campaigns.items()
    }
    lines = [
        json.dumps(
            {
                "group": case.group,
                "split": case.split,
                "shown": case.incident.score >= thresholds[MODEL],
                "incident": case.incident.model_dump(mode="json"),
            }
        )
        for case in cases
    ]
    REPORTS.mkdir(exist_ok=True)
    for path, text in (
        (PROCESSED / "incidents.jsonl", "\n".join([*lines, ""])),
        (REPORTS / "incidents.json", json.dumps(report, indent=2) + "\n"),
        (REPORTS / "incidents.md", render(report)),
        (REPORTS / "campaign_timelines.json", json.dumps(timelines, indent=2) + "\n"),
    ):
        path.write_text(text, encoding="utf-8", newline="\n")
        print(f"wrote {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
