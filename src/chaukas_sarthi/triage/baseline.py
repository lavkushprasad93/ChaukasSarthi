"""Baseline alert rankings that a trained model has to beat. A higher score is more urgent."""

import math
from collections.abc import Iterable

from chaukas_sarthi.features.build import AlertFeatures


def severity_score(features: AlertFeatures) -> float:
    """Baseline A: rule severity only, as in a plain alert queue."""
    return float(features.severity)


def heuristic_score(features: AlertFeatures) -> float:
    """Baseline B: severity adjusted by context.

    The weights were set by hand before any result was seen. Do not tune them: the model has to be
    compared with a fixed rule of thumb.
    """
    score = float(features.severity)
    # Other attack stages on the same computer at the same time.
    score += 0.5 * min(features.tactics_nearby, 3)
    # Programs that few groups of logs have.
    if features.program_share is not None:
        score += 1.0 - features.program_share
    if features.program_folder == "user":
        score += 0.5
    # A rule that keeps firing is more likely to be noise.
    score -= 0.5 * math.log10(1 + features.same_rule_nearby)
    return score


class RuleHistory:
    """Baseline C: how often a rule was right on past alerts, which an analyst could note down."""

    def __init__(self, history: Iterable[tuple[str, str, bool]]) -> None:
        """`history` holds (rule, group, whether the alert was a true positive)."""
        self._history = list(history)
        self._average = sum(hit for *_, hit in self._history) / len(self._history)

    def score(self, rule: str, group: str) -> float:
        """Share of true positives among the rule's alerts in other groups.

        One made-up alert with the average share is added, so that rules with few alerts stay close
        to the average.
        """
        hits = [hit for r, g, hit in self._history if r == rule and g != group]
        return (sum(hits) + self._average) / (len(hits) + 1)

    def severity_first(self, features: AlertFeatures, group: str) -> float:
        """Baseline D: severity, with alerts of one severity in the order of the rule's history."""
        return severity_score(features) + self.score(features.rule, group)
