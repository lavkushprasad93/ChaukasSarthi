"""Ranking and threshold metrics. Equal scores are always treated as one step, never by order."""

import math
import random
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from itertools import groupby


@dataclass(frozen=True)
class Confusion:
    """Counts at a threshold. A kept alert is one the analyst still sees."""

    tp: int
    fp: int
    fn: int
    tn: int

    @property
    def precision(self) -> float:
        return _ratio(self.tp, self.tp + self.fp)

    @property
    def recall(self) -> float:
        return _ratio(self.tp, self.tp + self.fn)

    @property
    def f1(self) -> float:
        return _ratio(2 * self.tp, 2 * self.tp + self.fp + self.fn)

    @property
    def false_positive_rate(self) -> float:
        return _ratio(self.fp, self.fp + self.tn)

    @property
    def volume_reduction(self) -> float:
        """Share of all alerts that the analyst no longer sees."""
        return _ratio(self.fn + self.tn, self.tp + self.fp + self.fn + self.tn)


def brier_score(labels: Sequence[bool], scores: Sequence[float]) -> float:
    """Mean squared error of probabilities. Lower is better."""
    errors = [(score - label) ** 2 for label, score in zip(labels, scores, strict=True)]
    return _ratio(sum(errors), len(errors))


def confusion(labels: Sequence[bool], scores: Sequence[float], threshold: float) -> Confusion:
    """Counts when alerts with at least the threshold score are kept."""
    tp = sum(label and score >= threshold for label, score in zip(labels, scores, strict=True))
    kept = sum(score >= threshold for score in scores)
    positives = sum(labels)
    fp = kept - tp
    return Confusion(tp, fp, positives - tp, len(labels) - positives - fp)


def average_precision(labels: Sequence[bool], scores: Sequence[float]) -> float:
    """Area under the precision-recall curve as a step sum. NaN without positives."""
    positives = sum(labels)
    if not positives:
        return math.nan
    area = 0.0
    found = seen = 0
    for hits, size in _steps(labels, scores):
        found += hits
        seen += size
        area += hits / positives * found / seen
    return area


def threshold_for_recall(labels: Sequence[bool], scores: Sequence[float], recall: float) -> float:
    """The highest threshold that keeps at least this share of the positives."""
    positives = sorted((s for s, label in zip(scores, labels, strict=True) if label), reverse=True)
    if not positives:
        raise ValueError("no positives")
    return positives[math.ceil(round(recall * len(positives), 9)) - 1]


def precision_at(labels: Sequence[bool], scores: Sequence[float], k: int) -> float:
    """Expected share of positives in the top k if equal scores are ordered at random."""
    k = min(k, len(labels))
    found = 0.0
    left = k
    for hits, size in _steps(labels, scores):
        taken = min(left, size)
        found += hits * taken / size
        left -= taken
        if not left:
            break
    return _ratio(found, k)


def bootstrap_interval(
    groups: Sequence[str],
    metric: Callable[[list[int]], float],
    resamples: int = 1000,
    seed: int = 0,
) -> tuple[float, float]:
    """95% interval of a metric when whole groups are drawn again with replacement.

    `metric` gets the positions of the drawn items. Draws for which it is NaN are left out.
    """
    members: dict[str, list[int]] = {}
    for index, group in enumerate(groups):
        members.setdefault(group, []).append(index)
    names = sorted(members)
    generator = random.Random(seed)  # noqa: S311 - statistics, not security
    values = []
    for _ in range(resamples):
        drawn = generator.choices(names, k=len(names))
        value = metric([index for name in drawn for index in members[name]])
        if not math.isnan(value):
            values.append(value)
    if not values:
        return math.nan, math.nan
    values.sort()
    return values[int(0.025 * (len(values) - 1))], values[math.ceil(0.975 * (len(values) - 1))]


def _steps(labels: Sequence[bool], scores: Sequence[float]) -> list[tuple[int, int]]:
    """(positives, size) for each distinct score, highest first."""
    pairs = sorted(zip(scores, labels, strict=True), key=lambda pair: -pair[0])
    steps = []
    for _, items in groupby(pairs, key=lambda pair: pair[0]):
        hits = [label for _, label in items]
        steps.append((sum(hits), len(hits)))
    return steps


def _ratio(part: float, whole: float) -> float:
    return part / whole if whole else math.nan
