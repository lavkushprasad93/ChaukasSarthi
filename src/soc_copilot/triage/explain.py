"""Why the model scored an alert the way it did."""

from typing import NamedTuple

import numpy as np

from soc_copilot.features.build import AlertFeatures
from soc_copilot.triage.predict import COLUMNS, TriageModel, to_matrix


class Reason(NamedTuple):
    """One feature, its value, and how much it moved the probability."""

    feature: str
    value: str | float | None
    effect: float


def explain(model: TriageModel, features: AlertFeatures, top: int = 3) -> list[Reason]:
    """The features with the largest effect on one alert, largest first.

    The effect of a feature is how much the probability falls when a typical value replaces its own.
    Effects are measured one at a time, so they do not add up to the score.
    """
    row = to_matrix([features])
    variants = np.repeat(row, len(COLUMNS) + 1, axis=0)
    for column, value in enumerate(model.reference):
        variants[column + 1, column] = value
    score, *changed = model.score_matrix(variants)
    reasons = [
        Reason(name, getattr(features, name), round(score - other, 6))
        for name, other in zip(COLUMNS, changed, strict=True)
    ]
    reasons = [reason for reason in reasons if reason.effect]
    return sorted(reasons, key=lambda reason: -abs(reason.effect))[:top]
