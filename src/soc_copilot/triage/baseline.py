"""Baseline alert rankings that a trained model has to beat. A higher score is more urgent."""

import math

from soc_copilot.features.build import AlertFeatures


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
