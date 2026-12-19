"""The trained ranking model: scores alerts, and is saved to and loaded from disk."""

from collections.abc import Sequence
from dataclasses import dataclass, fields
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from numpy.typing import NDArray

from chaukas_sarthi.features.build import AlertFeatures

CATEGORICAL = ("rule", "tactic", "program_folder", "user_type")
# How busy the computer was. Most training recordings show one technique, so a model learns from
# these that many alerts close together are noise. In a longer attack they mean the opposite.
NEARBY = ("alerts_nearby", "tactics_nearby", "same_rule_nearby")
NUMERIC = tuple(f.name for f in fields(AlertFeatures) if f.name not in (*CATEGORICAL, *NEARBY))
COLUMNS = CATEGORICAL + NUMERIC


def to_matrix(features: Sequence[AlertFeatures], columns: Sequence[str] = COLUMNS) -> NDArray[Any]:
    """One row per alert, one column per name. Missing numbers become NaN."""
    matrix = np.empty((len(features), len(columns)), dtype=object)
    for row, item in enumerate(features):
        for column, name in enumerate(columns):
            value = getattr(item, name)
            matrix[row, column] = value if name in CATEGORICAL or value is not None else np.nan
    return matrix


def severity_first(matrix: NDArray[Any], probabilities: NDArray[np.float64]) -> NDArray[np.float64]:
    """The score of each alert: its severity (0 to 4) plus its probability.

    The model therefore orders alerts of one severity, and never puts an alert below one that is
    less severe.
    """
    return matrix[:, COLUMNS.index("severity")].astype(float) + probabilities


@dataclass(frozen=True)
class TriageModel:
    """A fitted classifier and what is needed to use and check it."""

    classifier: Any
    # A typical value for each column, which explanations compare with.
    reference: tuple[Any, ...]
    # Scores of the training alerts from models that did not see their group.
    held_out_scores: dict[str, float]
    training_groups: frozenset[str]

    def score(self, features: Sequence[AlertFeatures]) -> list[float]:
        """Severity plus the estimated probability that the alert is a true positive."""
        return self.score_matrix(to_matrix(features))

    def score_matrix(self, matrix: NDArray[Any]) -> list[float]:
        if not len(matrix):
            return []
        # Rounded, so that tiny differences between computers cannot change the order.
        probabilities = self.classifier.predict_proba(matrix)[:, 1]
        return [round(float(s), 9) for s in severity_first(matrix, probabilities)]


def save_model(model: TriageModel, path: Path) -> None:
    joblib.dump(model, path)


def load_model(path: Path) -> TriageModel:
    """Load a model written by `make train`. Never open a model file from someone else: loading
    one can run code."""
    return joblib.load(path)
