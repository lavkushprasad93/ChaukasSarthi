"""The trained ranking model: scores alerts, and is saved to and loaded from disk."""

from collections.abc import Sequence
from dataclasses import dataclass, fields
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from numpy.typing import NDArray

from soc_copilot.features.build import AlertFeatures

CATEGORICAL = ("rule", "tactic", "program_folder", "user_type")
NUMERIC = tuple(f.name for f in fields(AlertFeatures) if f.name not in CATEGORICAL)
COLUMNS = CATEGORICAL + NUMERIC


def to_matrix(features: Sequence[AlertFeatures]) -> NDArray[Any]:
    """One row per alert, one column per name in COLUMNS. Missing numbers become NaN."""
    matrix = np.empty((len(features), len(COLUMNS)), dtype=object)
    for row, item in enumerate(features):
        for column, name in enumerate(COLUMNS):
            value = getattr(item, name)
            matrix[row, column] = value if name in CATEGORICAL or value is not None else np.nan
    return matrix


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
        """Estimated probability that each alert is a true positive."""
        return self.score_matrix(to_matrix(features))

    def score_matrix(self, matrix: NDArray[Any]) -> list[float]:
        if not len(matrix):
            return []
        # Rounded, so that tiny differences between computers cannot change the order.
        return [round(float(p), 9) for p in self.classifier.predict_proba(matrix)[:, 1]]


def save_model(model: TriageModel, path: Path) -> None:
    joblib.dump(model, path)


def load_model(path: Path) -> TriageModel:
    """Load a model written by `make train`. Never open a model file from someone else: loading
    one can run code."""
    return joblib.load(path)
