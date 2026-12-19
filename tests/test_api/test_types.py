"""The dashboard describes the API's answers again in TypeScript. Both must name the same fields."""

import re
from pathlib import Path

import pytest
from pydantic import BaseModel

from chaukas_sarthi import schema
from chaukas_sarthi.api import models

TYPES = (Path(__file__).resolve().parents[2] / "ui" / "src" / "api.ts").read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "model",
    [
        models.Status,
        models.IncidentRow,
        models.IncidentDetail,
        models.AlertRow,
        models.TechniqueCell,
        models.TacticRow,
        schema.Incident,
        schema.TimelineEntry,
        schema.IncidentSummary,
        schema.SummaryEvent,
    ],
)
def test_same_fields(model: type[BaseModel]) -> None:
    body = re.search(rf"export interface {model.__name__} \{{\n(.*?)\n\}}", TYPES, re.DOTALL)
    assert body
    assert set(re.findall(r"^  (\w+):", body[1], re.MULTILINE)) == set(model.model_fields)
