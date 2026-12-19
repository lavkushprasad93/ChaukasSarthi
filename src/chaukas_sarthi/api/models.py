"""What the API returns. `ui/src/api.ts` holds the same shapes for the dashboard."""

from typing import Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict

from chaukas_sarthi.schema import Incident, IncidentSummary, Severity, TechniqueId

Split = Literal["dev", "test", "campaign", "lab"]


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True)


class Status(_Model):
    """What the server has loaded."""

    # "campaign": only the incidents that are committed with the repository.
    data: Literal["full", "campaign"]
    incidents: int
    alerts: int
    hidden_alerts: int
    threshold: float
    # None if CHAUKAS_LLM is off. Whether the model answers is only known after asking it.
    language_model: str | None


class IncidentRow(_Model):
    """One incident in the queue."""

    incident_id: str
    title: str
    host: str
    start: AwareDatetime
    end: AwareDatetime
    severity: Severity
    score: float
    shown: bool
    alerts: int
    # The highest severity seen for each tactic.
    tactics: dict[str, Severity]
    recording: str
    split: Split


class IncidentPage(_Model):
    total: int
    items: tuple[IncidentRow, ...]


class IncidentDetail(_Model):
    """An incident with its summary.

    With several alerts, `summary` comes from the template and the language model's text is only a
    `draft`, because such texts often connect real names wrongly.
    """

    row: IncidentRow
    incident: Incident
    hidden_alerts: tuple[str, ...]
    summary: IncidentSummary
    draft: IncidentSummary | None


class AlertRow(_Model):
    """One alert in the alert list."""

    alert_id: str
    incident_id: str
    time: AwareDatetime
    title: str
    severity: Severity
    techniques: tuple[TechniqueId, ...]
    host: str
    user: str | None
    description: str
    score: float
    shown: bool
    split: Split


class AlertPage(_Model):
    total: int
    items: tuple[AlertRow, ...]


class TechniqueCell(_Model):
    """One technique under one tactic."""

    technique: TechniqueId
    name: str
    rules: tuple[str, ...]
    alerts: int


class TacticRow(_Model):
    tactic: str
    techniques: tuple[TechniqueCell, ...]
