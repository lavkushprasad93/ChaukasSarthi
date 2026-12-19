"""Event, Alert and Incident models shared by every pipeline stage."""

from enum import StrEnum
from typing import Annotated, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

TechniqueId = Annotated[str, Field(pattern=r"^T\d{4}(\.\d{3})?$")]


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class Severity(StrEnum):
    """Sigma rule levels."""

    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Event(_Model):
    """One log record in the common schema. Absent values are None, never "" or "-"."""

    raw_ref: str = Field(min_length=1, description="Unique evidence ID, e.g. 'file.evtx#12'.")
    timestamp: AwareDatetime
    timestamp_source: Literal["recorded", "inferred", "assumed_utc"] = Field(
        description="Whether UTC was in the record, derived from its file, or only assumed."
    )
    host: str = Field(min_length=1)
    event_id: int = Field(ge=0)
    channel: str | None = None
    provider: str | None = None

    user: str | None = Field(None, description="Acting account; for logons, the account logged on.")
    target_user: str | None = None
    group_name: str | None = None
    logon_type: int | None = None
    logon_id: str | None = None

    process_image: str | None = None
    process_id: int | None = None
    process_commandline: str | None = None
    parent_image: str | None = None
    parent_process_id: int | None = None
    parent_commandline: str | None = None
    target_image: str | None = None
    granted_access: str | None = None
    image_loaded: str | None = None
    hashes: str | None = None

    target_filename: str | None = None
    registry_key: str | None = None
    registry_value: str | None = None
    service_name: str | None = None
    service_image: str | None = None
    task_name: str | None = None
    script_block: str | None = None

    src_ip: str | None = None
    src_port: int | None = None
    dst_ip: str | None = None
    dst_port: int | None = None

    fields: dict[str, str] = Field(
        default_factory=dict, description="Every original data field under its source name."
    )


class Alert(_Model):
    """A detection rule match, pointing at the events that triggered it."""

    alert_id: str = Field(min_length=1)
    rule_id: str = Field(min_length=1)
    rule_title: str
    severity: Severity
    techniques: tuple[TechniqueId, ...] = ()
    tactics: tuple[str, ...] = ()
    timestamp: AwareDatetime
    host: str
    user: str | None = None
    evidence: tuple[str, ...] = Field(min_length=1, description="raw_ref of each matching event.")


class TimelineEntry(_Model):
    """One alert of an incident."""

    time: AwareDatetime
    alert_id: str = Field(min_length=1)
    title: str
    severity: Severity
    techniques: tuple[TechniqueId, ...] = ()
    tactics: tuple[str, ...] = ()
    score: float = Field(
        description="Severity (0 to 4) plus the model's estimated probability of an attack."
    )
    user: str | None = None
    description: str = Field(description="What the first evidence event recorded.")
    evidence: tuple[str, ...] = Field(min_length=1, description="raw_ref of each matching event.")


class Incident(_Model):
    """Alerts on one host that are close in time."""

    incident_id: str = Field(min_length=1)
    host: str
    users: tuple[str, ...] = ()
    start: AwareDatetime
    end: AwareDatetime
    severity: Severity
    score: float = Field(description="The highest alert score.")
    techniques: tuple[TechniqueId, ...] = ()
    tactics: tuple[str, ...] = Field((), description="In ATT&CK order.")
    timeline: tuple[TimelineEntry, ...] = Field(min_length=1, description="In time order.")


class SummaryEvent(_Model):
    """One step of a summary, tied to one alert of the incident."""

    time: AwareDatetime
    evidence: str = Field(min_length=1, description="raw_ref of the event.")
    description: str


class IncidentSummary(_Model):
    """A summary for an analyst. Every fact in it was checked against the incident."""

    incident_id: str = Field(min_length=1)
    source: Literal["llm", "template"]
    title: str
    severity: Severity
    summary: str
    timeline: tuple[SummaryEvent, ...] = Field(min_length=1)
    attack_techniques: tuple[TechniqueId, ...] = ()
    recommended_actions: tuple[str, ...] = Field(min_length=1)
    confidence: Literal["low", "medium", "high"] | None = Field(
        None, description="The language model's own estimate, which cannot be checked."
    )
    evidence: tuple[str, ...] = Field(min_length=1, description="raw_ref of each cited event.")
