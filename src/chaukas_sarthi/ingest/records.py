"""Reader output, before normalisation."""

from dataclasses import dataclass
from datetime import datetime
from typing import Literal


@dataclass(frozen=True, slots=True)
class RawRecord:
    """A parsed log record with its data fields still under their source names."""

    raw_ref: str
    timestamp: datetime
    timestamp_source: Literal["recorded", "inferred", "assumed_utc"]
    host: str
    event_id: int
    channel: str | None
    provider: str | None
    data: dict[str, str]


@dataclass(frozen=True, slots=True)
class IngestError:
    """A source record that could not be read. Reported, never silently dropped."""

    raw_ref: str
    reason: str
