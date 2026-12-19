"""API routes. They read the loaded results; only `write_draft` starts any work."""

from collections.abc import Iterable
from threading import Lock
from typing import Annotated, TypeVar
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from chaukas_sarthi.api.models import (
    AlertPage,
    AlertRow,
    IncidentDetail,
    IncidentPage,
    IncidentRow,
    Split,
    Status,
    TacticRow,
)
from chaukas_sarthi.api.store import DataMissing, Store
from chaukas_sarthi.llm.provider import Provider
from chaukas_sarthi.schema import Event, Severity

Row = TypeVar("Row", IncidentRow, AlertRow)
LOCAL_HOSTS = ("127.0.0.1", "localhost")

Search = Annotated[str, Query(max_length=200)]
Severities = Annotated[list[Severity] | None, Query()]
Limit = Annotated[int, Query(ge=1, le=500)]
Offset = Annotated[int, Query(ge=0)]


def from_this_computer(request: Request) -> None:
    """Refuse requests that another website makes through the user's browser."""
    origin = request.headers.get("origin")
    if origin is not None and urlsplit(origin).hostname not in LOCAL_HOSTS:
        raise HTTPException(403, "Only the dashboard on this computer may do this.")


def build_router(store: Store, provider: Provider | None) -> APIRouter:
    router = APIRouter(prefix="/api")
    writing = Lock()

    @router.get("/status")
    def status() -> Status:
        return Status(
            data=store.data,
            incidents=len(store.rows),
            alerts=len(store.alerts),
            hidden_alerts=sum(not alert.shown for alert in store.alerts),
            threshold=store.threshold,
            language_model=provider.name if provider else None,
        )

    @router.get("/incidents")
    def incidents(
        q: Search = "",
        severity: Severities = None,
        split: Split | None = None,
        hidden: bool = False,
        limit: Limit = 50,
        offset: Offset = 0,
    ) -> IncidentPage:
        """The queue, the most urgent incident first."""
        found = [
            row
            for row in _filter(store.rows, severity, split, hidden)
            if _contains(q, row.title, row.host, row.recording)
        ]
        return IncidentPage(total=len(found), items=tuple(found[offset : offset + limit]))

    @router.get("/incidents/{incident_id}")
    def incident(incident_id: str) -> IncidentDetail:
        return _known(store, incident_id)

    @router.post("/incidents/{incident_id}/draft", dependencies=[Depends(from_this_computer)])
    def write_draft(incident_id: str) -> IncidentDetail:
        """Let the language model describe the incident. Takes about ten seconds."""
        _known(store, incident_id)
        if provider is None:
            raise HTTPException(503, "The language model is turned off (CHAUKAS_LLM=off).")
        # A second request would only wait for the graphics card.
        if not writing.acquire(blocking=False):
            raise HTTPException(409, "Another draft is being written. Try again in a moment.")
        try:
            result = store.write_draft(incident_id, provider)
        finally:
            writing.release()
        if result.error:
            raise HTTPException(503, result.error)
        if result.summary.source != "llm":
            raise HTTPException(422, "The model's text did not match the evidence, twice.")
        return _known(store, incident_id)

    @router.get("/alerts")
    def alerts(
        q: Search = "",
        severity: Severities = None,
        split: Split | None = None,
        technique: Annotated[str | None, Query(max_length=20)] = None,
        hidden: bool = False,
        sort: Annotated[str, Query(pattern="^(score|time)$")] = "score",
        limit: Limit = 50,
        offset: Offset = 0,
    ) -> AlertPage:
        """Single alerts. `sort=time` puts the newest first."""
        found = [
            row
            for row in _filter(store.alerts, severity, split, hidden)
            if (technique is None or technique in row.techniques)
            and _contains(q, row.title, row.host, row.user or "", row.description)
        ]
        found.sort(key=lambda row: row.time, reverse=True)
        if sort == "score":
            found.sort(key=lambda row: -row.score)
        return AlertPage(total=len(found), items=tuple(found[offset : offset + limit]))

    @router.get("/events")
    def event(ref: Annotated[str, Query(min_length=1, max_length=1000)]) -> Event:
        """One log record, by the evidence ID that alerts and summaries cite."""
        try:
            found = store.event(ref)
        except DataMissing as exc:
            raise HTTPException(503, f"{exc} Run `make data` and `make eval`.") from exc
        if found is None:
            raise HTTPException(404, "No alert cites this log record.")
        return found

    @router.get("/techniques")
    def techniques() -> tuple[TacticRow, ...]:
        return store.techniques()

    @router.get("/{path:path}", include_in_schema=False)
    def unknown(path: str) -> None:
        raise HTTPException(404, f"There is no /api/{path}.")

    return router


def _known(store: Store, incident_id: str) -> IncidentDetail:
    found = store.incident(incident_id)
    if found is None:
        raise HTTPException(404, "There is no such incident.")
    return found


def _filter(
    rows: Iterable[Row], severity: list[Severity] | None, split: Split | None, hidden: bool
) -> list[Row]:
    return [
        row
        for row in rows
        if (hidden or row.shown)
        and (not severity or row.severity in severity)
        and (split is None or row.split == split)
    ]


def _contains(query: str, *texts: str) -> bool:
    """Whether every word of the query is in one of the texts."""
    text = "\n".join(texts).lower()
    return all(word in text for word in query.lower().split())
