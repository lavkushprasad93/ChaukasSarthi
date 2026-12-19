import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from test_llm.llm_cases import answer, entry, make_incident

from chaukas_sarthi.api.main import create_app
from chaukas_sarthi.api.store import DataMissing, Store
from chaukas_sarthi.llm.provider import Message, ProviderError
from chaukas_sarthi.llm.summarise import summarise
from chaukas_sarthi.schema import Incident, IncidentSummary

ROOT = Path(__file__).resolve().parents[2]
EVENT = {
    "raw_ref": "lsass dump.evtx#1",
    "timestamp": "2024-05-01T10:01:00Z",
    "timestamp_source": "recorded",
    "host": "WEB01.corp.local",
    "event_id": 7045,
    "service_name": "Updater\u2028",
}


class FakeModel:
    name = "fake"

    def __init__(self, reply: dict[str, Any] | None) -> None:
        self.reply = reply

    def generate(self, messages: Sequence[Message], schema: dict[str, Any]) -> str:
        if self.reply is None:
            raise ProviderError("Ollama gave no answer: connection refused")
        return json.dumps(self.reply)


def renamed(incident: Incident, **changes: Any) -> Incident:  # noqa: ANN401
    return Incident.model_validate({**incident.model_dump(), **changes})


SEVERAL = make_incident()
SINGLE = renamed(
    make_incident(entry(5, alert_id="b1", severity="low", score=1.2)),
    incident_id="i2",
    host="PC7",
)
HIDDEN = renamed(
    make_incident(entry(9, alert_id="c1", severity="low", score=1.0)), incident_id="i3", host="PC8"
)


@pytest.fixture
def evidence(tmp_path: Path) -> Path:
    path = tmp_path / "evidence.jsonl"
    path.write_text(json.dumps(EVENT, ensure_ascii=False) + "\n", encoding="utf-8")
    return path


def client(
    model: FakeModel | None = None,
    evidence: Path | None = None,
    drafts: Sequence[IncidentSummary] = (),
) -> TestClient:
    store = Store(
        [("rec:a", "test", HIDDEN), ("rec:a", "test", SEVERAL), ("rec:b", "dev", SINGLE)],
        threshold=1.2,
        drafts=drafts,
        evidence=evidence,
    )
    app = create_app(store, model, dashboard=Path("no such folder"))
    return TestClient(app, base_url="http://127.0.0.1:8000")


def ids(page: dict[str, Any], key: str) -> list[str]:
    return [item[key] for item in page["items"]]


def test_status_counts_what_is_loaded() -> None:
    assert client(FakeModel(None)).get("/api/status").json() == {
        "data": "full",
        "incidents": 3,
        "alerts": 4,
        "hidden_alerts": 1,
        "threshold": 1.2,
        "language_model": "fake",
    }


def test_queue_is_ordered_and_hides_what_is_below_the_threshold() -> None:
    api = client()
    page = api.get("/api/incidents").json()
    assert ids(page, "incident_id") == ["i1", "i2"]
    assert page["items"][0]["tactics"] == {"persistence": "medium", "credential-access": "high"}
    assert page["items"][0]["title"] == "LSASS Process Memory Access on WEB01.corp.local"
    everything = api.get("/api/incidents", params={"hidden": True}).json()
    assert ids(everything, "incident_id") == ["i1", "i2", "i3"]
    second = api.get("/api/incidents", params={"hidden": True, "limit": 1, "offset": 1}).json()
    assert second["total"] == 3
    assert ids(second, "incident_id") == ["i2"]


@pytest.mark.parametrize(
    ("query", "expected"),
    [
        ({"severity": ["low"]}, ["i2"]),
        ({"severity": ["low", "high"]}, ["i1", "i2"]),
        ({"split": "dev"}, ["i2"]),
        ({"q": "web01 lsass"}, ["i1"]),
        ({"q": "nothing"}, []),
    ],
)
def test_queue_filters(query: dict[str, Any], expected: list[str]) -> None:
    page = client().get("/api/incidents", params=query).json()
    assert ids(page, "incident_id") == expected
    assert page["total"] == len(expected)


@pytest.mark.parametrize(
    ("query", "expected"),
    [
        ({}, ["a2", "a1", "b1"]),
        ({"sort": "time"}, ["b1", "a2", "a1"]),
        ({"technique": "T1003.001"}, ["a2"]),
        ({"q": "ALICE upd.exe"}, ["a1", "b1"]),
        ({"hidden": True, "severity": "low"}, ["b1", "c1"]),
    ],
)
def test_alert_filters(query: dict[str, Any], expected: list[str]) -> None:
    assert ids(client().get("/api/alerts", params=query).json(), "alert_id") == expected


@pytest.mark.parametrize(
    "query",
    [{"limit": 0}, {"limit": 501}, {"offset": -1}, {"severity": "awful"}, {"q": "x" * 201}],
)
def test_bad_queries_are_refused(query: dict[str, Any]) -> None:
    assert client().get("/api/alerts", params=query).status_code == 422


def test_the_rounded_threshold_still_shows_the_alert_it_came_from() -> None:
    store = Store([], threshold=1.094559)
    assert store.is_shown(1.0945587)
    assert not store.is_shown(1.0945584)


def test_several_alerts_get_the_template_and_a_draft_below() -> None:
    draft = summarise(SEVERAL, FakeModel(answer())).summary
    assert draft.source == "llm"
    found = client(drafts=[draft]).get("/api/incidents/i1").json()
    assert found["summary"]["source"] == "template"
    assert found["draft"]["source"] == "llm"
    assert [e["alert_id"] for e in found["incident"]["timeline"]] == ["a1", "a2"]


def test_one_alert_gets_the_model_summary_alone() -> None:
    draft = summarise(SEVERAL, FakeModel(answer())).summary.model_copy(update={"incident_id": "i2"})
    found = client(drafts=[draft]).get("/api/incidents/i2").json()
    assert found["summary"]["source"] == "llm"
    assert found["draft"] is None


def test_hidden_alerts_are_marked() -> None:
    assert client().get("/api/incidents/i3").json()["hidden_alerts"] == ["c1"]


def test_unknown_things_are_404(evidence: Path) -> None:
    api = client(FakeModel(answer()), evidence)
    assert api.get("/api/incidents/nope").status_code == 404
    assert api.post("/api/incidents/nope/draft").status_code == 404
    assert api.get("/api/nope").status_code == 404
    assert api.get("/api/events", params={"ref": "../../secret"}).status_code == 404


def test_event_is_found_by_its_evidence_id(evidence: Path) -> None:
    found = client(evidence=evidence).get("/api/events", params={"ref": EVENT["raw_ref"]})
    assert found.json()["service_name"] == EVENT["service_name"]


def test_missing_log_records_say_what_to_do() -> None:
    found = client().get("/api/events", params={"ref": "a#1"})
    assert found.status_code == 503
    assert "make eval" in found.json()["detail"]


def test_a_draft_is_written_and_kept() -> None:
    api = client(FakeModel(answer()))
    written = api.post("/api/incidents/i1/draft")
    assert written.status_code == 200
    assert written.json()["draft"]["title"] == answer()["title"]
    assert api.get("/api/incidents/i1").json() == written.json()


@pytest.mark.parametrize(
    ("model", "status", "text"),
    [
        (None, 503, "CHAUKAS_LLM=off"),
        (FakeModel(None), 503, "connection refused"),
        (FakeModel(answer(title="Mallory stole the keys of EVIL99")), 422, "did not match"),
    ],
)
def test_no_draft_without_a_checked_answer(model: FakeModel | None, status: int, text: str) -> None:
    api = client(model)
    refused = api.post("/api/incidents/i1/draft")
    assert refused.status_code == status
    assert text in refused.json()["detail"]
    assert api.get("/api/incidents/i1").json()["draft"] is None


def test_other_websites_cannot_use_the_api() -> None:
    api = client(FakeModel(answer()))
    for origin in ("https://evil.example", "null", "http://127.0.0.1.evil.example"):
        refused = api.post("/api/incidents/i1/draft", headers={"Origin": origin})
        assert refused.status_code == 403
    allowed = api.post("/api/incidents/i1/draft", headers={"Origin": "http://127.0.0.1:8000"})
    assert allowed.status_code == 200
    assert api.get("/api/status", headers={"Host": "evil.example"}).status_code == 400


def test_responses_forbid_foreign_scripts() -> None:
    headers = client().get("/api/status").headers
    assert headers["content-security-policy"].startswith("default-src 'self'")
    assert "access-control-allow-origin" not in headers


def test_heatmap_lists_every_tactic_and_rule() -> None:
    rows = client().get("/api/techniques").json()
    assert len(rows) == 14
    cells = {(row["tactic"], cell["technique"]): cell for row in rows for cell in row["techniques"]}
    assert cells["credential-access", "T1003.001"]["alerts"] == 1
    assert cells["credential-access", "T1003.001"]["name"] == "LSASS Memory"
    assert cells["persistence", "T1543.003"]["alerts"] == 3
    rules = {rule for cell in cells.values() for rule in cell["rules"]}
    assert len(rules) == 42


def test_dashboard_is_served_next_to_the_api(tmp_path: Path) -> None:
    (tmp_path / "index.html").write_text("<p>dashboard</p>", encoding="utf-8")
    app = create_app(Store([], threshold=1), dashboard=tmp_path)
    api = TestClient(app, base_url="http://localhost")
    assert "dashboard" in api.get("/").text
    assert api.get("/api/status").json()["incidents"] == 0
    assert api.get("/../pyproject.toml").status_code == 404


def test_a_fresh_clone_shows_the_committed_campaign(tmp_path: Path) -> None:
    (tmp_path / "reports").mkdir()
    for name in ("incidents.json", "summaries.json", "campaign_timelines.json"):
        text = (ROOT / "reports" / name).read_text(encoding="utf-8")
        (tmp_path / "reports" / name).write_text(text, encoding="utf-8")
    store = Store.from_files(tmp_path)
    assert store.data == "campaign"
    assert len(store.rows) == 5
    assert all(row.shown for row in store.rows)
    assert all(store.incident(row.incident_id).draft for row in store.rows)


def test_missing_reports_name_the_command(tmp_path: Path) -> None:
    with pytest.raises(DataMissing, match="make eval"):
        Store.from_files(tmp_path)
