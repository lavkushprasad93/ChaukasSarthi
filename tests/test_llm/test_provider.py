"""Ollama requests against a small local server, recorded answers, and settings."""

import json
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from test_llm.llm_cases import FakeProvider

from chaukas_sarthi.llm.provider import (
    OllamaProvider,
    ProviderError,
    RecordedProvider,
    provider_from_environment,
)

MESSAGES = [{"role": "user", "content": "hello"}]


@pytest.fixture
def server() -> Iterator[HTTPServer]:
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            httpd.requests.append((self.path, body))
            status, reply = httpd.reply
            self.send_response(status)
            self.end_headers()
            self.wfile.write(reply.encode())

        def log_message(self, *args: object) -> None:
            pass

    httpd = HTTPServer(("127.0.0.1", 0), Handler)
    httpd.requests, httpd.reply = [], (200, '{"message": {"content": "answer"}}')
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield httpd
    httpd.shutdown()
    httpd.server_close()


def test_ollama_request(server: HTTPServer, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:1")
    provider = OllamaProvider("m", f"http://127.0.0.1:{server.server_port}/")
    assert provider.generate(MESSAGES, {"type": "object"}) == "answer"
    ((path, body),) = server.requests
    assert path == "/api/chat"
    assert (body["model"], body["messages"], body["format"]) == ("m", MESSAGES, {"type": "object"})
    assert body["options"]["temperature"] == 0


@pytest.mark.parametrize(
    "reply", [(404, '{"error": "model not found"}'), (200, "not json"), (200, "{}"), (200, "[]")]
)
def test_ollama_failures(server: HTTPServer, reply: tuple[int, str]) -> None:
    server.reply = reply
    provider = OllamaProvider("m", f"http://127.0.0.1:{server.server_port}")
    with pytest.raises(ProviderError, match="model not found" if reply[0] == 404 else "no answer"):
        provider.generate(MESSAGES, {})


def test_ollama_not_running() -> None:
    with pytest.raises(ProviderError):
        OllamaProvider("m", "http://127.0.0.1:9").generate(MESSAGES, {})


@pytest.mark.parametrize(
    "url", ["http://example.com:11434", "http://127.0.0.1.example.com", "file:///etc/passwd"]
)
def test_log_data_may_not_leave_the_computer(url: str) -> None:
    with pytest.raises(ValueError, match="must stay on this computer"):
        OllamaProvider("m", url)
    with pytest.raises(ValueError, match="Ollama's servers"):
        OllamaProvider("big-model:cloud")


def test_settings() -> None:
    assert provider_from_environment({"CHAUKAS_LLM": "off"}) is None
    assert provider_from_environment({"CHAUKAS_LLM_MODEL": "m"}).name == "m"
    with pytest.raises(ValueError, match="CHAUKAS_LLM must be"):
        provider_from_environment({"CHAUKAS_LLM": "cloud"})


def test_recorded_answers(tmp_path: Path) -> None:
    path = tmp_path / "answers.jsonl"
    with pytest.raises(ProviderError, match="make summaries"):
        RecordedProvider("m", path).generate(MESSAGES, {})
    live = FakeProvider("one", "two")
    assert RecordedProvider("m", path, live).generate(MESSAGES, {}) == "one"
    replay = RecordedProvider("m", path, live)
    assert replay.generate(MESSAGES, {}) == "one"
    assert replay.generate(MESSAGES, {"other": 1}) == "two"
    assert len(live.calls) == 2
    again = RecordedProvider("m", path)
    again.generate(MESSAGES, {})
    again.drop_unused()
    assert len(path.read_text(encoding="utf-8").splitlines()) == 1
    # Another model's answers are not mixed in.
    with pytest.raises(ProviderError):
        RecordedProvider("n", path).generate(MESSAGES, {})
