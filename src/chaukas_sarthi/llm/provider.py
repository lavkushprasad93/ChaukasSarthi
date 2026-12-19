"""Language models behind one small interface.

Incidents hold real host names, accounts and commands, so the only model service supported runs on
this computer. Without a provider, summaries come from a template.
"""

import hashlib
import json
import os
import time
import urllib.error
import urllib.request
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit

DEFAULT_MODEL = "qwen3.5:4b-q4_K_M"
DEFAULT_URL = "http://127.0.0.1:11434"
TIMEOUT_SECONDS = 300
# The default model and this context just fit into 4 GB of video memory. Without num_gpu, Ollama
# leaves half of the model to the processor, which is several times slower.
OPTIONS = {"temperature": 0, "seed": 0, "num_ctx": 6144, "num_predict": 900, "num_gpu": 99}

Message = dict[str, str]
JsonSchema = dict[str, Any]


class ProviderError(Exception):
    """The model gave no answer. Callers fall back to the template."""


class Provider(Protocol):
    name: str

    def generate(self, messages: Sequence[Message], schema: JsonSchema) -> str:
        """The model's answer, which should be JSON that fits `schema`. It is not checked here."""
        ...


class OllamaProvider:
    """A local model served by Ollama (https://ollama.com)."""

    def __init__(self, model: str = DEFAULT_MODEL, url: str = DEFAULT_URL) -> None:
        parts = urlsplit(url)
        if parts.scheme != "http" or parts.hostname not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError(f"log data must stay on this computer, so {url} is not allowed")
        if "cloud" in model.lower():
            raise ValueError(f"{model} runs on Ollama's servers, and log data must stay here")
        self.name = model
        self._url = url.rstrip("/") + "/api/chat"
        # A proxy from the environment could send the request to another computer.
        self._open = urllib.request.build_opener(urllib.request.ProxyHandler({})).open

    def generate(self, messages: Sequence[Message], schema: JsonSchema) -> str:
        body = {
            "model": self.name,
            "messages": list(messages),
            "format": schema,
            "stream": False,
            "think": False,
            "options": OPTIONS,
        }
        request = urllib.request.Request(  # noqa: S310 - the URL is checked above
            self._url, json.dumps(body).encode(), {"Content-Type": "application/json"}
        )
        try:
            with self._open(request, timeout=TIMEOUT_SECONDS) as response:
                return json.load(response)["message"]["content"]
        except (OSError, ValueError, KeyError, TypeError) as exc:
            detail = exc.read().decode(errors="replace")[:200] if _has_body(exc) else str(exc)
            raise ProviderError(f"Ollama gave no answer: {detail}") from exc


def _has_body(exc: Exception) -> bool:
    return isinstance(exc, urllib.error.HTTPError)


class RecordedProvider:
    """Replays answers from a file, so that results can be checked without a model.

    With `live`, a missing answer is requested and added to the file.
    """

    def __init__(self, name: str, path: Path, live: Provider | None = None) -> None:
        self.name = name
        self.used: set[str] = set()
        self._path = path
        self._live = live
        lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
        self._rows = {row["request"]: row for row in map(json.loads, lines)}

    def generate(self, messages: Sequence[Message], schema: JsonSchema) -> str:
        request = json.dumps([self.name, list(messages), schema], sort_keys=True)
        key = hashlib.sha256(request.encode()).hexdigest()
        self.used.add(key)
        if key not in self._rows:
            if self._live is None:
                raise ProviderError("no recorded answer; run `make summaries`")
            started = time.monotonic()
            answer = self._live.generate(messages, schema)
            seconds = round(time.monotonic() - started, 1)
            self._rows[key] = {"request": key, "answer": answer, "seconds": seconds}
            with self._path.open("a", encoding="utf-8", newline="\n") as file:
                file.write(json.dumps(self._rows[key]) + "\n")
        return self._rows[key]["answer"]

    def seconds(self) -> list[float]:
        """How long the model took for each answer used."""
        return [self._rows[key]["seconds"] for key in sorted(self.used)]

    def drop_unused(self) -> None:
        """Remove answers to requests that are no longer made."""
        rows = [
            json.dumps(row) + "\n" for key, row in sorted(self._rows.items()) if key in self.used
        ]
        self._path.write_text("".join(rows), encoding="utf-8", newline="\n")


def provider_from_environment(environment: Mapping[str, str] = os.environ) -> Provider | None:
    """CHAUKAS_LLM is `ollama` (default) or `off`.

    CHAUKAS_LLM_MODEL and CHAUKAS_LLM_URL choose another model or port.
    """
    match environment.get("CHAUKAS_LLM", "ollama"):
        case "off":
            return None
        case "ollama":
            return OllamaProvider(
                environment.get("CHAUKAS_LLM_MODEL", DEFAULT_MODEL),
                environment.get("CHAUKAS_LLM_URL", DEFAULT_URL),
            )
        case other:
            raise ValueError(f"CHAUKAS_LLM must be 'ollama' or 'off', not '{other}'")
