"""Writes a summary of an incident with a language model, or with a template if that fails."""

import json
import unicodedata
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from importlib.resources import files
from typing import Any

from chaukas_sarthi.features.build import SEVERITY_RANK
from chaukas_sarthi.llm.actions import ACTIONS, actions_for
from chaukas_sarthi.llm.provider import Message, Provider, ProviderError
from chaukas_sarthi.llm.techniques import TECHNIQUE_NAMES
from chaukas_sarthi.llm.verify import TIME_FORMAT, Draft, Facts, draft_schema, verify, word_runs
from chaukas_sarthi.schema import Incident, IncidentSummary, SummaryEvent, TimelineEntry

# Larger incidents are cut to their most urgent alerts, so that the prompt stays small.
MAX_ALERTS = 12
MAX_DESCRIPTION = 400
NO_ACCOUNT = "not recorded"
ATTEMPTS = 2
SYSTEM_PROMPT = (files("chaukas_sarthi.llm") / "prompts" / "summary.md").read_text(encoding="utf-8")


@dataclass(frozen=True)
class Result:
    """A summary and how it came about."""

    summary: IncidentSummary
    # The problems of each rejected answer.
    rejected: tuple[tuple[str, ...], ...] = ()
    # Why the model gave no answer.
    error: str | None = None
    # Every answer as the model wrote it, the rejected ones too.
    answers: tuple[str, ...] = ()


def summarise(incident: Incident, provider: Provider | None) -> Result:
    """Ask the model, check its answer, let it try again once, then use the template."""
    facts, shown = prepare(incident)
    if provider is None:
        return Result(template_summary(incident, facts))
    messages = first_messages(shown)
    schema = draft_schema(facts)
    rejected: list[tuple[str, ...]] = []
    answers: list[str] = []
    for _ in range(ATTEMPTS):
        try:
            answer = provider.generate(messages, schema)
        except ProviderError as exc:
            template = template_summary(incident, facts)
            return Result(template, tuple(rejected), str(exc), tuple(answers))
        answers.append(answer)
        draft, problems = verify(answer, facts)
        if draft and not problems:
            finished = _finish(incident, facts, draft)
            return Result(finished, tuple(rejected), answers=tuple(answers))
        rejected.append(tuple(problems))
        messages = [
            *messages,
            {"role": "assistant", "content": answer},
            {"role": "user", "content": _correction(problems)},
        ]
    return Result(template_summary(incident, facts), tuple(rejected), answers=tuple(answers))


def prepare(incident: Incident) -> tuple[Facts, dict[str, Any]]:
    """The facts an answer is checked against, and the same facts as shown to the model.

    Alerts get short IDs. Real evidence IDs hold file names, and in the public datasets those give
    away the attack.
    """
    ranked = sorted(incident.timeline, key=lambda entry: -entry.score)[:MAX_ALERTS]
    chosen = {entry.alert_id for entry in ranked}
    entries = {
        f"E{number}": entry
        for number, entry in enumerate((e for e in incident.timeline if e.alert_id in chosen), 1)
    }
    alerts = [_shown(evidence_id, entry) for evidence_id, entry in entries.items()]
    techniques = sorted({t for entry in entries.values() for t in entry.techniques})
    shown = {
        "computer": clean(incident.host),
        "severity": incident.severity,
        "start": incident.start.strftime(TIME_FORMAT),
        "end": incident.end.strftime(TIME_FORMAT),
        "accounts": sorted({a["account"] for a in alerts} - {NO_ACCOUNT}),
        "techniques": {t: TECHNIQUE_NAMES.get(t, t) for t in techniques},
        "alert_count": len(incident.timeline),
        "alerts_not_shown": len(incident.timeline) - len(entries),
        "alerts": alerts,
    }
    context = " ".join(_texts({k: v for k, v in shown.items() if k not in ("alerts", "accounts")}))
    # The full names are allowed as well.
    full = {i: clean(entry.user or "") for i, entry in entries.items()}
    entry_text = {
        alert["event_id"]: f"{context} {full[alert['event_id']]} {' '.join(_texts(alert))}"
        for alert in alerts
    }
    facts = Facts(
        entries=entries,
        severity=incident.severity,
        techniques=frozenset(techniques),
        tactics=frozenset(t for entry in entries.values() for t in entry.tactics),
        accounts=frozenset(account.lower() for account in shown["accounts"]),
        prose=_prose(entries.values()) - word_runs(" ".join(e.title for e in entries.values())),
        text=" ".join([*_texts(shown), *full.values()]),
        entry_text=entry_text,
    )
    return facts, shown


def _prose(entries: Iterable[TimelineEntry]) -> frozenset[str]:
    """Plain sentences in commands and scripts, which no program needs."""
    runs: set[str] = set()
    for entry in entries:
        _, _, command = clean(entry.description).partition("; command: ")
        _, _, script = clean(entry.description).partition("; script: ")
        runs |= word_runs(command) | word_runs(script)
    return frozenset(runs)


def _shown(evidence_id: str, entry: TimelineEntry) -> dict[str, Any]:
    # "service program" reads as if it had installed the service.
    description = clean(entry.description).replace("; service program: ", "; service runs: ")
    if len(description) > MAX_DESCRIPTION:
        description = description[:MAX_DESCRIPTION] + "..."
    shown = {
        "event_id": evidence_id,
        "time": entry.time.strftime(TIME_FORMAT),
        "alert": entry.title,
        "severity": entry.severity,
        "techniques": list(entry.techniques),
        "tactics": [tactic.replace("-", " ") for tactic in entry.tactics],
        "matching_events": len(entry.evidence),
        "log_text": description,
        "account": NO_ACCOUNT,
    }
    if entry.user:
        # Small models misspell names that hold a backslash.
        *domain, shown["account"] = clean(entry.user).rsplit("\\", 1)
        if domain:
            shown["account_domain"] = domain[0]
    return shown


def clean(text: str) -> str:
    """Remove control and invisible characters, which can hide text from a reader."""
    kept = (" " if unicodedata.category(c) == "Cc" else c for c in text)
    return " ".join("".join(c for c in kept if unicodedata.category(c) != "Cf").split())


def _texts(value: Any) -> list[str]:  # noqa: ANN401
    """Every key and value in a JSON structure as text."""
    if isinstance(value, dict):
        return [text for key, item in value.items() for text in [key, *_texts(item)]]
    if isinstance(value, list):
        return [text for item in value for text in _texts(item)]
    return [] if value is None else [str(value)]


def first_messages(shown: dict[str, Any]) -> list[Message]:
    # Without "<", text from a log cannot close the surrounding tag.
    data = json.dumps(shown).replace("<", "\\u003c")
    return [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": f"<log_data>\n{data}\n</log_data>\n\nSummarise this incident."},
    ]


def _correction(problems: Sequence[str]) -> str:
    listed = "\n".join(f"- {clean(problem)[:200]}" for problem in problems[:10])
    return (
        f"A checker rejected your answer:\n{listed}\n\n"
        "Write the whole answer again without these problems. Leave out what you cannot copy"
        " from the incident."
    )


def _finish(incident: Incident, facts: Facts, draft: Draft) -> IncidentSummary:
    cited = {*draft.evidence_ids, *(event.event_id for event in draft.timeline)}
    return IncidentSummary(
        incident_id=incident.incident_id,
        source="llm",
        title=draft.title,
        severity=incident.severity,
        summary=draft.summary,
        timeline=tuple(
            SummaryEvent(
                time=facts.entries[event.event_id].time,
                evidence=facts.entries[event.event_id].evidence[0],
                description=event.description,
            )
            for event in draft.timeline
        ),
        attack_techniques=tuple(sorted(set(draft.attack_techniques))),
        recommended_actions=tuple(ACTIONS[a] for a in dict.fromkeys(draft.recommended_actions)),
        confidence=draft.confidence,
        evidence=tuple(entry.evidence[0] for i, entry in facts.entries.items() if i in cited),
    )


def template_summary(incident: Incident, facts: Facts) -> IncidentSummary:
    """A summary made only of the incident's own fields."""
    tactics = [tactic.replace("-", " ") for tactic in incident.tactics]
    worst = [
        entry for entry in facts.entries.values() if entry.severity == incident.severity
    ] or list(facts.entries.values())
    titles = list(dict.fromkeys(entry.title for entry in worst))
    count = len(incident.timeline)
    accounts = ", ".join(map(clean, incident.users[:3])) or "no known account"
    more = f" and {len(incident.users) - 3} more" if len(incident.users) > 3 else ""
    first = sorted(facts.entries.values(), key=lambda e: (-SEVERITY_RANK[e.severity], -e.score))[:6]
    shown = [entry for entry in facts.entries.values() if entry in first]
    return IncidentSummary(
        incident_id=incident.incident_id,
        source="template",
        title=f"{titles[0]} on {clean(incident.host)}",
        severity=incident.severity,
        summary=(
            f"{count} {'alert' if count == 1 else 'alerts'} on {clean(incident.host)} between"
            f" {incident.start.strftime(TIME_FORMAT)} and {incident.end.strftime(TIME_FORMAT)} UTC,"
            f" involving {accounts}{more}. Most severe: {'; '.join(titles[:3])}."
            + (f" ATT&CK tactics: {', '.join(tactics)}." if tactics else "")
        ),
        timeline=tuple(
            SummaryEvent(
                time=entry.time,
                evidence=entry.evidence[0],
                description=f"{entry.title}: {clean(entry.description)}",
            )
            for entry in shown
        ),
        attack_techniques=incident.techniques,
        recommended_actions=tuple(ACTIONS[name] for name in actions_for(incident.tactics)),
        evidence=tuple(entry.evidence[0] for entry in shown),
    )
