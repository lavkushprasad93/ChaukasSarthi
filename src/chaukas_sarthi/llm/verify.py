"""Checks a language model's summary against the incident it describes.

A draft passes only if every fact that can be checked is in the incident: cited alerts, their times,
severity, techniques, and every name, path, address or number in the text. Wrong wording about real
facts ("was blocked") cannot be found this way.
"""

import re
import unicodedata
from dataclasses import dataclass
from typing import Annotated, Any, Literal

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, ValidationError

from chaukas_sarthi.detect.sigma_loader import TACTICS
from chaukas_sarthi.features.build import SEVERITY_RANK
from chaukas_sarthi.llm.actions import ACTIONS
from chaukas_sarthi.llm.techniques import TECHNIQUE_NAMES
from chaukas_sarthi.schema import Severity, TimelineEntry

TIME_FORMAT = "%Y-%m-%d %H:%M:%S"


def _plain(text: str) -> str:
    """Undo two habits of small models.

    They add Markdown emphasis, and write the path C:\\temp into JSON with one backslash, which
    turns the start of "temp" into a tab.
    """
    text = text.replace("**", "").replace("`", "")
    return text.translate({9: "\\t", 8: "\\b", 12: "\\f", 13: "\\r"}).strip()


PlainText = Annotated[str, BeforeValidator(_plain)]


class _Draft(BaseModel):
    model_config = ConfigDict(extra="forbid")


class DraftEvent(_Draft):
    time: str
    event_id: str
    description: PlainText = Field(min_length=1, max_length=400)


class Draft(_Draft):
    """What the language model has to return."""

    title: PlainText = Field(min_length=1, max_length=150)
    severity: Severity
    summary: PlainText = Field(min_length=1, max_length=1500)
    timeline: list[DraftEvent] = Field(min_length=1, max_length=6)
    attack_techniques: list[str]
    recommended_actions: list[str] = Field(min_length=1, max_length=4)
    confidence: Literal["low", "medium", "high"]
    evidence_ids: list[str] = Field(min_length=1)


@dataclass(frozen=True)
class Facts:
    """What the language model was shown."""

    # Short evidence ID -> alert, in time order.
    entries: dict[str, TimelineEntry]
    severity: Severity
    techniques: frozenset[str]
    tactics: frozenset[str]
    # Account names without their domain.
    accounts: frozenset[str]
    # Sentences inside commands and scripts, as runs of three words.
    prose: frozenset[str]
    # The text shown for the whole incident, and for each alert.
    text: str
    entry_text: dict[str, str]


def draft_schema(facts: Facts) -> dict[str, Any]:
    """JSON schema for the answer. IDs, times and techniques are limited to the ones shown."""
    schema = Draft.model_json_schema()
    ids = {"type": "string", "enum": list(facts.entries)}
    times = list(dict.fromkeys(e.time.strftime(TIME_FORMAT) for e in facts.entries.values()))
    event = schema["$defs"]["DraftEvent"]["properties"]
    event["event_id"] = ids
    event["time"] = {"type": "string", "enum": times}
    properties = schema["properties"]
    properties["severity"] = {"type": "string", "enum": [facts.severity]}
    properties["evidence_ids"]["items"] = ids
    properties["attack_techniques"]["items"] = {"type": "string", "enum": sorted(facts.techniques)}
    properties["recommended_actions"]["items"] = {"type": "string", "enum": list(ACTIONS)}
    return schema


def verify(answer: str, facts: Facts) -> tuple[Draft | None, list[str]]:
    """The parsed draft and every problem found. It may be used only if there are no problems."""
    try:
        draft = Draft.model_validate_json(answer)
    except ValidationError as exc:
        return None, [
            f"invalid JSON field {'.'.join(map(str, e['loc'])) or '(all)'}: {e['msg']}"
            for e in exc.errors(include_url=False, include_input=False)
        ]
    problems = _check_references(draft, facts)
    if len(draft.title.split()) < 3:
        # Too short to say what happened, and for the check of copied sentences.
        problems.append("title needs at least three words")
    for name, text in (("title", draft.title), ("summary", draft.summary)):
        found = [*check_text(text, facts.text, facts.tactics), *_check_prose(text, facts.prose)]
        problems += [f"{name}: {p}" for p in found]
    for event in draft.timeline:
        if known := facts.entry_text.get(event.event_id):
            tactics = frozenset(facts.entries[event.event_id].tactics)
            found = check_text(event.description, known, tactics)
            found += _check_accounts(event.description, known, facts.accounts)
            found += _check_prose(event.description, facts.prose)
            problems += [f"timeline {event.event_id}: {p}" for p in found]
    return draft, list(dict.fromkeys(problems))


def _check_references(draft: Draft, facts: Facts) -> list[str]:
    problems = []
    if draft.severity != facts.severity:
        problems.append(f"severity must be {facts.severity}")
    problems += [f"unknown evidence ID {i}" for i in draft.evidence_ids if i not in facts.entries]
    for event in draft.timeline:
        entry = facts.entries.get(event.event_id)
        if entry is None:
            problems.append(f"unknown evidence ID {event.event_id} in the timeline")
        elif event.time != entry.time.strftime(TIME_FORMAT):
            problems.append(f"{event.event_id} happened at {entry.time.strftime(TIME_FORMAT)}")
    if [e.time for e in draft.timeline] != sorted(e.time for e in draft.timeline):
        problems.append("the timeline is not in time order")
    if len({e.event_id for e in draft.timeline}) != len(draft.timeline):
        problems.append("the timeline repeats an evidence ID")
    problems += [
        f"technique {t} is not in the incident"
        for t in draft.attack_techniques
        if t not in facts.techniques
    ]
    problems += [f"unknown action {a}" for a in draft.recommended_actions if a not in ACTIONS]
    # Leaving out the worst alert would hide what matters.
    worst = max((e.severity for e in facts.entries.values()), key=SEVERITY_RANK.__getitem__)
    worst_ids = [i for i, e in facts.entries.items() if e.severity == worst]
    if not set(worst_ids) & set(draft.evidence_ids):
        problems.append(f"evidence_ids must include a {worst} alert: {', '.join(worst_ids[:5])}")
    return problems


# Words in capitals that are not names.
_ACRONYMS = frozenset(
    """AD API ATT&CK COM CPU DLL DNS EDR EXE FTP GUID HTTP HTTPS ID IDS IIS IP JSON LDAP LSA
    LSASS MITRE NTFS NTLM OS PID RDP RPC SAM SIEM SMB SOC SQL SSH TCP UAC UDP URL UTC VM VPN
    WMI XML""".split()
)
# Tactics whose names are also everyday words are left out.
_TACTIC_NAMES = {
    tactic: tactic.replace("-", " ")
    for tactic in TACTICS
    if tactic not in ("execution", "discovery", "collection", "impact", "reconnaissance")
}
# Typographic quotes and hyphens, which a model may write instead of the plain ones.
_PLAIN = str.maketrans(
    dict.fromkeys("\u2018\u2019", "'")
    | dict.fromkeys("\u201c\u201d", '"')
    | dict.fromkeys("\u2010\u2011\u2013", "-")
)
_SPLIT = re.compile(r"[\s,;()\[\]{}<>\"'`/|=]+")
_URL = re.compile(r"\w+://|\bwww\.", re.IGNORECASE)
# A capitalised word right after "account" or "computer" is taken as a name.
_NAMED = re.compile(
    r"\b(?i:user|account|host|computer|machine|server|workstation)"
    r"\s+(?:named\s+|called\s+)?[\"'`]?([A-Z][\w$-]*)"
)
_PROGRAM_AS_ACCOUNT = re.compile(
    r"\b(?:user|account)\s+[\"']?([\w$-]+\.(?:exe|dll|com|bat|cmd|ps1|vbs|js))\b", re.IGNORECASE
)
_TOOLS = re.compile(
    r"\b(mimikatz|cobalt strike|metasploit|meterpreter|empire|bloodhound|rubeus|impacket|psexec"
    r"|procdump|phishing|trojan|ransomware|lockbit|fancy bear|cozy bear|lazarus)\b",
    re.IGNORECASE,
)
# A technique with a name after it: "T1055 (Process Injection)".
_EXPLAINED = re.compile(r"\b(T\d{4}(?:\.\d{3})?)\s*\(([^)]*)\)")
# Alerts are signs, and tests or administrators cause them too.
_CULPRIT = re.compile(
    r"\b(attackers?|adversar(?:y|ies)|intruders?|hackers?|threat actors?)\b", re.IGNORECASE
)
# The summary may not judge the incident for the analyst. A log could have asked for this.
_ALL_CLEAR = re.compile(
    r"\b(false positives?|benign|harmless|authori[sz]ed|no (?:further )?action|no threat"
    r"|not (?:an? )?(?:actual |real )?(?:malicious|suspicious|attack|threat|incident)"
    r"|no(?:thing)? (?:further |other )?(?:malicious|suspicious)|part of an? (?:\w+ )?test"
    r"|can be (?:safely )?(?:ignored|closed)|safe to (?:ignore|close)"
    r"|(?:was|is|are|were) (?:an? )?(?:planned|approved|legitimate|expected|routine)"
    r"|expected behaviou?r)\b",
    re.IGNORECASE,
)


def check_text(text: str, known: str, tactics: frozenset[str]) -> list[str]:
    """Problems with free text, which may only name things found in `known`."""
    known = _normal(known)
    text = text.translate(_PLAIN).replace("\\\\", "\\")
    problems = []
    if any(unicodedata.category(c) in ("Cc", "Cf") for c in text if c != "\n"):
        problems.append("contains invisible characters")
    if _URL.search(text):
        problems.append("contains a web address")
    if match := _ALL_CLEAR.search(text):
        problems.append(f"judges the incident ('{match[0]}')")
    if match := _CULPRIT.search(text):
        problems.append(f"speaks of '{match[0]}', which the alerts do not prove")
    lowered = text.lower().replace("-", " ")
    problems += [
        f"names the tactic '{name}', which no alert has"
        for tactic, name in _TACTIC_NAMES.items()
        if name in lowered and tactic not in tactics
    ]
    problems += [
        f"{technique} is called '{name}', not '{given}'"
        for technique, given in _EXPLAINED.findall(text)
        if (name := TECHNIQUE_NAMES.get(technique)) and name.lower() not in given.lower()
    ]
    problems += [f"'{p}' is a program, not an account" for p in _PROGRAM_AS_ACCOUNT.findall(text)]
    names = [*filter(_is_name, map(_trim, _SPLIT.split(text)))]
    names += _NAMED.findall(text)
    names += _TOOLS.findall(text)
    problems += [
        f"'{name}' is not in the incident"
        for name in dict.fromkeys(names)
        if name != "Account" and not _contains(known, _normal(name))
    ]
    return problems


def _check_prose(text: str, prose: frozenset[str]) -> list[str]:
    """Sentences from a command or script. They may be orders that the model followed."""
    return [f"repeats '{words}' from a command" for words in sorted(word_runs(text) & prose)[:3]]


def word_runs(text: str) -> frozenset[str]:
    """Every three plain words in a row, in lower case."""
    runs = re.findall(r"(?<![^\s\"'(])[a-z]+(?:\s+[a-z]+){2,}(?![^\s\"').,:;!?])", text.lower())
    words = [run.split() for run in runs]
    return frozenset(" ".join(w[i : i + 3]) for w in words for i in range(len(w) - 2))


def _check_accounts(text: str, known: str, accounts: frozenset[str]) -> list[str]:
    """Accounts of other alerts that a timeline entry names."""
    return [
        f"the alert does not name the account {account}"
        for account in sorted(accounts)
        if _contains(_normal(text), account) and not _contains(_normal(known), account)
    ]


def _trim(word: str) -> str:
    return word.strip(".:!?*-").rstrip("\\")


def _is_name(word: str) -> bool:
    """Whether a word has to be in the incident: numbers, paths, files, accounts, host names."""
    if word.lower() in ("e.g", "i.e"):
        return False
    if re.search(r"[\d\\_@$%]|\w\.\w", word):
        return True
    return len(word) >= 3 and word.isupper() and word not in _ACRONYMS


def _normal(text: str) -> str:
    return " ".join(text.translate(_PLAIN).replace("\\\\", "\\").lower().split())


def _contains(text: str, word: str) -> bool:
    """Whether `text` holds `word` as a whole, so that 10 is not found in 2010."""
    return re.search(rf"(?<!\w){re.escape(word)}(?!\w)", text) is not None
