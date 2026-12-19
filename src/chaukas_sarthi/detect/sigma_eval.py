"""Sigma-subset evaluator.

Compiles the `detection` and `logsource` sections of a rule into functions over events. Anything
outside the supported subset raises SigmaError, so an unsupported rule fails to load instead of
silently never matching.

Supported: maps, lists of maps, value lists, null, `*` and `?` wildcards, the modifiers contains,
startswith, endswith, all and re, and conditions with and, or, not, parentheses and `1/any/all of`.
"""

import re
from collections.abc import Callable, Mapping
from fnmatch import fnmatchcase, translate
from typing import Any

from chaukas_sarthi.schema import Event

Matcher = Callable[[Event], bool]
_ValueTest = Callable[[str | None], bool]


class SigmaError(ValueError):
    """A rule is invalid or uses an unsupported Sigma feature."""


# Sigma field -> Event attribute, for fields whose source name differs between log sources. Any
# other field is looked up by its original name.
_FIELDS = {
    "EventID": "event_id",
    "Channel": "channel",
    "Provider_Name": "provider",
    "Computer": "host",
    "User": "user",
    "Image": "process_image",
    "SourceImage": "process_image",
    "ProcessId": "process_id",
    "CommandLine": "process_commandline",
    "ParentImage": "parent_image",
    "ParentCommandLine": "parent_commandline",
    "TargetImage": "target_image",
    "GrantedAccess": "granted_access",
    "TargetFilename": "target_filename",
    "TargetObject": "registry_key",
    "Details": "registry_value",
    "SourceIp": "src_ip",
    "IpAddress": "src_ip",
    "DestinationIp": "dst_ip",
    "DestinationPort": "dst_port",
    "ImagePath": "service_image",
    "ServiceFileName": "service_image",
}

_CHANNELS = {
    "security": "security",
    "system": "system",
    "application": "application",
    "sysmon": "microsoft-windows-sysmon/operational",
    "powershell": "microsoft-windows-powershell/operational",
    "taskscheduler": "microsoft-windows-taskscheduler/operational",
    "windefend": "microsoft-windows-windows defender/operational",
}
_SYSMON = _CHANNELS["sysmon"]
_CATEGORIES = {
    "process_creation": {(_SYSMON, 1), (_CHANNELS["security"], 4688)},
    "network_connection": {(_SYSMON, 3)},
    "image_load": {(_SYSMON, 7)},
    "create_remote_thread": {(_SYSMON, 8)},
    "process_access": {(_SYSMON, 10)},
    "file_event": {(_SYSMON, 11)},
    "registry_event": {(_SYSMON, 12), (_SYSMON, 13), (_SYSMON, 14)},
    "registry_set": {(_SYSMON, 13)},
    "pipe_created": {(_SYSMON, 17), (_SYSMON, 18)},
    "ps_script": {(_CHANNELS["powershell"], 4104)},
}

_STRING_MODIFIERS = {"contains", "startswith", "endswith"}


def compile_logsource(logsource: Mapping[str, str]) -> Matcher:
    """Compile a `logsource` section. Only Windows sources are supported.

    The result must depend only on the channel and event ID; the engine caches it on those.
    """
    if logsource.get("product") != "windows":
        raise SigmaError("logsource product must be windows")
    if unknown := logsource.keys() - {"product", "category", "service", "definition"}:
        raise SigmaError(f"unsupported logsource keys: {sorted(unknown)}")
    category, service = logsource.get("category"), logsource.get("service")
    if category is not None and category not in _CATEGORIES:
        raise SigmaError(f"unsupported logsource category: {category}")
    if service is not None and service not in _CHANNELS:
        raise SigmaError(f"unsupported logsource service: {service}")
    sources = _CATEGORIES[category] if category else None
    channel = _CHANNELS[service] if service else None

    def match(event: Event) -> bool:
        actual = (event.channel or "").lower()
        return (channel is None or actual == channel) and (
            sources is None or (actual, event.event_id) in sources
        )

    return match


def compile_detection(detection: Mapping[str, Any]) -> Matcher:
    """Compile a `detection` section."""
    if "timeframe" in detection:
        raise SigmaError("timeframe is not supported; use a correlation rule")
    condition = detection.get("condition")
    if not isinstance(condition, str):
        raise SigmaError("detection needs a single condition string")
    selections = {
        name: _compile_selection(name, value)
        for name, value in detection.items()
        if name != "condition"
    }
    return _ConditionParser(condition, selections).parse()


def _compile_selection(name: str, selection: object) -> Matcher:
    if isinstance(selection, Mapping) and selection:
        return _all([_compile_field(key, value) for key, value in selection.items()])
    if isinstance(selection, list) and selection:
        if not all(isinstance(item, Mapping) for item in selection):
            raise SigmaError(f"selection '{name}': keyword lists are not supported")
        return _any([_compile_selection(name, item) for item in selection])
    raise SigmaError(f"selection '{name}' must be a non-empty map or list of maps")


def _compile_field(key: str, value: object) -> Matcher:
    field, *modifiers = key.split("|")
    if unknown := set(modifiers) - _STRING_MODIFIERS - {"all", "re"}:
        raise SigmaError(f"'{key}': unsupported modifiers {sorted(unknown)}")
    operators = [m for m in modifiers if m != "all"]
    if len(operators) > 1:
        raise SigmaError(f"'{key}': modifiers {operators} cannot be combined")
    if "all" in modifiers and not isinstance(value, list):
        raise SigmaError(f"'{key}': 'all' needs a list of values")
    values = value if isinstance(value, list) else [value]
    if not values:
        raise SigmaError(f"'{key}': empty value list")

    operator = operators[0] if operators else None
    tests = [_compile_value(key, item, operator) for item in values]
    combine = all if "all" in modifiers else any

    def match(event: Event) -> bool:
        actual = field_value(event, field)
        return combine(test(actual) for test in tests)

    return match


def _compile_value(key: str, value: object, operator: str | None) -> _ValueTest:
    if value is None or value == "":
        if operator:
            raise SigmaError(f"'{key}': a modifier needs a value")
        return lambda actual: actual is None
    if not isinstance(value, str | int | float):
        raise SigmaError(f"'{key}': unsupported value {value!r}")

    if operator == "re":
        try:
            pattern = re.compile(str(value))
        except re.error as exc:
            raise SigmaError(f"'{key}': invalid regular expression: {exc}") from exc
        return lambda actual: actual is not None and pattern.search(actual) is not None

    glob = _to_glob(str(value).lower())
    if operator in {"contains", "endswith"}:
        glob = f"*{glob}"
    if operator in {"contains", "startswith"}:
        glob = f"{glob}*"
    wildcard = re.compile(translate(glob))
    return lambda actual: actual is not None and wildcard.match(actual.lower()) is not None


def _to_glob(value: str) -> str:
    """Translate Sigma wildcards to fnmatch. A backslash escapes `*`, `?` and itself."""
    result = []
    index = 0
    while index < len(value):
        char = value[index]
        if char == "\\" and value[index + 1 : index + 2] in {"*", "?", "\\"}:
            index += 1
            result.append(_literal(value[index]))
        else:
            result.append(char if char in "*?" else _literal(char))
        index += 1
    return "".join(result)


def _literal(char: str) -> str:
    return f"[{char}]" if char in "*?[" else char


def field_value(event: Event, field: str) -> str | None:
    """The event's value for a Sigma field name, or None if it is absent."""
    if attribute := _FIELDS.get(field):
        value = getattr(event, attribute)
        return None if value is None else str(value)
    raw = event.fields.get(field, "").strip()
    return raw if raw not in {"", "-"} else None


def _all(matchers: list[Matcher]) -> Matcher:
    return lambda event: all(matcher(event) for matcher in matchers)


def _any(matchers: list[Matcher]) -> Matcher:
    return lambda event: any(matcher(event) for matcher in matchers)


class _ConditionParser:
    """Recursive-descent parser. Precedence, tightest first: not, and, or."""

    def __init__(self, condition: str, selections: Mapping[str, Matcher]) -> None:
        self._condition = condition
        self._selections = selections
        self._tokens = re.findall(r"[()]|[^\s()]+", condition)

    def parse(self) -> Matcher:
        matcher = self._or()
        if self._tokens:
            raise self._error(f"unexpected '{self._tokens[0]}'")
        return matcher

    def _or(self) -> Matcher:
        terms = [self._and()]
        while self._accept("or"):
            terms.append(self._and())
        return terms[0] if len(terms) == 1 else _any(terms)

    def _and(self) -> Matcher:
        terms = [self._not()]
        while self._accept("and"):
            terms.append(self._not())
        return terms[0] if len(terms) == 1 else _all(terms)

    def _not(self) -> Matcher:
        if self._accept("not"):
            inner = self._not()
            return lambda event: not inner(event)
        return self._primary()

    def _primary(self) -> Matcher:
        term = self._next()
        if term == "(":
            inner = self._or()
            if not self._accept(")"):
                raise self._error("missing ')'")
            return inner
        if term.lower() in {"1", "any", "all"} and self._accept("of"):
            matchers = self._selections_named(self._next())
            return _all(matchers) if term.lower() == "all" else _any(matchers)
        if term not in self._selections:
            raise self._error(f"unknown selection '{term}'")
        return self._selections[term]

    def _selections_named(self, pattern: str) -> list[Matcher]:
        matchers = [
            matcher
            for name, matcher in self._selections.items()
            if (pattern == "them" and not name.startswith("_")) or fnmatchcase(name, pattern)
        ]
        if not matchers:
            raise self._error(f"no selection matches '{pattern}'")
        return matchers

    def _accept(self, word: str) -> bool:
        if self._tokens and self._tokens[0].lower() == word:
            self._tokens.pop(0)
            return True
        return False

    def _next(self) -> str:
        if not self._tokens:
            raise self._error("unexpected end")
        return self._tokens.pop(0)

    def _error(self, reason: str) -> SigmaError:
        return SigmaError(f"condition '{self._condition}': {reason}")
