"""Every shipped rule against events it must and must not match."""

import re
from datetime import UTC, datetime
from pathlib import Path

import pytest
from test_rules.rule_cases import CASES, Case

from chaukas_sarthi.detect.engine import Detector
from chaukas_sarthi.detect.sigma_eval import SigmaError
from chaukas_sarthi.detect.sigma_loader import RULES_DIR, Rule, load_rule_file, load_rules
from chaukas_sarthi.ingest.normalise import normalise
from chaukas_sarthi.ingest.records import RawRecord

# Correlation rules have their own tests in test_correlation.py.
CORRELATIONS = {"win_security_logon_brute_force"}
RULES = {path.stem: load_rule_file(path) for path in sorted(RULES_DIR.glob("*.yml"))}


def fires(rules: list[Rule], case: Case) -> bool:
    channel, event_id, data = case
    provider = "Microsoft-Windows-Eventlog" if event_id in {104, 1102} else "Test"
    timestamp = datetime(2024, 1, 1, tzinfo=UTC)
    raw = RawRecord("r#1", timestamp, "recorded", "HOST1", event_id, channel, provider, data)
    return bool(Detector(rules).run([normalise(raw)]))


def test_every_rule_has_both_kinds_of_test() -> None:
    assert CASES.keys() | CORRELATIONS == RULES.keys()
    assert all(positive and negative for positive, negative in CASES.values())


@pytest.mark.parametrize(
    ("name", "case"), [(name, case) for name, (cases, _) in CASES.items() for case in cases]
)
def test_rule_matches(name: str, case: Case) -> None:
    assert fires(RULES[name], case)


@pytest.mark.parametrize(
    ("name", "case"), [(name, case) for name, (_, cases) in CASES.items() for case in cases]
)
def test_rule_does_not_match(name: str, case: Case) -> None:
    assert not fires(RULES[name], case)


def test_log_cleared_ignores_other_providers() -> None:
    raw = RawRecord(
        "r#1", datetime(2024, 1, 1, tzinfo=UTC), "recorded", "H", 104, "System", "Other", {}
    )
    assert not Detector(RULES["win_event_log_cleared"]).run([normalise(raw)])


def test_rules_are_complete_and_documented() -> None:
    catalog = (RULES_DIR.parents[3] / "docs" / "RULES_CATALOG.md").read_text(encoding="utf-8")
    for name, rules in RULES.items():
        assert f"## {name}\n" in catalog, f"{name} is missing from the catalog"
        for rule in rules:
            # One technique per rule, so every alert and the coverage matrix are unambiguous.
            assert len(rule.techniques) == 1, name
            assert rule.tactics, name
            assert rule.description, name


VALID = (RULES_DIR / "win_event_log_cleared.yml").read_text(encoding="utf-8")


@pytest.mark.parametrize(
    ("pattern", "replacement"),
    [
        (r"level: \w+", "level: severe"),
        (r"id: \S+", "id: not-a-uuid"),
        (r"attack\.t1070\.001", "attack.t99"),
        (r"attack\.defense-evasion", "attack.cooking"),
        (r"title: .+", "titel: typo"),
        (r"EventID: 1102", "EventID|nope: 1102"),
        (r"product: windows", "product: linux"),
        (r"(?s).+", "- just a list"),
        (r"(?s).+", "a: [unclosed"),
    ],
)
def test_broken_rule_files_are_rejected(tmp_path: Path, pattern: str, replacement: str) -> None:
    broken, count = re.subn(pattern, replacement, VALID, count=1)
    assert count == 1
    path = tmp_path / "broken.yml"
    path.write_text(broken, encoding="utf-8")
    with pytest.raises(SigmaError, match=r"broken\.yml"):
        load_rule_file(path)


def test_duplicate_rule_ids_are_rejected(tmp_path: Path) -> None:
    for name in ("a.yml", "b.yml"):
        (tmp_path / name).write_text(VALID, encoding="utf-8")
    with pytest.raises(SigmaError, match="duplicate"):
        load_rules(tmp_path)
