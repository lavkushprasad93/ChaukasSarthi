"""Every shipped rule against events it must and must not match."""

import re
from datetime import UTC, datetime
from pathlib import Path

import pytest

from soc_copilot.detect.engine import Detector
from soc_copilot.detect.sigma_eval import SigmaError
from soc_copilot.detect.sigma_loader import RULES_DIR, SigmaRule, load_rule, load_rules
from soc_copilot.ingest.normalise import normalise
from soc_copilot.ingest.records import RawRecord

SYSMON = "Microsoft-Windows-Sysmon/Operational"
SYSTEM32 = "C:\\Windows\\System32\\"
POWERSHELL = SYSTEM32 + "WindowsPowerShell\\v1.0\\powershell.exe"
# UTF-16 base64 of: Write-Output 'hello world'
ENCODED = "VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAnAGgAZQBsAGwAbwAgAHcAbwByAGwAZAAnAA=="
RUN_KEY = "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"

Case = tuple[str, int, dict[str, str]]


def process(image: str, commandline: str) -> Case:
    return SYSMON, 1, {"Image": image, "CommandLine": commandline}


def access(source: str, target: str, granted: str) -> Case:
    data = {"SourceImage": source, "TargetImage": target, "GrantedAccess": granted}
    return SYSMON, 10, data


def registry(key: str, value: str = "C:\\Users\\Public\\a.exe", image: str = "C:\\a.exe") -> Case:
    return SYSMON, 13, {"TargetObject": key, "Details": value, "Image": image}


# Rule file name -> (events that must match, events that must not)
CASES: dict[str, tuple[list[Case], list[Case]]] = {
    "proc_creation_powershell_encoded": (
        [
            process(POWERSHELL, f"powershell.exe -NoP -enc {ENCODED}"),
            process(POWERSHELL, f"powershell -e {ENCODED}"),
            process(POWERSHELL, f"powershell /EncodedCommand {ENCODED}"),
            process(POWERSHELL, f'powershell -ec "{ENCODED}"'),
            process(POWERSHELL, "powershell -c [Convert]::FromBase64String('aGVsbG8=')"),
            (
                "Security",
                4688,
                {"NewProcessName": POWERSHELL, "CommandLine": f"powershell -enc {ENCODED}"},
            ),
            (
                SYSMON,
                1,
                {
                    "Image": "C:\\Temp\\renamed.exe",
                    "OriginalFileName": "PowerShell.EXE",
                    "CommandLine": f"renamed.exe -enc {ENCODED}",
                },
            ),
        ],
        [
            process(POWERSHELL, "powershell.exe -ExecutionPolicy Bypass -File C:\\setup.ps1"),
            process(POWERSHELL, "powershell.exe -Command Get-Content a -Encoding utf8"),
            process(POWERSHELL, "powershell -ep bypass -e short"),
            process("C:\\tools\\app.exe", f"app.exe -enc {ENCODED}"),
        ],
    ),
    "proc_access_lsass_memory": (
        [
            access("C:\\Temp\\tool.exe", SYSTEM32 + "lsass.exe", "0x1010"),
            access(SYSTEM32 + "rundll32.exe", SYSTEM32 + "lsass.exe", "0x1FFFFF"),
            access(SYSTEM32 + "Taskmgr.exe", SYSTEM32 + "lsass.exe", "0x1410"),
        ],
        [
            access(SYSTEM32 + "svchost.exe", SYSTEM32 + "lsass.exe", "0x1000"),
            access(SYSTEM32 + "wininit.exe", SYSTEM32 + "lsass.exe", "0x1fffff"),
            access("C:\\Temp\\tool.exe", SYSTEM32 + "notepad.exe", "0x1fffff"),
        ],
    ),
    "proc_creation_schtasks_suspicious_create": (
        [
            process(
                SYSTEM32 + "schtasks.exe",
                'schtasks /Create /SC ONLOGON /TN upd /TR "C:\\Users\\Public\\a.exe"',
            ),
            process(
                SYSTEM32 + "schtasks.exe",
                'schtasks.exe /tn x /tr "powershell -w hidden -f a.ps1" /sc daily /create',
            ),
        ],
        [
            process(
                SYSTEM32 + "schtasks.exe",
                'schtasks /create /tn Backup /tr "C:\\Program Files\\Backup\\b.exe" /sc daily',
            ),
            process(SYSTEM32 + "schtasks.exe", "schtasks /query /tn C:\\Users\\Public\\a"),
            process(SYSTEM32 + "cmd.exe", "cmd /c echo /create powershell"),
        ],
    ),
    "registry_set_run_key": (
        [
            registry(RUN_KEY + "\\Updater"),
            registry("HKU\\S-1-5-21-1\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce\\x"),
            registry("HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run\\x"),
        ],
        [
            registry("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\x"),
            registry(RUN_KEY + "\\Updater", value="(Empty)"),
            (SYSMON, 12, {"TargetObject": RUN_KEY + "\\Updater", "EventType": "CreateKey"}),
        ],
    ),
    "win_event_log_cleared": (
        [
            ("Security", 1102, {}),
            ("System", 104, {"Channel": "Application"}),
        ],
        [
            ("Security", 4624, {}),
            ("Microsoft-Windows-TaskScheduler/Operational", 104, {}),
            ("Application", 1102, {}),
        ],
    ),
}
RULES = {path.stem: load_rule(path) for path in sorted(RULES_DIR.glob("*.yml"))}


def fires(rule: SigmaRule, case: Case) -> bool:
    channel, event_id, data = case
    provider = "Microsoft-Windows-Eventlog" if event_id in {104, 1102} else "Test"
    timestamp = datetime(2024, 1, 1, tzinfo=UTC)
    raw = RawRecord("r#1", timestamp, "recorded", "HOST1", event_id, channel, provider, data)
    return bool(list(Detector([rule]).detect(normalise(raw))))


def test_every_rule_has_both_kinds_of_test() -> None:
    assert CASES.keys() == RULES.keys()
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
    assert not list(Detector([RULES["win_event_log_cleared"]]).detect(normalise(raw)))


def test_rules_are_complete_and_documented() -> None:
    catalog = (RULES_DIR.parents[3] / "docs" / "RULES_CATALOG.md").read_text(encoding="utf-8")
    for name, rule in RULES.items():
        assert rule.techniques, name
        assert rule.tactics, name
        assert rule.falsepositives, name
        assert rule.description, name
        assert f"`{name}`" in catalog, f"{name} is missing from the catalog"
    assert len({rule.id for rule in RULES.values()}) == len(RULES)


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
        load_rule(path)


def test_duplicate_rule_ids_are_rejected(tmp_path: Path) -> None:
    for name in ("a.yml", "b.yml"):
        (tmp_path / name).write_text(VALID, encoding="utf-8")
    with pytest.raises(SigmaError, match="duplicate"):
        load_rules(tmp_path)
