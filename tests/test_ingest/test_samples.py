"""Acceptance checks on real public logs. Run `make samples` first."""

import json
import os
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

from soc_copilot.ingest import ingest_file

ROOT = Path(__file__).resolve().parents[2]
EXPECTED = json.loads((ROOT / "data/samples/expected_counts.json").read_text(encoding="utf-8"))
SYSMON_EVTX, _, OTRF_JSON = EXPECTED


def sample(name: str) -> Path:
    path = ROOT / "data/raw" / name
    if not path.exists():
        if os.environ.get("CI"):
            pytest.fail(f"{name} is missing in CI")
        pytest.skip("run `make samples` to download the sample logs")
    return path


@pytest.mark.parametrize(("name", "expected"), EXPECTED.items(), ids=["sysmon", "security", "otrf"])
def test_event_counts_match_source(name: str, expected: dict[str, Any]) -> None:
    result = ingest_file(sample(name), name)
    assert result.errors == []
    assert Counter(str(e.event_id) for e in result.events) == expected["event_counts"]
    assert all(e.raw_ref.startswith(f"{name}#") for e in result.events)
    assert len({e.raw_ref for e in result.events}) == len(result.events)


def test_evtx_fields() -> None:
    events = ingest_file(sample(SYSMON_EVTX)).events
    access = next(e for e in events if e.event_id == 10)
    assert access.process_image == "C:\\Windows\\system32\\rundll32.exe"
    assert access.target_image == "C:\\Windows\\system32\\notepad.exe"
    assert access.granted_access == "0x1fffff"


def test_two_log_sources_agree_on_the_same_process() -> None:
    """Sysmon 1 and Security 4688 both logged the dump command, so they must normalise alike."""
    events = ingest_file(sample(OTRF_JSON)).events
    sysmon = next(e for e in events if e.event_id == 1)
    security = next(e for e in events if e.event_id == 4688)
    for name in (
        "process_image",
        "process_id",
        "process_commandline",
        "parent_image",
        "parent_process_id",
        "user",
        "logon_id",
    ):
        assert getattr(sysmon, name) is not None
        assert getattr(sysmon, name) == getattr(security, name), name
    assert security.timestamp_source == "inferred"
    assert abs((sysmon.timestamp - security.timestamp).total_seconds()) < 1


@pytest.mark.parametrize(
    ("field_offset", "damage", "readable"),
    [
        pytest.param(0, b"\0\0\0\0", 5, id="signature"),
        pytest.param(4, b"\xff\xff\xff\xff", 2, id="size hides later records"),
    ],
)
def test_corrupt_records_are_reported(
    tmp_path: Path, field_offset: int, damage: bytes, readable: int
) -> None:
    """Damage the third record of a real file: nothing may disappear without an error."""
    content = bytearray(sample(SYSMON_EVTX).read_bytes())
    record = -1
    for _ in range(3):
        record = content.index(b"\x2a\x2a\x00\x00", record + 1)
    start = record + field_offset
    content[start : start + len(damage)] = damage
    path = tmp_path / "corrupt.evtx"
    path.write_bytes(content)
    result = ingest_file(path)
    assert len(result.events) == readable
    assert len(result.events) + len(result.errors) == 6


def test_dirty_log_is_read_past_its_stale_chunk_count(tmp_path: Path) -> None:
    """A log copied from a running system declares fewer chunks than it holds."""
    content = bytearray(sample(SYSMON_EVTX).read_bytes())
    content[42:44] = (0).to_bytes(2, "little")  # chunk count
    content[120:124] = (1).to_bytes(4, "little")  # dirty flag
    path = tmp_path / "dirty.evtx"
    path.write_bytes(content + bytes(0x10000))
    result = ingest_file(path)
    assert (len(result.events), result.errors) == (6, [])
