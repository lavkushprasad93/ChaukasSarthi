"""Field mapping for event types whose fields differ in name or meaning."""

from datetime import UTC, datetime
from typing import Any

import pytest

from chaukas_sarthi.ingest.normalise import normalise
from chaukas_sarthi.ingest.records import RawRecord

CASES: dict[str, tuple[int, dict[str, str], dict[str, Any]]] = {
    "sysmon process access": (
        10,
        {
            "SourceImage": "a.exe",
            "SourceProcessId": "7",
            "TargetImage": "lsass.exe",
            "GrantedAccess": "0x1FFFFF",
        },
        {
            "process_image": "a.exe",
            "process_id": 7,
            "target_image": "lsass.exe",
            "granted_access": "0x1fffff",
        },
    ),
    "4688 ProcessId is the parent": (
        4688,
        {
            "NewProcessName": "b.exe",
            "NewProcessId": "0x10",
            "ProcessId": "0x20",
            "ParentProcessName": "a.exe",
            "SubjectUserName": "bob",
            "SubjectDomainName": "CORP",
            "CommandLine": "",
        },
        {
            "process_image": "b.exe",
            "process_id": 16,
            "parent_process_id": 32,
            "parent_image": "a.exe",
            "user": "CORP\\bob",
            "process_commandline": None,
        },
    ),
    "failed logon user is the target": (
        4625,
        {
            "SubjectUserName": "-",
            "TargetUserName": "eve",
            "TargetDomainName": "-",
            "LogonType": "3",
            "IpAddress": "::ffff:10.0.0.5",
            "IpPort": "-",
        },
        {"user": "eve", "logon_type": 3, "src_ip": "10.0.0.5", "src_port": None},
    ),
    "group change target is the member": (
        4732,
        {
            "SubjectUserName": "admin",
            "TargetUserName": "Administrators",
            "MemberName": "-",
            "MemberSid": "S-1-5-21-1",
        },
        {"user": "admin", "group_name": "Administrators", "target_user": "S-1-5-21-1"},
    ),
    "service install": (
        7045,
        {"ServiceName": "PSEXESVC", "ImagePath": "%SystemRoot%\\PSEXESVC.exe"},
        {"service_name": "PSEXESVC", "service_image": "%SystemRoot%\\PSEXESVC.exe"},
    ),
    "kerberos ServiceName is not an installed service": (
        4769,
        {"ServiceName": "krbtgt"},
        {"service_name": None},
    ),
    "process object access": (
        4663,
        {
            "ObjectType": "Process",
            "ObjectName": "\\Device\\lsass.exe",
            "AccessMask": "0x10",
            "ProcessName": "a.exe",
        },
        {
            "target_image": "\\Device\\lsass.exe",
            "granted_access": "0x10",
            "process_image": "a.exe",
        },
    ),
    "registry value audit": (
        4657,
        {"ObjectName": "\\REGISTRY\\MACHINE\\Run", "ObjectValueName": "x", "NewValue": "a.exe"},
        {"registry_key": "\\REGISTRY\\MACHINE\\Run\\x", "registry_value": "a.exe"},
    ),
}


@pytest.mark.parametrize(("event_id", "data", "expected"), CASES.values(), ids=CASES.keys())
def test_mapping(event_id: int, data: dict[str, str], expected: dict[str, Any]) -> None:
    raw = RawRecord(
        "r", datetime(2024, 1, 1, tzinfo=UTC), "recorded", "HOST1", event_id, None, None, data
    )
    event = normalise(raw)
    assert {name: getattr(event, name) for name in expected} == expected
    assert event.fields == data
