"""Mapping from raw records to the common event schema."""

from collections.abc import Mapping
from typing import Any

from chaukas_sarthi.ingest.records import RawRecord
from chaukas_sarthi.schema import Event

# Schema field -> source names, first non-empty wins.
_TEXT_FIELDS: dict[str, tuple[str, ...]] = {
    "process_image": ("Image", "NewProcessName", "SourceImage", "ProcessName", "Application"),
    "process_commandline": ("CommandLine",),
    "parent_image": ("ParentImage", "ParentProcessName"),
    "parent_commandline": ("ParentCommandLine",),
    "target_image": ("TargetImage",),
    "image_loaded": ("ImageLoaded",),
    "hashes": ("Hashes",),
    "target_filename": ("TargetFilename",),
    "registry_key": ("TargetObject",),
    "registry_value": ("Details", "NewValue"),
    "task_name": ("TaskName",),
    "script_block": ("ScriptBlockText",),
    "src_ip": ("SourceIp", "SourceAddress", "IpAddress"),
    "dst_ip": ("DestinationIp", "DestAddress"),
}
_INT_FIELDS: dict[str, tuple[str, ...]] = {
    "process_id": ("ProcessId", "SourceProcessId", "ProcessID"),
    "parent_process_id": ("ParentProcessId",),
    "logon_type": ("LogonType",),
    "src_port": ("SourcePort", "IpPort"),
    "dst_port": ("DestinationPort", "DestPort"),
}
_HEX_FIELDS: dict[str, tuple[str, ...]] = {
    "granted_access": ("GrantedAccess", "AccessMask"),
    "logon_id": ("LogonId", "SubjectLogonId"),
}

_PROCESS_CREATED = 4688
_LOGONS = {4624, 4625}
_SERVICE_INSTALLED = {4697, 7045}
_REGISTRY_VALUE_SET = 4657
_OBJECT_ACCESS = {4656, 4663}
_GROUP_MEMBERSHIP = {4728, 4729, 4732, 4733, 4756, 4757}
_GROUP_ENUMERATED = 4799
_OBJECT_TYPE_FIELDS = {
    "Process": "target_image",
    "File": "target_filename",
    "Key": "registry_key",
}


def normalise(raw: RawRecord) -> Event:
    """Convert a raw record to an Event. Raises ValidationError if required fields are missing."""
    data = raw.data
    values: dict[str, Any] = {name: _first(data, keys) for name, keys in _TEXT_FIELDS.items()}
    values |= {name: _to_int(_first(data, keys)) for name, keys in _INT_FIELDS.items()}
    values |= {name: _to_hex(_first(data, keys)) for name, keys in _HEX_FIELDS.items()}
    values["user"] = _first(data, ("User", "SourceUser")) or _account(data, "Subject")
    values["target_user"] = _account(data, "Target")
    values |= _event_specific(raw.event_id, data)
    for name in ("src_ip", "dst_ip"):
        if values[name]:
            values[name] = values[name].removeprefix("::ffff:")

    return Event(
        raw_ref=raw.raw_ref,
        timestamp=raw.timestamp,
        timestamp_source=raw.timestamp_source,
        host=raw.host,
        event_id=raw.event_id,
        channel=raw.channel,
        provider=raw.provider,
        fields=data,
        **values,
    )


def _event_specific(event_id: int, data: Mapping[str, str]) -> dict[str, Any]:
    """Fields whose meaning depends on the Windows event ID."""
    if event_id == _PROCESS_CREATED:
        # Here ProcessId is the creator, unlike in every other event.
        return {
            "process_id": _to_int(_first(data, ("NewProcessId",))),
            "parent_process_id": _to_int(_first(data, ("ProcessId",))),
        }
    if event_id in _LOGONS:
        return {
            "user": _account(data, "Target"),
            "logon_id": _to_hex(_first(data, ("TargetLogonId",))),
        }
    if event_id in _SERVICE_INSTALLED:
        return {
            "service_name": _first(data, ("ServiceName",)),
            "service_image": _first(data, ("ImagePath", "ServiceFileName")),
        }
    if event_id == _REGISTRY_VALUE_SET:
        parts = (_first(data, ("ObjectName",)), _first(data, ("ObjectValueName",)))
        return {"registry_key": "\\".join(part for part in parts if part) or None}
    if event_id in _OBJECT_ACCESS:
        field = _OBJECT_TYPE_FIELDS.get(data.get("ObjectType", ""))
        return {field: _first(data, ("ObjectName",))} if field else {}
    if event_id in _GROUP_MEMBERSHIP:
        # The "target" of these events is the group; the affected account is the member.
        return {
            "group_name": _first(data, ("TargetUserName",)),
            "target_user": _first(data, ("MemberName", "MemberSid")),
        }
    if event_id == _GROUP_ENUMERATED:
        return {"group_name": _first(data, ("TargetUserName",)), "target_user": None}
    return {}


def _first(data: Mapping[str, str], keys: tuple[str, ...]) -> str | None:
    for key in keys:
        value = data.get(key, "").strip()
        if value and value != "-":
            return value
    return None


def _account(data: Mapping[str, str], prefix: str) -> str | None:
    name = _first(data, (f"{prefix}UserName",))
    domain = _first(data, (f"{prefix}DomainName",))
    return f"{domain}\\{name}" if name and domain else name


def _to_int(value: str | None) -> int | None:
    if value is None:
        return None
    try:
        return int(value, 16) if value.lower().startswith("0x") else int(value)
    except ValueError:
        return None


def _to_hex(value: str | None) -> str | None:
    number = _to_int(value)
    return None if number is None else hex(number)
