# Rules catalog

Rules live in `src/soc_copilot/rules/sigma/`. Each has tests for events it must and must not match
in `tests/test_rules/test_rules.py`. Five of the 15 planned rules exist; M4 adds the rest and an
ATT&CK coverage matrix.

| Rule | ATT&CK | Level | Log source |
|---|---|---|---|
| `proc_creation_powershell_encoded` | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | medium | Sysmon 1, Security 4688 |
| `proc_access_lsass_memory` | [T1003.001](https://attack.mitre.org/techniques/T1003/001/) | high | Sysmon 10 |
| `proc_creation_schtasks_suspicious_create` | [T1053.005](https://attack.mitre.org/techniques/T1053/005/) | medium | Sysmon 1, Security 4688 |
| `registry_set_run_key` | [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | medium | Sysmon 13 |
| `win_event_log_cleared` | [T1070.001](https://attack.mitre.org/techniques/T1070/001/) | high | Security 1102, System 104 |

## proc_creation_powershell_encoded

- **Logic:** PowerShell, identified by path or original file name, started with a Base64 argument to
  any accepted spelling of `-EncodedCommand`, or with `FromBase64String` on the command line.
- **Expected false positives:** management tools and installers that pass encoded scripts.
- **Misses:** scripts decoded inside a file or a running session, and other obfuscation.

## proc_access_lsass_memory

- **Logic:** a process opens `lsass.exe` with one of the access masks that include memory read,
  unless it is a listed Windows component or Microsoft Defender in its expected folder.
- **Expected false positives:** security products, backup agents and monitoring tools.
- **Misses:** unusual access masks, dumps taken through a driver, and hosts where Sysmon does not log
  process access.

## proc_creation_schtasks_suspicious_create

- **Logic:** `schtasks.exe` creates a task whose command line mentions a script interpreter, a proxy
  binary or a user-writable folder.
- **Expected false positives:** updaters that run from AppData or ProgramData, and admin scripts.
- **Misses:** tasks created through PowerShell, the COM API, WMI or an XML file.

## registry_set_run_key

- **Logic:** a non-empty value is written under a Run, RunOnce, RunOnceEx or policy Run key.
- **Expected false positives:** common. Most desktop software that starts at logon does this.
- **Misses:** changes made while Sysmon does not log registry events, and other autostart locations.

## win_event_log_cleared

- **Logic:** the Security log reports that it was cleared, or the System log reports that for any
  other log.
- **Expected false positives:** maintenance. Lab recordings often clear logs before an attack, so this
  rule also fires on datasets that are not about log clearing.
- **Misses:** logs deleted or truncated while the event log service is stopped.
