# Rules catalog

42 rules in 40 files cover the 15 behaviours in [SPEC.md](SPEC.md) section 7.3 and
23 ATT&CK techniques. They live in `src/chaukas_sarthi/rules/sigma/`. Each has tests for events it
must and must not match in `tests/test_rules/`.

Ten rules are marked *broad*. They are low-severity rules that also fire on normal software, as in a
real alert queue. Without them, almost no alert came from the benign logs and there was nothing to
prioritise.

Repeated matches of a rule by the same program and parent on one computer are merged into one alert
for an hour.

![ATT&CK coverage matrix](coverage_matrix.svg)

`make coverage` draws the matrix again after a rule changes.

| # | Rule | ATT&CK | Level | Log source |
|---|---|---|---|---|
| 1 | [`proc_creation_powershell_encoded`](#proc_creation_powershell_encoded) | [T1059.001](https://attack.mitre.org/versions/v18/techniques/T1059/001/) | medium | Sysmon 1, Security 4688 |
| 1 | [`proc_creation_powershell_suspicious_arguments`](#proc_creation_powershell_suspicious_arguments) | [T1059.001](https://attack.mitre.org/versions/v18/techniques/T1059/001/) | medium | Sysmon 1, Security 4688 |
| 1 | [`ps_script_suspicious_content`](#ps_script_suspicious_content) | [T1059.001](https://attack.mitre.org/versions/v18/techniques/T1059/001/) | medium | PowerShell 4104 |
| 2 | [`proc_access_lsass_memory`](#proc_access_lsass_memory) | [T1003.001](https://attack.mitre.org/versions/v18/techniques/T1003/001/) | high | Sysmon 10 |
| 2 | [`proc_creation_lsass_dump_tool`](#proc_creation_lsass_dump_tool) | [T1003.001](https://attack.mitre.org/versions/v18/techniques/T1003/001/) | high | Sysmon 1, Security 4688 |
| 3 | [`proc_creation_schtasks_suspicious_create`](#proc_creation_schtasks_suspicious_create) | [T1053.005](https://attack.mitre.org/versions/v18/techniques/T1053/005/) | medium | Sysmon 1, Security 4688 |
| 3 | [`win_security_scheduled_task_suspicious`](#win_security_scheduled_task_suspicious) | [T1053.005](https://attack.mitre.org/versions/v18/techniques/T1053/005/) | medium | Security 4698 |
| 4 | [`registry_set_run_key`](#registry_set_run_key) | [T1547.001](https://attack.mitre.org/versions/v18/techniques/T1547/001/) | medium | Sysmon 13 |
| 5 | [`win_event_log_cleared`](#win_event_log_cleared) | [T1070.001](https://attack.mitre.org/versions/v18/techniques/T1070/001/) | high | Security 1102, System 104 |
| 6 | [`win_security_user_created`](#win_security_user_created) | [T1136.001](https://attack.mitre.org/versions/v18/techniques/T1136/001/) | low | Security 4720 |
| 6 | [`proc_creation_net_user_add`](#proc_creation_net_user_add) | [T1136.001](https://attack.mitre.org/versions/v18/techniques/T1136/001/) | medium | Sysmon 1, Security 4688 |
| 6 | [`win_security_admin_group_member_added`](#win_security_admin_group_member_added) | [T1098](https://attack.mitre.org/versions/v18/techniques/T1098/) | medium | Security 4728, 4732, 4756 |
| 6 | [`proc_creation_net_admin_group_add`](#proc_creation_net_admin_group_add) | [T1098](https://attack.mitre.org/versions/v18/techniques/T1098/) | medium | Sysmon 1, Security 4688 |
| 7 | [`proc_creation_rundll32_suspicious`](#proc_creation_rundll32_suspicious) | [T1218.011](https://attack.mitre.org/versions/v18/techniques/T1218/011/) | medium | Sysmon 1, Security 4688 |
| 7 | [`proc_creation_regsvr32_suspicious`](#proc_creation_regsvr32_suspicious) | [T1218.010](https://attack.mitre.org/versions/v18/techniques/T1218/010/) | medium | Sysmon 1, Security 4688 |
| 7 | [`proc_creation_mshta_suspicious`](#proc_creation_mshta_suspicious) | [T1218.005](https://attack.mitre.org/versions/v18/techniques/T1218/005/) | high | Sysmon 1, Security 4688 |
| 8 | [`proc_creation_recovery_inhibited`](#proc_creation_recovery_inhibited) | [T1490](https://attack.mitre.org/versions/v18/techniques/T1490/) | high | Sysmon 1, Security 4688 |
| 9 | [`proc_creation_lolbin_download`](#proc_creation_lolbin_download) | [T1105](https://attack.mitre.org/versions/v18/techniques/T1105/) | medium | Sysmon 1, Security 4688 |
| 10 | [`win_defender_protection_disabled`](#win_defender_protection_disabled) | [T1562.001](https://attack.mitre.org/versions/v18/techniques/T1562/001/) | high | Defender 5001, 5007, 5010, 5012 |
| 10 | [`registry_set_defender_disabled`](#registry_set_defender_disabled) | [T1562.001](https://attack.mitre.org/versions/v18/techniques/T1562/001/) | high | Sysmon 13 |
| 10 | [`proc_creation_defender_tampering`](#proc_creation_defender_tampering) | [T1562.001](https://attack.mitre.org/versions/v18/techniques/T1562/001/) | high | Sysmon 1, Security 4688 |
| 11 | [`win_security_logon_brute_force`](#win_security_logon_brute_force) | [T1110](https://attack.mitre.org/versions/v18/techniques/T1110/) | medium, high | Security 4624, 4625, 4771 |
| 12 | [`proc_creation_wmic_process_create`](#proc_creation_wmic_process_create) | [T1047](https://attack.mitre.org/versions/v18/techniques/T1047/) | medium | Sysmon 1, Security 4688 |
| 12 | [`proc_creation_wmiprvse_child`](#proc_creation_wmiprvse_child) | [T1047](https://attack.mitre.org/versions/v18/techniques/T1047/) | high | Sysmon 1, Security 4688 |
| 13 | [`win_security_admin_share_write`](#win_security_admin_share_write) | [T1021.002](https://attack.mitre.org/versions/v18/techniques/T1021/002/) | medium | Security 5145 |
| 13 | [`proc_creation_net_use_admin_share`](#proc_creation_net_use_admin_share) | [T1021.002](https://attack.mitre.org/versions/v18/techniques/T1021/002/) | medium | Sysmon 1, Security 4688 |
| 13 | [`win_service_install_suspicious`](#win_service_install_suspicious) | [T1569.002](https://attack.mitre.org/versions/v18/techniques/T1569/002/) | high | System 7045, Security 4697 |
| 14 | [`proc_creation_office_child_shell`](#proc_creation_office_child_shell) | [T1204.002](https://attack.mitre.org/versions/v18/techniques/T1204/002/) | high | Sysmon 1, Security 4688 |
| 15 | [`proc_creation_system_parent_shell`](#proc_creation_system_parent_shell) | [T1059](https://attack.mitre.org/versions/v18/techniques/T1059/) | high | Sysmon 1, Security 4688 |
| 15 | [`create_remote_thread_suspicious_source`](#create_remote_thread_suspicious_source) | [T1055](https://attack.mitre.org/versions/v18/techniques/T1055/) | high | Sysmon 8 |
| 1, broad | [`proc_creation_powershell_policy_bypass`](#proc_creation_powershell_policy_bypass) | [T1059.001](https://attack.mitre.org/versions/v18/techniques/T1059/001/) | low | Sysmon 1, Security 4688 |
| 3, broad | [`win_scheduled_task_registered`](#win_scheduled_task_registered) | [T1053.005](https://attack.mitre.org/versions/v18/techniques/T1053/005/) | low | Security 4698, TaskScheduler 106 |
| 10, broad | [`win_service_disabled`](#win_service_disabled) | [T1562.001](https://attack.mitre.org/versions/v18/techniques/T1562/001/) | low | System 7040 |
| 12, broad | [`proc_creation_wmiprvse_any_child`](#proc_creation_wmiprvse_any_child) | [T1047](https://attack.mitre.org/versions/v18/techniques/T1047/) | low | Sysmon 1, Security 4688 |
| 13, broad | [`win_service_installed`](#win_service_installed) | [T1543.003](https://attack.mitre.org/versions/v18/techniques/T1543/003/) | low | System 7045, Security 4697 |
| 15, broad | [`create_remote_thread_any`](#create_remote_thread_any) | [T1055](https://attack.mitre.org/versions/v18/techniques/T1055/) | low | Sysmon 8 |
| extra, broad | [`proc_creation_user_folder`](#proc_creation_user_folder) | [T1204.002](https://attack.mitre.org/versions/v18/techniques/T1204/002/) | low | Sysmon 1, Security 4688 |
| extra, broad | [`file_event_program_in_user_folder`](#file_event_program_in_user_folder) | [T1105](https://attack.mitre.org/versions/v18/techniques/T1105/) | low | Sysmon 11 |
| extra, broad | [`image_load_unsigned_user_folder`](#image_load_unsigned_user_folder) | [T1574.001](https://attack.mitre.org/versions/v18/techniques/T1574/001/) | low | Sysmon 7 |
| extra, broad | [`registry_set_com_object_user`](#registry_set_com_object_user) | [T1546.015](https://attack.mitre.org/versions/v18/techniques/T1546/015/) | low | Sysmon 13 |

## proc_creation_powershell_encoded

- **Logic:** PowerShell, identified by path or original file name, started with a Base64 argument to
  any accepted spelling of `-EncodedCommand`, or with `FromBase64String` on the command line.
- **Expected false positives:** management tools and installers that pass encoded scripts.
- **Misses:** scripts decoded inside a file or a running session, and other obfuscation.

## proc_creation_powershell_suspicious_arguments

- **Logic:** PowerShell whose command line downloads content, evaluates a string as code, or hides
  its window while skipping the profile or execution policy.
- **Expected false positives:** deployment tools that download with PowerShell, and scheduled
  scripts with a hidden window.
- **Misses:** a script file that does the same, aliases such as `iwr` without `iex`, and split or
  concatenated strings.

## ps_script_suspicious_content

- **Logic:** a logged script block that runs downloaded or Base64 data, runs code from an
  environment variable, loads a .NET assembly from memory or names a Windows memory function.
- **Expected false positives:** package managers such as Chocolatey, and modules that call Windows
  functions directly.
- **Misses:** obfuscated names, computers without script block logging, and long scripts, which
  Windows splits over several events that are checked one by one.

## proc_access_lsass_memory

- **Logic:** a process opens `lsass.exe` with one of the access masks that include memory read,
  unless it is a listed Windows component, Microsoft Defender or Sysmon in its expected folder.
- **Expected false positives:** other security products, backup agents and monitoring tools.
- **Misses:** unusual access masks, dumps taken through a driver, a tool that replaces an excluded
  program, and hosts where Sysmon does not log process access.

## proc_creation_lsass_dump_tool

- **Logic:** a command line that calls the dump function of `comsvcs.dll`, or names `lsass` together
  with a dump tool, option or file extension.
- **Expected false positives:** support engineers diagnosing logon problems. A dump started through
  `cmd.exe` raises one alert per process.
- **Misses:** tools given only a process ID, and tools that choose LSASS themselves.

## proc_creation_schtasks_suspicious_create

- **Logic:** `schtasks.exe` creates a task whose command line mentions a script interpreter, a proxy
  binary or a user-writable folder.
- **Expected false positives:** updaters that run from AppData or ProgramData, and admin scripts.
- **Misses:** tasks created through PowerShell, the COM API, WMI or an XML file.

## win_security_scheduled_task_suspicious

- **Logic:** a task registered by any method whose definition mentions a script interpreter, a proxy
  binary or a user-writable folder, outside `\Microsoft\Windows\`.
- **Expected false positives:** updaters that run from AppData or ProgramData, and admin scripts.
- **Misses:** tasks an attacker places under `\Microsoft\Windows\`, other programs, and computers
  that do not audit object access.

## registry_set_run_key

- **Logic:** a non-empty value is written under a Run, RunOnce, RunOnceEx or policy Run key.
- **Expected false positives:** common. Most desktop software that starts at logon does this.
- **Misses:** changes made while Sysmon does not log registry events, and other autostart locations.

## win_event_log_cleared

- **Logic:** the Security log reports that it was cleared, or the System log reports that for any
  other log.
- **Expected false positives:** maintenance. Lab recordings often clear logs before an attack, so
  this rule also fires on datasets that are not about log clearing. Those alerts are not judged; see
  [EVAL_PROTOCOL.md](EVAL_PROTOCOL.md).
- **Misses:** logs deleted or truncated while the event log service is stopped.

## win_security_user_created

- **Logic:** a user account is created, except the ones Windows creates for its own features.
- **Expected false positives:** every legitimate new account, so the level is low.
- **Misses:** computers that do not audit account management. Domain accounts match too, although
  the tag is for local accounts.

## proc_creation_net_user_add

- **Logic:** `net user` with `/add` before or after the name, reported once even though `net.exe`
  starts `net1.exe`.
- **Expected false positives:** setup scripts.
- **Misses:** accounts created through PowerShell, the API or a graphical tool. The event-based rule
  covers those.

## win_security_admin_group_member_added

- **Logic:** an account is added to local Administrators, Domain Admins, Schema Admins or Enterprise
  Admins.
- **Expected false positives:** administrators granting rights, and computer setup.
- **Misses:** other privileged groups such as DnsAdmins or Backup Operators, and nested groups.

## proc_creation_net_admin_group_add

- **Logic:** `net localgroup` or `net group` adds a member to a group whose name contains "admin".
- **Expected false positives:** setup scripts.
- **Misses:** administrators groups with a translated name. The event-based rule uses the group ID
  instead.

## proc_creation_rundll32_suspicious

- **Logic:** `rundll32.exe` runs script code, a remote file, a library in a user-writable folder, a
  function known to start programs or a function called by number, or has no arguments. The "Open
  with" dialog is excluded.
- **Expected false positives:** software that keeps libraries in AppData or ProgramData, and driver
  setup.
- **Misses:** a normal-looking library in a folder that only administrators can write to.

## proc_creation_regsvr32_suspicious

- **Logic:** `regsvr32.exe` loads a script component, a remote file or a library in a user-writable
  folder, or any program gets a web address in the `/i:` argument.
- **Expected false positives:** installers that register libraries from a temporary folder.
- **Misses:** a library with an ordinary path.

## proc_creation_mshta_suspicious

- **Logic:** `mshta.exe` runs inline script, a remote file or a file in a user-writable folder, is
  started through DCOM, or starts a shell or script host.
- **Expected false positives:** older applications built as HTML applications.
- **Misses:** a file in another folder that does its work without a child process.

## proc_creation_recovery_inhibited

- **Logic:** a command that deletes shadow copies or backups, or turns off recovery, through
  `vssadmin`, `wmic`, `wbadmin`, `bcdedit` or PowerShell.
- **Expected false positives:** backup software and administrators freeing disk space.
- **Misses:** ransomware that calls the API, `diskshadow` scripts, and stopped backup services.

## proc_creation_lolbin_download

- **Logic:** `certutil`, `bitsadmin` or `desktopimgdownldr` is told to download a file.
- **Expected false positives:** certificate revocation tests and old update scripts.
- **Misses:** `curl.exe`, PowerShell, BITS through its API, and renamed copies whose original name
  is not logged.

## win_defender_protection_disabled

- **Logic:** Defender reports that protection was turned off or an exclusion was added.
- **Expected false positives:** another antivirus product taking over, and exclusions for databases
  or development tools.
- **Misses:** Defender being removed or killed, and other settings.

## registry_set_defender_disabled

- **Logic:** a registry value turns off a Defender protection, service or event log, or adds an
  exclusion.
- **Expected false positives:** Group Policy on computers that use another antivirus product.
- **Misses:** changes made while Sysmon does not log registry events, and other security products.

## proc_creation_defender_tampering

- **Logic:** a command turns off a Defender protection, adds an exclusion, changes threat actions or
  attack surface reduction rules, removes definitions or stops the service.
- **Expected false positives:** administrators troubleshooting Defender.
- **Misses:** the same commands typed into an open PowerShell window, and other security products.

## win_security_logon_brute_force

- **Logic:** three alerts. *Burst of Failed Logons*: 10 failures (4625, or 4771 for a wrong Kerberos
  password) from one address within 10 minutes, on any number of accounts and computers. *Burst of
  Failed Logons Without a Source Address*: the same per computer and workstation name, when Windows
  logs no address. *Successful Logon After a Burst of Failures*: the address then logs on within 10
  minutes of its last failure. A burst is one alert, however long it lasts.
- **Expected false positives:** services that keep an old password, and shared addresses such as
  proxies and terminal servers.
- **Misses:** slower guessing, attacks from many addresses, and attacks whose failures are logged
  only as 4768 or 4776. Each log file is checked on its own, so failures spread over the logs of
  several computers are not added up.

## proc_creation_wmic_process_create

- **Logic:** `wmic.exe` is told to start a process, here or on another computer.
- **Expected false positives:** administration scripts and deployment tools.
- **Misses:** WMI through PowerShell, scripts or the API. The next rule covers the target computer.

## proc_creation_wmiprvse_child

- **Logic:** the WMI provider host starts a shell, script host or proxy binary.
- **Expected false positives:** management agents and monitoring tools.
- **Misses:** WMI starting any other program directly.

## win_security_admin_share_write

- **Logic:** a program, library or script is opened for writing on `ADMIN$` or `C$`.
- **Expected false positives:** software deployment and administrators copying files.
- **Misses:** computers that do not audit detailed file shares, and other file types.

## proc_creation_net_use_admin_share

- **Logic:** `net use` connects to an administrative share.
- **Expected false positives:** administrators and logon scripts.
- **Misses:** tools that connect without `net.exe`.

## win_service_install_suspicious

- **Logic:** a new service runs a shell command, a file in a temporary or administrative share path
  or a program with eight random letters, or belongs to PsExec.
- **Expected false positives:** administrators using PsExec, and installers with temporary services.
- **Misses:** remote execution tools that use an ordinary program name, and changes to an existing
  service.

## proc_creation_office_child_shell

- **Logic:** an Office application starts a shell, script host, proxy binary or download tool.
- **Expected false positives:** add-ins and macros that run scripts.
- **Misses:** macros that start programs through WMI or a scheduled task, and other document
  viewers.

## proc_creation_system_parent_shell

- **Logic:** a Windows system process, database or web server starts `cmd.exe` or PowerShell.
- **Expected false positives:** services that run a batch file, and web applications that call
  scripts.
- **Misses:** an exploited server that starts another program, and forged parent processes.

## create_remote_thread_suspicious_source

- **Logic:** a script host, proxy binary, Office application or program in a user-writable folder
  starts a thread in another process.
- **Expected false positives:** debuggers, accessibility tools and protected software that runs from
  AppData.
- **Misses:** injection that does not create a remote thread, and tools in other folders.

## proc_creation_powershell_policy_bypass

- **Logic:** PowerShell started with an option that skips the profile, or with a loose execution
  policy.
- **Expected false positives:** very common. Installers, management tools and editors do this.
- **Misses:** PowerShell started with default options.

## win_scheduled_task_registered

- **Logic:** any task registered outside `\Microsoft\Windows\`.
- **Expected false positives:** updaters and management software.
- **Misses:** tasks an attacker places under `\Microsoft\Windows\`, and changes to an existing task.

## win_service_disabled

- **Logic:** the start type of any service is changed to disabled.
- **Expected false positives:** Windows updates, software removal and administrators.
- **Misses:** services that are stopped or deleted but not disabled.

## proc_creation_wmiprvse_any_child

- **Logic:** the WMI provider host starts any program except its own helpers.
- **Expected false positives:** management agents, monitoring tools and Windows servicing.
- **Misses:** programs started through WMI that create another process indirectly.

## win_service_installed

- **Logic:** any new service or driver.
- **Expected false positives:** every driver and service that software installs.
- **Misses:** changes to an existing service.

## create_remote_thread_any

- **Logic:** any program starts a thread in another process.
- **Expected false positives:** Windows components, security products and debuggers.
- **Misses:** injection that does not create a remote thread.

## proc_creation_user_folder

- **Logic:** a program runs from a user-writable folder.
- **Expected false positives:** very common. Browsers, updaters, installers and chat programs.
- **Misses:** malware in other folders, and scripts, whose interpreter is in a system folder.

## file_event_program_in_user_folder

- **Logic:** a program, library or script is created in a user-writable folder.
- **Expected false positives:** very common. Installers, updaters and browser downloads.
- **Misses:** other folders and file types, and a file that is renamed after it is written.

## image_load_unsigned_user_folder

- **Logic:** a program loads an unsigned library from a user-writable folder.
- **Expected false positives:** very common. Many desktop programs ship unsigned libraries.
- **Misses:** signed libraries with a weakness, and other folders.

## registry_set_com_object_user

- **Logic:** the program behind a COM object is set in a user's part of the registry.
- **Expected false positives:** software installed for one user.
- **Misses:** changes for the whole computer, and Sysmon settings that leave out these keys.
