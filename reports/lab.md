# Live lab

Written by `make lab`. Do not edit. [LAB.md](../docs/LAB.md) explains the setup.

2,180 Windows events from the Wazuh manager, from which the rules of this project raised 34 alerts in 1 incident. 29 events of the commands that ran the lab are left out.

- Tests with an alert for their technique: 15 of 18.
- Of these, shown to the analyst: 15.
- Tests during which Wazuh's own rules raised an alert of level 7 or higher: 11 of 18.

The two counts are not a contest. Wazuh's alerts are counted whatever they are about, and alerts of this project only if they name the right technique.

## Attack tests

| Technique | Atomic test | Found by | Shown | Also raised | Wazuh's highest alert |
|---|---|---|---|---|---|
| T1059.001 | PowerShell Command Execution | Encoded PowerShell Command Line | yes | none | level 15: Executable file dropped in folder commonly used by malware |
| T1059.001 | PowerShell Fileless Script Execution | Encoded PowerShell Command Line; PowerShell Download or Hidden Command Line | yes | Program or Script Written to a User-Writable Folder; Remote Thread Created; Remote Thread Created by a Suspicious Process | level 12: Windows Defender: Antimalware platform detected Severe potentially unwanted software (Unknown) |
| T1047 | WMI Execute Local Process | Process Created Through WMIC; Program Started by the WMI Provider Host | yes | Program or Script Written to a User-Writable Folder | level 6: Executable dropped in Windows root folder |
| T1218.011 | Rundll32 execute VBscript command | **missed** |  | Program or Script Written to a User-Writable Folder; Remote Thread Created; Remote Thread Created by a Suspicious Process | level 12: Windows Defender: Antimalware platform detected Severe potentially unwanted software (Unknown) |
| T1218.005 | Mshta used to Execute PowerShell | Suspicious Mshta Execution | yes | PowerShell Started Without Profile or Policy; Program or Script Written to a User-Writable Folder | level 15: Executable file dropped in folder commonly used by malware |
| T1218.010 | Regsvr32 local COM scriptlet execution | Suspicious Regsvr32 Execution | yes | none | level 4: Windows command prompt started by an abnormal process |
| T1105 | certutil download (urlcache) | **missed** |  | Remote Thread Created; Remote Thread Created by a Suspicious Process | level 12: Windows Defender: Antimalware platform detected Severe potentially unwanted software (Unknown) |
| T1136.001 | Create a new Windows admin user | User Account Created With Net.exe | yes | Administrators Group Changed With Net.exe | level 12: net1.exe executed a user creation command |
| T1547.001 | Reg Key Run | Autostart Entry Added to a Run Key | yes | none | level 10: Value added to registry key has Base64-like pattern |
| T1053.005 | Scheduled Task Startup Script | Scheduled Task Created With a Suspicious Action; Scheduled Task Registered; Suspicious Scheduled Task Registered | yes | none | level 4: Process loaded taskschd.dll module. May be used to create delayed malware execution |
| T1053.005 | Scheduled Task Executing Base64 Encoded Commands From Registry | Scheduled Task Created With a Suspicious Action; Scheduled Task Registered; Suspicious Scheduled Task Registered | yes | none | level 10: Value added to registry key has Base64-like pattern |
| T1543.003 | Service Installation CMD | Service Installed | yes | Shell Started by a System or Server Process; Suspicious Service Installed | level 5: New Windows Service Created |
| T1562.001 | Tamper with Windows Defender ATP PowerShell | Microsoft Defender Protection Disabled; Microsoft Defender Tampering Command | yes | none | level 15: Executable file dropped in folder commonly used by malware |
| T1003.001 | Dump LSASS.exe Memory using comsvcs.dll | LSASS Memory Dump Command; LSASS Process Memory Access | yes | Suspicious Rundll32 Execution | level 15: Executable file dropped in folder commonly used by malware |
| T1021.002 | Execute command writing output to local Admin Share | **missed** |  | none | level 4: Windows command prompt started by an abnormal process |
| T1490 | Windows - Delete Volume Shadow Copies | Shadow Copies Deleted or Recovery Disabled | yes | none | level 4: Windows command prompt started by an abnormal process |
| T1490 | Windows - Disable Windows Recovery Console Repair | Shadow Copies Deleted or Recovery Disabled | yes | none | level 4: Windows command prompt started by an abnormal process |
| T1070.001 | Clear Logs | Windows Event Log Cleared | yes | none | level 15: Executable file dropped in folder commonly used by malware |

## Ordinary work

Every alert here is a false positive.

| Work | Alerts | Wazuh's highest alert |
|---|---|---|
| Look at services and disks | none | level 4: Process loaded taskschd.dll module. May be used to create delayed malware execution |
| Zip a folder of documents | none | level 14: Suspicious file compression activity by powershell: C:\\Users\\Public\\Documents\\reports.zip |
| Read the event log | none | level 15: Executable file dropped in folder commonly used by malware |
| Add a nightly report task | Scheduled Task Registered | level 9: Windows application error event. |
| Add an ordinary account | User Account Created; User Account Created With Net.exe | level 15: Executable file dropped in folder commonly used by malware |
| Check the network | none | level 15: Executable file dropped in folder commonly used by malware |
| Open and close Notepad | none | level 12: Powershell script used "Invoke-command" cmdlet to execute sub script |
