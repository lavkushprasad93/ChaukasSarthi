# Incidents

Written by `make eval`. Do not edit. The method is in [EVAL_PROTOCOL.md](../docs/EVAL_PROTOCOL.md).

## Single recordings, test split

608 alerts form 147 incidents, of which 73 hold a true positive. An incident is shown if one of its alerts reaches the alert threshold.

| Ranking | PR-AUC | Incidents shown | Precision | Recall | Attack, hidden | False positive, shown |
|---|---|---|---|---|---|---|
| Severity | 0.496 [0.398, 0.601] | 147 | 50% | 100% | 0 | 74 |
| Severity, then rule history | 0.534 [0.431, 0.649] | 131 | 55% | 99% | 1 | 59 |
| Severity, then model | 0.535 [0.438, 0.670] | 134 | 54% | 99% | 1 | 62 |

## Campaign otrf:apt29-day1

Full timelines: [campaign_timelines.json](campaign_timelines.json).

| Host | Attacked | Alerts | Matching a step | Incidents | Shown | Highest score | False-positive incidents below it | Most tactics in one |
|---|---|---|---|---|---|---|---|---|
| NASHUA | yes | 11 | 4 | 1 | 1 | 3.35 | 48 of 74 | 7 |
| NEWYORK | no | 0 | 0 | 0 | 0 | n/a | n/a | 0 |
| SCRANTON | yes | 23 | 15 | 1 | 1 | 3.75 | 72 of 74 | 6 |
| UTICA | no | 0 | 0 | 0 | 0 | n/a | n/a | 0 |

12 of 25 steps have a matching alert: one on the step's host for one of its techniques. 14 steps use a technique that a rule covers.

| Step | Host | What the attacker did | Covered | Matching alerts |
|---|---|---|---|---|
| 1.A | SCRANTON | User opens a disguised payload that connects out on port 1234 | yes | Program Run From a User-Writable Folder |
| 1.B | SCRANTON | Interactive cmd and PowerShell | yes | Encoded PowerShell Command Line; PowerShell Download or Hidden Command Line; PowerShell Started Without Profile or Policy; Suspicious PowerShell Script Block |
| 2.A | SCRANTON | Documents are found, collected and compressed | no | none |
| 2.B | SCRANTON | Archive is sent over the command channel | no | none |
| 3.A | SCRANTON | Picture with a hidden PowerShell script is uploaded | yes | Program or Script Written to a User-Writable Folder |
| 3.B | SCRANTON | UAC bypass through a COM registration starts the new payload | yes | none |
| 3.C | SCRANTON | Registry entries of the bypass are removed | no | none |
| 4.A | SCRANTON | More tools are uploaded and unpacked | yes | Encoded PowerShell Command Line; PowerShell Download or Hidden Command Line; PowerShell Started Without Profile or Policy; Suspicious PowerShell Script Block |
| 4.B | SCRANTON | First implant is stopped and its files deleted | no | none |
| 4.C | SCRANTON | Discovery script | no | none |
| 5.A | SCRANTON | New service for persistence | yes | Service Installed |
| 5.B | SCRANTON | Payload in the Startup folder | yes | Autostart Entry Added to a Run Key |
| 6.A | SCRANTON | Browser passwords are read with a renamed tool | yes | LSASS Process Memory Access |
| 6.B | SCRANTON | Private keys are exported | no | none |
| 6.C | SCRANTON | Password hashes are dumped | yes | LSASS Process Memory Access |
| 7.A | SCRANTON | Screenshots, clipboard and keystrokes | no | none |
| 7.B | SCRANTON | Files are encrypted and sent to a WebDAV share | no | none |
| 8.A | SCRANTON, NASHUA | Remote PowerShell session to a second computer | no | none |
| 8.B | SCRANTON, NASHUA | Packed payload is copied to the second computer | no | none |
| 8.C | SCRANTON, NASHUA | Payload is run there with PsExec | yes | Program Written to an Administrative Share; Suspicious Service Installed |
| 9.A | NASHUA | More tools are uploaded | yes | Program or Script Written to a User-Writable Folder |
| 9.B | NASHUA | Documents are collected and sent out | yes | none |
| 9.C | NASHUA | Files are deleted | no | none |
| 10.A | SCRANTON | After a reboot the service starts the payload | yes | Autostart Entry Added to a Run Key |
| 10.B | SCRANTON | Startup payload runs with a stolen token | yes | Autostart Entry Added to a Run Key |

## Campaign otrf:apt29-day2

Full timelines: [campaign_timelines.json](campaign_timelines.json).

| Host | Attacked | Alerts | Matching a step | Incidents | Shown | Highest score | False-positive incidents below it | Most tactics in one |
|---|---|---|---|---|---|---|---|---|
| NASHUA | no | 0 | 0 | 0 | 0 | n/a | n/a | 0 |
| NEWYORK | yes | 2 | 1 | 1 | 1 | 3.35 | 48 of 74 | 3 |
| SCRANTON | yes | 3 | 2 | 1 | 1 | 2.58 | 40 of 74 | 2 |
| UTICA | yes | 35 | 30 | 1 | 1 | 3.40 | 56 of 74 | 6 |

9 of 24 steps have a matching alert: one on the step's host for one of its techniques. 9 steps use a technique that a rule covers.

| Step | Host | What the attacker did | Covered | Matching alerts |
|---|---|---|---|---|
| 11.A | UTICA | User opens a link file that installs a Run key and a PowerShell implant | yes | Autostart Entry Added to a Run Key; Encoded PowerShell Command Line; PowerShell Download or Hidden Command Line; PowerShell Started Without Profile or Policy; Program Run From a User-Writable Folder; Suspicious PowerShell Script Block |
| 12.A | UTICA | File times are changed | no | none |
| 12.B | UTICA | Antivirus products are listed | no | none |
| 12.C | UTICA | Installed software is read from the registry | no | none |
| 13.A | UTICA | Computer name | no | none |
| 13.B | UTICA | Domain name | no | none |
| 13.C | UTICA | Current user | no | none |
| 13.D | UTICA | Running processes | no | none |
| 14.A | UTICA | UAC bypass through a COM registration | yes | COM Object Registered for One User |
| 14.B | UTICA | Mimikatz is downloaded and run through a WMI class | yes | LSASS Process Memory Access; Program Started by the WMI Provider Host; Program or Script Written to a User-Writable Folder; Shell Started by the WMI Provider Host |
| 15.A | UTICA | WMI event subscription for persistence | no | none |
| 16.A | UTICA, NEWYORK | Domain controller is found | no | none |
| 16.B | UTICA | Domain SID is read | no | none |
| 16.C | UTICA, NEWYORK | Remote PowerShell session to the domain controller | no | none |
| 16.D | UTICA, NEWYORK | Mimikatz is copied there and dumps the KRBTGT hash | yes | LSASS Process Memory Access; Program or Script Written to a User-Writable Folder |
| 17.A | UTICA | Emails are collected | no | none |
| 17.B | UTICA | A file is staged | no | none |
| 17.C | UTICA | The file is compressed and disguised | no | none |
| 18.A | UTICA | The file is sent to OneDrive | no | none |
| 19.A | UTICA | Files are deleted from inside PowerShell | yes | Remote Thread Created |
| 19.B | UTICA | Files are deleted from inside PowerShell | yes | Remote Thread Created |
| 19.C | UTICA | Files are deleted from inside PowerShell | yes | Remote Thread Created |
| 20.A | UTICA | After a reboot both persistence methods start | yes | Encoded PowerShell Command Line; PowerShell Download or Hidden Command Line; PowerShell Started Without Profile or Policy; Suspicious PowerShell Script Block; Suspicious Rundll32 Execution |
| 20.B | UTICA, SCRANTON | Golden ticket, remote session to another computer and a new account | yes | User Account Created; User Account Created With Net.exe |

## Why the model ignores how busy a computer is

Judged alerts of the development split, which the model learned from, by the number of other alerts on the same computer within ten minutes. Training recordings mostly show one technique each, so a busy computer looks like false positives. In an attack with many steps it means the opposite, so the model is not given this number.

| Other alerts nearby | Alerts | True positives |
|---|---|---|
| 0 to 2 | 184 | 66 |
| 3 to 9 | 103 | 20 |
| 10 or more | 111 | 0 |
