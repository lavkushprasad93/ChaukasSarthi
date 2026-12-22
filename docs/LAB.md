# Live lab

How the events in `data/lab` were made: a Windows machine runs attack tests, its agent sends the event
logs to a Wazuh manager, and the pipeline reads what the manager stored. The results are in
[reports/lab.md](../reports/lab.md). You do not need the lab to use them: `make eval`, then `make lab`.

```mermaid
flowchart LR
    subgraph net["Bridge lab0, no internet"]
        win["windows<br/>Windows Server 2022, Sysmon,<br/>Atomic Red Team"] -- "Wazuh agent" --> wazuh["wazuh<br/>Debian 13, Wazuh manager"]
    end
    wazuh -- "archives.json" --> lab["data/lab"]
    win -- "runs.csv: what ran when" --> lab
    lab --> report["make lab"]
```

## Safety

- Both machines have a single network card on the bridge `lab0`, which has no route anywhere. They
  reach each other and the system they run on, but neither the internet nor the home network. Software
  comes in on a CD image.
- There is no shared clipboard and no shared folder.
- The tests are the public ones of [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team).
  They imitate single attack steps with Windows' own tools. No malware is used.
- Never run the tests on a computer that you use. They add accounts, weaken Defender and delete logs.

## Machines

Both are QEMU/KVM machines. On Windows they run in a WSL 2 distribution of their own; on Linux, directly.

| | windows | wazuh |
|---|---|---|
| System | Windows Server 2022 Standard Evaluation, Desktop Experience | Debian 13 cloud image |
| Memory | 2 GB | 1 GB and 1.5 GB swap |
| Address | 192.168.56.30 | 192.168.56.20 |
| Software | Sysmon, Wazuh agent 4.14.11, Atomic Red Team | Wazuh manager 4.14.11 |

The full Wazuh installation also has an indexer and a dashboard, for which Wazuh asks for 8 GB of
memory. Only the manager is needed here, because this project has its own dashboard. It also writes
every event to `archives.json`, not only those with an alert.

## Downloads

About 6.2 GB. Put them into one folder, called `LAB` below.

| File | Source | SHA-256 |
|---|---|---|
| `iso/server2022-eval.iso` | [Microsoft Evaluation Center](https://www.microsoft.com/en-us/evalcenter/evaluate-windows-server-2022) | `3e4fa6d8507b554856fc9ca6079cc402df11a8b79344871669f0251535255325` |
| `src/debian-13.tar.xz` | [`debian-13-generic-amd64.tar.xz`](https://cloud.debian.org/images/cloud/trixie/latest/) | `3370f8b1ac290714ba9fec78a114a9aaad5bda360245bb0f0a1271b4b641cfa0` |
| `src/wazuh-manager.deb` | [4.14.11](https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-manager/wazuh-manager_4.14.11-1_amd64.deb) | `73608547eb1b7d5c5c0bf9effb014b5757fbfefdea60554f3000d6a5e7bfb167` |
| `payload/wazuh-agent.msi` | [4.14.11](https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.11-1.msi) | `6927d6579a87c8ad2de09dec99bfbfb233271260bc670fba6199555313ebbb4b` |
| `payload/Sysmon.zip` | [Sysinternals](https://download.sysinternals.com/files/Sysmon.zip) | `7f9a33d68973834b02f0b37409aaf46f1d0b69e5f2ea3b1b5006b48b9da8660c` |
| `payload/sysmonconfig.xml` | [sysmon-modular `a45dedb1`](https://github.com/olafhartong/sysmon-modular/releases/tag/configs-a45dedb13a43), `sysmonconfig-15.21.xml` | `64bec37ba849c5f2934a55d2a29e7ddfae46a30d56f7f2908d1f8a454898797e` |
| `payload/modules/Invoke-AtomicRedTeam` | [v2.3.0](https://github.com/redcanaryco/invoke-atomicredteam/archive/refs/tags/v2.3.0.zip) | `692bd386cbf37c7e6735824c11eb3579715993602305747419eb25e5899f506b` |
| `payload/modules/powershell-yaml` | [PowerShell Gallery](https://www.powershellgallery.com/packages/powershell-yaml) | `d4602bc7a4a093766520422d53ca8b09acde162286fae11e2ee6c8edfea07810` |

For each technique in [tests.csv](../lab/tests.csv), also put its YAML file from Atomic Red Team into
`payload/atomics/TECHNIQUE/TECHNIQUE.yaml`. Use commit `61080b19460f2c6431c31689d58063c5f6c1f8fb`: later
ones follow ATT&CK v19, where some of these techniques have other numbers.

The sums are those of the files used here. Microsoft, Sysinternals and Debian replace their files from
time to time.

## Results

![The Windows machine while the tests run](lab-windows.png)

One run on 22 December 2026: 7 pieces of ordinary work, then 18 attack tests, in 22 minutes.
[reports/lab.md](../reports/lab.md) has every test.

| Check | Result |
|---|---|
| Attack tests with an alert for their technique | 15 of 18 |
| Of these, shown to the analyst | 15 of 15 |
| Ordinary work with an alert of this project | 2 of 7 |
| Attack tests during which Wazuh raised an alert of level 7 or higher | 11 of 18 |
| Ordinary work during which Wazuh raised an alert of level 7 or higher | 6 of 7 |

The tests were chosen for techniques that the rules cover. The result says how well the rules work on
logs they were not written for, not how much of ATT&CK they cover.

The Wazuh rows are not a contest. Wazuh's alerts count whatever they are about, and its level 15
alert "Executable file dropped in folder commonly used by malware" came up during ordinary work too.

What the lab found:

- **Wazuh changes the text of events.** Its Windows reader doubles every backslash, puts a backslash
  before quotes and keeps XML entities such as `&lt;`. No path matched until the reader undid this.
- **A rule bug.** "User Account Created With Net.exe" expected `/add` after the account name. Atomic
  Red Team writes `net user /add NAME`, so the first count was 14 of 18. The rule now accepts both
  orders, with a test case. As the rule was changed after seeing the lab, this test is no longer an
  unseen one. On the test split, the fix added one alert, in the SCRANTON incident of APT29 day 2.
- **The commands that ran the lab look like an attack.** WinRM starts PowerShell with an encoded
  command, which the rule "Encoded PowerShell Command Line" flags. These 29 events are left out and
  counted in the report.

Why three tests were missed:

- **T1218.011 (rundll32) and T1105 (certutil):** Defender stopped them first (events 1116 and 1117),
  so only `cmd.exe` started. No rule here reads Defender's own detections.
- **T1021.002:** the command wrote `output.txt` to `\\127.0.0.1\ADMIN$`. Windows logged it (event
  5145), but the rule only looks for programs and scripts written to a share.

One test did not do what it should. T1136.001 should create an administrator, but the password chosen
for it contains part of the account name, which Windows refuses. The command was still logged and
found. [tests.csv](../lab/tests.csv) now has another password.

The false positives are the ones the [rules catalog](RULES_CATALOG.md) expects: a new scheduled task
raised "Scheduled Task Registered", and a new account raised "User Account Created" and "User Account
Created With Net.exe".

## Why KVM and not VirtualBox

The first attempt used VirtualBox. On a Windows computer with Memory Integrity turned on, Hyper-V
always runs, and VirtualBox can then only use the slow Windows Hypervisor Platform. The Windows
installation took over an hour and hung at most restarts. KVM inside WSL 2 uses nested
virtualisation instead and installed the same Windows in about 15 minutes.

## Steps

On Windows, in PowerShell, make a distribution for the lab and open it as root:

```
wsl --install Debian --name sarthi-lab --location D:\soc-lab\wsl --no-launch
wsl -d sarthi-lab -u root
```

In it (or on any Linux with KVM), with `LAB` being the download folder:

```
apt-get install --no-install-recommends qemu-system-x86 qemu-utils xorriso xz-utils iproute2 \
    openssh-client python3-winrm socat
bash lab/vms.sh LAB network
bash lab/vms.sh LAB wazuh
bash lab/vms.sh LAB windows
```

`vms.sh` keeps its disks and a new random password in `/var/lib/sarthi-lab`. Windows installs itself
from [answers.xml](../lab/answers.xml), copies the payload to `C:\lab` and runs
[setup-windows.ps1](../lab/setup-windows.ps1), which turns on the logging that the rules need and
installs Sysmon and the Wazuh agent. Meanwhile, install the manager:

```
key="-i /var/lib/sarthi-lab/key"
scp $key LAB/src/wazuh-manager.deb lab/setup-manager.sh lab@192.168.56.20:/var/tmp/
ssh $key lab@192.168.56.20 sudo bash /var/tmp/setup-manager.sh
```

When `python3 lab/windows.py "Get-Service WazuhSvc"` says Running, start the tests. They take about 25
minutes and write `C:\lab\finished.txt` at the end.

```
python3 lab/windows.py --tests
```

Then collect the results into the repository and measure them:

```
bash lab/collect.sh
make lab
```

`vms.sh LAB stop wazuh` and `stop windows` shut the machines down. To remove everything, delete the
WSL distribution with `wsl --unregister sarthi-lab`.
