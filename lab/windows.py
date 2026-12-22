"""Runs PowerShell inside the Windows machine of the lab, through WinRM.

usage: windows.py COMMAND           runs a command as administrator and prints its output
       windows.py --file FILE.ps1   the same with the commands in a file
       windows.py --tests           starts run-tests.ps1 on the desktop of the signed-in user

Needs the Debian package python3-winrm. The password is the one that vms.sh made.
"""

import sys
from pathlib import Path

import winrm

PASSWORD = Path("/var/lib/sarthi-lab/password")
# Programs with a window need a desktop, which a task of the signed-in user has. It starts before
# the first test, so it is not part of the results.
START_TESTS = r"""
$run = '-NoProfile -ExecutionPolicy Bypass -File C:\lab\run-tests.ps1'
$action = New-ScheduledTaskAction -Execute powershell.exe -Argument $run
$user = New-ScheduledTaskPrincipal -UserId lab -LogonType Interactive -RunLevel Highest
Register-ScheduledTask 'Lab tests' -Action $action -Principal $user -Force | Out-Null
Start-ScheduledTask 'Lab tests'
"""


def main() -> int:
    match sys.argv[1:]:
        case ["--tests"]:
            command = START_TESTS
        case ["--file", path]:
            command = Path(path).read_text(encoding="utf-8")
        case [command]:
            pass
        case _:
            print(__doc__)
            return 2
    session = winrm.Session(
        "192.168.56.30",
        auth=("Administrator", PASSWORD.read_text().strip()),
        transport="ntlm",
    )
    result = session.run_ps("$ProgressPreference = 'SilentlyContinue'\n" + command)
    sys.stdout.write(result.std_out.decode("utf-8", "replace"))
    sys.stderr.write(result.std_err.decode("utf-8", "replace"))
    return result.status_code


if __name__ == "__main__":
    raise SystemExit(main())
