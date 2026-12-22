# Runs as administrator inside the isolated Windows machine: ordinary administration first, then the
# Atomic Red Team tests of tests.csv, one a minute. Writes C:\lab\runs.csv, which says when each ran.
param([int]$Pause = 60)
$ErrorActionPreference = 'Continue'

$runs = 'C:\lab\runs.csv'
function Add-Run([string]$kind, [string]$technique, [string]$test, [string]$name, [datetime]$start) {
    [pscustomobject]@{
        kind = $kind; technique = $technique; test = $test; name = $name
        start = $start.ToUniversalTime().ToString('o'); end = [datetime]::UtcNow.ToString('o')
    } | Export-Csv $runs -Append -NoTypeInformation -Encoding utf8
}
Remove-Item $runs -ErrorAction SilentlyContinue

# Work that an administrator does every day. Any alert on it is a false positive.
$ordinary = [ordered]@{
    'Look at services and disks'  = { Get-Service; Get-Volume; systeminfo.exe }
    'Zip a folder of documents'   = {
        New-Item C:\Users\Public\Documents\reports -ItemType Directory -Force
        1..20 | ForEach-Object { "report $_" | Set-Content C:\Users\Public\Documents\reports\$_.txt }
        Compress-Archive C:\Users\Public\Documents\reports C:\Users\Public\Documents\reports.zip -Force
    }
    'Read the event log'          = { Get-WinEvent -LogName System -MaxEvents 50; wevtutil.exe gl System }
    'Add a nightly report task'   = {
        $action = New-ScheduledTaskAction -Execute 'C:\Windows\System32\cleanmgr.exe'
        Register-ScheduledTask 'Nightly cleanup' -Action $action -Trigger (New-ScheduledTaskTrigger -Daily -At 3am) -Force
    }
    'Add an ordinary account'     = { net.exe user trainee 'Lab-Trainee-1!' /add; net.exe user }
    'Check the network'           = { ipconfig.exe /all; ping.exe -n 2 192.168.56.20; netstat.exe -ano }
    'Open and close Notepad'      = { $p = Start-Process notepad.exe -PassThru; Start-Sleep 3; $p | Stop-Process }
}
foreach ($name in $ordinary.Keys) {
    $start = Get-Date
    & $ordinary[$name] 2>&1 | Out-Null
    Add-Run 'ordinary' '' '' $name $start
    Start-Sleep ([math]::Min($Pause, 20))
}

Import-Module C:\lab\modules\powershell-yaml, C:\lab\modules\Invoke-AtomicRedTeam\Invoke-AtomicRedTeam.psd1 -Force
foreach ($row in Import-Csv C:\lab\tests.csv) {
    Start-Sleep $Pause
    $options = @{ PathToAtomicsFolder = 'C:\lab\atomics'; TimeoutSeconds = 40; NoExecutionLog = $true }
    if ($row.arguments) {
        $key, $value = $row.arguments -split '=', 2
        $options.InputArgs = @{ $key = $value }
    }
    $start = Get-Date
    Invoke-AtomicTest $row.technique -TestNumbers $row.test @options *>> C:\lab\atomic-output.txt
    Add-Run 'attack' $row.technique $row.test $row.name $start
}
Start-Sleep 20
'finished' | Set-Content C:\lab\finished.txt
