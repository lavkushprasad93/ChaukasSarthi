# Runs as administrator inside the isolated Windows machine. Expects the downloads in C:\lab.
# Turns on the logging that the rules need, then installs Sysmon and the Wazuh agent.
param([string]$Address = '192.168.56.30', [string]$Manager = '192.168.56.20')
$ErrorActionPreference = 'Stop'

# The host-only network has no gateway, so this machine cannot reach the internet.
$card = Get-NetAdapter -Physical | Select-Object -First 1
if (-not (Get-NetIPAddress -IPAddress $Address -ErrorAction SilentlyContinue)) {
    Set-NetIPInterface -InterfaceIndex $card.ifIndex -Dhcp Disabled
    New-NetIPAddress -InterfaceIndex $card.ifIndex -IPAddress $Address -PrefixLength 24 | Out-Null
}

# Security log: started programs with their command line, accounts, groups, tasks, services, shares.
# Subcategories by GUID, because their names depend on the language of Windows.
$audit = @{
    '{0CCE922B-69AE-11D9-BED3-505054503030}' = 'Process Creation'
    '{0CCE9215-69AE-11D9-BED3-505054503030}' = 'Logon'
    '{0CCE9235-69AE-11D9-BED3-505054503030}' = 'User Account Management'
    '{0CCE9237-69AE-11D9-BED3-505054503030}' = 'Security Group Management'
    '{0CCE9227-69AE-11D9-BED3-505054503030}' = 'Other Object Access Events'
    '{0CCE9211-69AE-11D9-BED3-505054503030}' = 'Security System Extension'
    '{0CCE9244-69AE-11D9-BED3-505054503030}' = 'Detailed File Share'
}
foreach ($id in $audit.Keys) { auditpol /set /subcategory:$id /success:enable /failure:enable | Out-Null }
$policies = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
New-Item $policies -Force | Out-Null
Set-ItemProperty $policies ProcessCreationIncludeCmdLine_Enabled 1 -Type DWord
$blocks = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
New-Item $blocks -Force | Out-Null
Set-ItemProperty $blocks EnableScriptBlockLogging 1 -Type DWord
wevtutil set-log Microsoft-Windows-TaskScheduler/Operational /enabled:true

if (-not (Get-Service Sysmon64 -ErrorAction SilentlyContinue)) {
    Expand-Archive C:\lab\Sysmon.zip C:\lab\sysmon -Force
    Start-Process C:\lab\sysmon\Sysmon64.exe -ArgumentList '-accepteula', '-i', 'C:\lab\sysmonconfig.xml' -Wait
}

if (-not (Get-Service WazuhSvc -ErrorAction SilentlyContinue)) {
    $options = '/i', 'C:\lab\wazuh-agent.msi', '/q', "WAZUH_MANAGER=$Manager", 'WAZUH_AGENT_NAME=lab-windows'
    Start-Process msiexec.exe -ArgumentList $options -Wait
}
$file = 'C:\Program Files (x86)\ossec-agent\ossec.conf'
$config = Get-Content $file -Raw
if ($config -notmatch 'Sysmon/Operational') {
    # The default query leaves out share access (5145) and other events that the rules use. The
    # default configuration already reads the Application and System logs.
    $config = $config -replace '(?s)<localfile>\s*<location>Security</location>.*?</localfile>', ''
    $channels = 'Security', 'Microsoft-Windows-Sysmon/Operational',
        'Microsoft-Windows-PowerShell/Operational', 'Microsoft-Windows-TaskScheduler/Operational',
        'Microsoft-Windows-Windows Defender/Operational'
    $entries = foreach ($channel in $channels) {
        "  <localfile><location>$channel</location><log_format>eventchannel</log_format></localfile>"
    }
    # Only the event logs are wanted.
    $switch = '(?s)(<(?:sca|syscheck|rootcheck|wodle name="syscollector")>.*?<(enabled|disabled)>)(?:yes|no)'
    $config = [regex]::Replace($config, $switch, {
            param($found)
            $found.Groups[1].Value + $(if ($found.Groups[2].Value -eq 'enabled') { 'no' } else { 'yes' })
        })
    $last = $config.LastIndexOf('</ossec_config>')
    $config = $config.Insert($last, ($entries -join "`r`n") + "`r`n")
    [IO.File]::WriteAllText($file, $config)
}
Restart-Service WazuhSvc
Get-Service Sysmon64, WazuhSvc | Format-Table Name, Status -AutoSize
