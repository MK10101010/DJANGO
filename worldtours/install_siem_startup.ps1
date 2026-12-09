$ErrorActionPreference = 'Stop'

$projectRoot = $PSScriptRoot
$launcher = Join-Path $projectRoot 'start_siem.ps1'
$taskName = 'LightweightSIEM'
$userId = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name

$action = New-ScheduledTaskAction `
    -Execute 'powershell.exe' `
    -Argument "-NoProfile -File `"$launcher`"" `
    -WorkingDirectory $projectRoot
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $userId
$principal = New-ScheduledTaskPrincipal `
    -UserId $userId `
    -LogonType Interactive `
    -RunLevel Highest

Register-ScheduledTask `
    -TaskName $taskName `
    -Action $action `
    -Trigger $trigger `
    -Principal $principal `
    -Description 'Starts Lightweight SIEM and collects/emails high-priority alerts.' `
    -Force | Out-Null

Write-Output "Registered '$taskName' to start Lightweight SIEM when $userId logs on."
Write-Output 'Run this script from an elevated PowerShell window to allow Windows Security log access.'
