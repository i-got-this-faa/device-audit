#Requires -RunAsAdministrator
# Copy the verified helper to a location readable by ordinary desktop users.
# This opts in to the user-interface task only, not fleet survey campaigns.
[CmdletBinding()]
param([switch] $Remove)
$ErrorActionPreference = 'Stop'
$task = 'DeviceAuditPeripheralSurvey'
$directory = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'DeviceAuditPeripheralSurvey'
$prompt = Join-Path $directory 'Show-PeripheralSurvey.ps1'
if ($Remove) {
    if (Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskName $task -Confirm:$false
    }
    if (Test-Path -LiteralPath $prompt) { Remove-Item -LiteralPath $prompt -Force }
    return
}
$source = Join-Path $PSScriptRoot 'Show-PeripheralSurvey.ps1'
if (-not (Test-Path -LiteralPath $source -PathType Leaf)) { throw 'Verified survey helper is missing.' }
New-Item -ItemType Directory -Path $directory -Force | Out-Null
if ((Get-Item -LiteralPath $directory -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Survey installation directory is a reparse point.' }
if ((Test-Path -LiteralPath $prompt) -and ((Get-Item -LiteralPath $prompt -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Survey helper destination is a reparse point.'
}
Copy-Item -LiteralPath $source -Destination $prompt -Force
$powerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$action = New-ScheduledTaskAction -Execute $powerShell -Argument ('-NoProfile -STA -WindowStyle Hidden -File "' + $prompt + '"')
$trigger = New-ScheduledTaskTrigger -AtLogOn
$principal = New-ScheduledTaskPrincipal -GroupId 'S-1-5-4' -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName $task -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description 'Opt-in Device Audit peripheral condition prompt for interactive users.' -Force | Out-Null
