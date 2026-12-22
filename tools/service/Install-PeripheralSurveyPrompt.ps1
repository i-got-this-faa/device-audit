#Requires -RunAsAdministrator
# Copy the verified helper to a location readable by ordinary desktop users and
# run it in each signed-in session. Setup runs this. It shows nothing until an
# administrator asks for a rating or opens a peripheral survey in the console.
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
    if ((Test-Path -LiteralPath $directory) -and -not (Get-ChildItem -LiteralPath $directory -Force)) { Remove-Item -LiteralPath $directory }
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
# The registration trigger covers users who are signed in during Setup. No
# repetition duration means keep checking. Several users can be signed in, so
# instances run in parallel and the helper allows one for each session.
# A headless console host keeps a console window from flashing on each check.
# RemoteSigned applies to this process only, because Windows refuses all
# scripts by default. A policy set by the organization still wins.
$commandXml = [Security.SecurityElement]::Escape((Join-Path $env:SystemRoot 'System32\conhost.exe'))
$argumentsXml = [Security.SecurityElement]::Escape(('--headless "' + $powerShell + '" -NoProfile -NonInteractive -STA -ExecutionPolicy RemoteSigned -File "' + $prompt + '"'))
$taskXml = @"
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>Asks the signed-in user for a Device Audit rating or peripheral check when IT requests one.</Description></RegistrationInfo>
  <Triggers>
    <LogonTrigger><Repetition><Interval>PT10M</Interval></Repetition><Enabled>true</Enabled></LogonTrigger>
    <RegistrationTrigger><Repetition><Interval>PT10M</Interval></Repetition><Enabled>true</Enabled></RegistrationTrigger>
  </Triggers>
  <Principals><Principal id="Interactive"><GroupId>S-1-5-4</GroupId><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>Parallel</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT6M</ExecutionTimeLimit>
  </Settings>
  <Actions Context="Interactive"><Exec><Command>$commandXml</Command><Arguments>$argumentsXml</Arguments></Exec></Actions>
</Task>
"@
Register-ScheduledTask -TaskName $task -Xml $taskXml -Force | Out-Null
