#requires -Version 7.4
#requires -RunAsAdministrator
[CmdletBinding(DefaultParameterSetName = 'Update')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Update')][ValidatePattern('\A[0-9a-f]{40}\z')][string]$Commit,
    [Parameter(Mandatory, ParameterSetName = 'Recover')][switch]$Recover,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{32}\z')][string]$Attempt
)
$ErrorActionPreference = 'Stop'
# This process outlives the service that launched it. The prior agent reads
# the result after the package updater has restored its service registration.
$state = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'DeviceAudit\Endpoint'
$result = Join-Path $state 'update\result.json'
$install = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'DeviceAudit'
$journal = Join-Path $install 'upgrade-pending.json'
$recovery = Join-Path $install 'update-recovery'
$task = 'DeviceAuditUpdateRecovery'

function Write-Failure([string]$Reason, [object]$Detail) {
    [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($result)) | Out-Null
    $failure = @{attempt_id=$Attempt; reason=$Reason} | ConvertTo-Json -Compress
    [IO.File]::WriteAllText("$result.new", $failure)
    [IO.File]::Move("$result.new", $result, $true)
    # The console shows only the reason. This stays on the computer.
    [IO.File]::WriteAllText((Join-Path (Split-Path $result) 'error.log'), ($Detail | Out-String))
}

# The updater disables the service while it tries a new agent. If the computer
# stops then, this startup task restores the prior agent without an administrator.
function Register-Recovery {
    [IO.Directory]::CreateDirectory($recovery) | Out-Null
    foreach ($file in 'Start-AgentUpdate.ps1', 'Update-DeviceAudit.ps1', 'Distribution.ps1') {
        $copy = Join-Path $recovery $file
        [IO.File]::Copy((Join-Path $PSScriptRoot $file), $copy, $true)
        $handle = [IO.File]::Open($copy, 'Open', 'ReadWrite', 'Read')
        try { $handle.Flush($true) } finally { $handle.Dispose() }
    }
    $arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" -Recover -Attempt {1}' -f (Join-Path $recovery 'Start-AgentUpdate.ps1'), $Attempt
    $null = Register-ScheduledTask -TaskName $task -User 'SYSTEM' -RunLevel Highest -Force `
        -Action (New-ScheduledTaskAction -Execute (Join-Path $PSHOME 'pwsh.exe') -Argument $arguments) `
        -Trigger (New-ScheduledTaskTrigger -AtStartup) `
        -Settings (New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries)
}

function Remove-Recovery {
    # A pending journal still needs the task at the next startup.
    if (Test-Path -LiteralPath $journal) { return }
    if (Test-Path -LiteralPath $recovery) { Remove-Item -LiteralPath $recovery -Recurse -Force }
    if (Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue) { Unregister-ScheduledTask -TaskName $task -Confirm:$false }
}

if ($Recover) {
    for ($try = 1; Test-Path -LiteralPath $journal; $try++) {
        try {
            & (Join-Path $PSScriptRoot 'Update-DeviceAudit.ps1') -Recover
            Write-Failure 'interrupted' 'The computer stopped during the update. The previous agent was restored.'
        } catch {
            if ($try -ge 5) {
                Write-Failure 'interrupted' $_
                throw
            }
            Start-Sleep -Seconds 30
        }
    }
    Remove-Recovery
    return
}

$reason = 'storage'
try {
    # The report of an earlier attempt must not outlive this one.
    foreach ($old in $result, (Join-Path (Split-Path $result) 'error.log')) {
        if (Test-Path -LiteralPath $old) { Remove-Item -LiteralPath $old -Force }
    }
    Register-Recovery
    $reason = 'start_failed'
    $pin = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'signer.sha256'))
    & (Join-Path $PSScriptRoot 'Update-DeviceAudit.ps1') -PackageDir $PSScriptRoot -SignerSHA256 $pin -SourceCommit $Commit
} catch {
    Write-Failure $reason $_
    throw
} finally {
    try { Remove-Recovery } catch { Write-Warning "The update recovery task was not removed. $($_.Exception.Message)" }
    # The original service can no longer clean up its private staging folder.
    $parent = Join-Path $state 'identity\update'
    if ((Split-Path $PSScriptRoot -Parent) -ieq $parent -and (Split-Path $PSScriptRoot -Leaf) -cmatch '^package-[0-9]+$') {
        Remove-Item -LiteralPath $PSScriptRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
