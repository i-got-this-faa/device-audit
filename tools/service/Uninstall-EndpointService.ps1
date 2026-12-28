#requires -Version 7.3
<#
.SYNOPSIS
Stops and removes the DeviceAuditEndpoint service (PKG04 #137).

.DESCRIPTION
The default policy is keep. It removes the service registration and the
installed image, and leaves local device keys, the local model and queued
evidence in place. -PurgeState, or -Retention purge, deletes those three
classes and then removes the endpoint state directory when it contains only
the endpoint's own entries. A mistyped -Root that holds anything else is
refused before any file is deleted.

The rating prompt shown to signed-in users is removed in both cases.

Uninstall does not contact the controller. Repeating it is safe: a second
run finds no service and no worker. A keep after a purge is refused by the
agent, because deleted keys cannot be restored. Reinstall is
packaging/windows/Reinstall-DeviceAudit.ps1.
#>
[CmdletBinding()]
param(
    [string]$Root = (Join-Path $env:ProgramData 'DeviceAudit\Endpoint'),
    [string]$InstallDir = (Join-Path $env:ProgramFiles 'DeviceAudit'),
    [ValidateSet('keep', 'purge')][string]$Retention = 'keep',
    [switch]$PurgeState
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$PSNativeCommandUseErrorActionPreference = $false
if ($PurgeState) { $Retention = 'purge' }
$name = 'DeviceAuditEndpoint'
$owned = 'service.json', 'sampling.json', 'evidence', 'enrollment', 'identity', 'endpoint-state.version', 'retention.json', 'service-account', 'update'
$Root = [IO.Path]::GetFullPath($Root)
$InstallDir = [IO.Path]::GetFullPath($InstallDir)
$config = Join-Path $Root 'service.json'
$keys = Join-Path $Root 'identity\identity.keys'
$sc = Join-Path ([Environment]::SystemDirectory) 'sc.exe'

if (Test-Path -LiteralPath (Join-Path $InstallDir 'upgrade-pending.json')) {
    throw 'Recover the pending upgrade before uninstalling.'
}
$exe = Join-Path $InstallDir 'endpoint-agent.exe'
$images = @($exe)
if (Test-Path -LiteralPath $InstallDir) {
    $install = Get-Item -LiteralPath $InstallDir -Force
    if ($install.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'Refusing to uninstall through a redirected installation directory.'
    }
    $images += @(Get-ChildItem -LiteralPath $InstallDir -Directory -Force |
        Where-Object Name -CMatch '\Arelease-[0-9a-f]{32}\z' | ForEach-Object {
            if ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw 'Refusing to uninstall through a redirected release slot.'
            }
            Join-Path $_.FullName 'endpoint-agent.exe'
        })
}
$registration = Get-CimInstance Win32_Service -Filter "Name='$name'"
if ($registration) {
    $active = @($images | Where-Object { $registration.PathName -ieq ('"{0}" --service --service-config "{1}"' -f $_, $config) })
    if ($active.Count -ne 1) { throw 'The SCM image is outside the supported endpoint layout.' }
    $exe = $active[0]
}
foreach ($image in $images) {
    if (Test-Path -LiteralPath $image) {
        $item = Get-Item -LiteralPath $image -Force
        if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Expected an ordinary endpoint executable.'
        }
    }
}

function Stop-EndpointWorker {
    $service = Get-Service -Name $name -ErrorAction SilentlyContinue
    if ($service) { Set-Service -Name $name -StartupType Disabled }
    if ($service -and $service.Status -ne 'Stopped') {
        # Stop-Service without -NoWait waits in 2-second turns for as long as
        # the service stays StopPending, so the timeout below would never run.
        try { Stop-Service -Name $name -Force -NoWait -ErrorAction Stop } catch {
            $service.Refresh()
            if ($service.Status -ne 'Stopped' -and $service.Status -ne 'StopPending') { throw }
        }
        $service.Refresh()
        if ($service.Status -ne 'Stopped') {
            try {
                $service.WaitForStatus('Stopped', (New-TimeSpan -Seconds 30))
            } catch [System.ServiceProcess.TimeoutException] {
                Write-Warning "$name did not stop within 30 seconds. Stopping its worker process."
            }
        }
    }
    $workers = @(Get-CimInstance Win32_Process -Filter "Name = 'endpoint-agent.exe'" |
        Where-Object { $_.ExecutablePath -in $images })
    foreach ($worker in $workers) { Stop-Process -Id $worker.ProcessId -Force }
    $workers = @(Get-CimInstance Win32_Process -Filter "Name = 'endpoint-agent.exe'" |
        Where-Object { $_.ExecutablePath -in $images })
    if ($workers.Count -gt 0) { throw "endpoint worker still running: $($workers.ProcessId -join ',')" }
}

function Remove-EndpointRegistration {
    if (Get-Service -Name $name -ErrorAction SilentlyContinue) {
        $out = & $sc delete $name 2>&1
        if ($LASTEXITCODE -ne 0) { throw "sc.exe delete failed ($LASTEXITCODE): $out" }
    }
}

function Remove-RatingPrompt {
    $task = Get-ScheduledTask -TaskName 'DeviceAuditPeripheralSurvey' -ErrorAction SilentlyContinue
    if ($task) {
        # An open prompt closes by itself, so a failed stop does not matter.
        $task | Stop-ScheduledTask -ErrorAction SilentlyContinue
        $task | Unregister-ScheduledTask -Confirm:$false
    }
    $directory = Join-Path $env:ProgramFiles 'DeviceAuditPeripheralSurvey'
    $prompt = Join-Path $directory 'Show-PeripheralSurvey.ps1'
    if (Test-Path -LiteralPath $prompt) { Remove-Item -LiteralPath $prompt -Force }
    if ((Test-Path -LiteralPath $directory) -and -not (Get-ChildItem -LiteralPath $directory -Force)) { Remove-Item -LiteralPath $directory }
}

Stop-EndpointWorker
try { Remove-RatingPrompt } catch {
    Write-Warning "The rating prompt was not removed completely. Delete the scheduled task DeviceAuditPeripheralSurvey. $($_.Exception.Message)"
}
# An update that stopped before it changed the service leaves these until the
# next startup. The pending journal was already refused above.
if (Get-ScheduledTask -TaskName 'DeviceAuditUpdateRecovery' -ErrorAction SilentlyContinue) {
    Unregister-ScheduledTask -TaskName 'DeviceAuditUpdateRecovery' -Confirm:$false
}
$recovery = Join-Path $InstallDir 'update-recovery'
if (Test-Path -LiteralPath $recovery) { Remove-Item -LiteralPath $recovery -Recurse -Force }
$classified = (Test-Path -LiteralPath $exe) -and (Test-Path -LiteralPath $config)
if ($Retention -eq 'purge' -and (Test-Path -LiteralPath $Root)) {
    $foreign = @(Get-ChildItem -LiteralPath $Root -Force -Name | Where-Object { $_ -notin $owned })
    # The agent updater reports a failed update here.
    $updates = Join-Path $Root 'update'
    if (Test-Path -LiteralPath $updates) {
        $foreign += @(Get-ChildItem -LiteralPath $updates -Force -Name |
            Where-Object { $_ -notin 'result.json', 'result.json.new', 'error.log' })
    }
    if ($foreign.Count -gt 0) { throw "refusing to purge ${Root}: it is not a dedicated endpoint state directory" }
    if (-not $classified) {
        if (Test-Path -LiteralPath $keys) {
            throw 'endpoint-agent.exe is gone and local keys remain; restore the image before purging'
        }
        # The agent classifies every file it deletes. Without that
        # classification, leave a nonempty tree alone. An empty root can
        # still be removed below.
        $remaining = @(Get-ChildItem -LiteralPath $Root -Force -Recurse -File)
        if ($remaining.Count -gt 0) {
            throw 'endpoint-agent.exe is unavailable; restore the image before purging a nonempty endpoint state directory'
        }
    }
    # Identity is private to the service. An administrator takes ownership
    # only after the directory has been recognized, and only for purge.
    $out = & (Join-Path ([Environment]::SystemDirectory) 'takeown.exe') /F $Root /R /A /D Y 2>&1
    if ($LASTEXITCODE -ne 0) { throw "takeown failed ($LASTEXITCODE): $out" }
    # Grant on every item, including protected identity files that cannot
    # inherit a grant from the root. Abort before deleting the image if any
    # grant fails, so the operator can retry with the classifier available.
    $out = & (Join-Path ([Environment]::SystemDirectory) 'icacls.exe') $Root /grant:r "*S-1-5-32-544:F" /T /Q 2>&1
    if ($LASTEXITCODE -ne 0) { throw "icacls grant failed ($LASTEXITCODE): $out" }
}
if ($classified) {
    & $exe --apply-local-retention $Retention --service-config $config
    if ($LASTEXITCODE -ne 0) { throw "local retention $Retention failed" }
}
Remove-EndpointRegistration
foreach ($image in $images) {
    if (Test-Path -LiteralPath $image) { Remove-Item -LiteralPath $image -Force }
}
if ($Retention -eq 'purge' -and (Test-Path -LiteralPath $Root)) {
    if (Test-Path -LiteralPath $keys) { throw 'local keys remain after purge' }
    if (-not $classified) {
        $remaining = @(Get-ChildItem -LiteralPath $Root -Force -Recurse -File)
        if ($remaining.Count -gt 0) {
            throw 'endpoint-agent.exe is unavailable; restore the image before purging a nonempty endpoint state directory'
        }
    }
    # Remove-Item -Force rewrites the attributes of every file before
    # deleting it. Delete the classified tree without those extra writes.
    [IO.Directory]::Delete($Root, $true)
}
Write-Host $(if ($Retention -eq 'purge') {
    "Removed $name and purged local keys, model and queued evidence"
} else {
    "Removed $name; local keys, model and queued evidence kept"
})
