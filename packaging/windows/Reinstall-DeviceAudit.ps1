#requires -Version 7.4
#requires -RunAsAdministrator
<#
.SYNOPSIS
Reinstalls a removed DeviceAuditEndpoint service (PKG04 #137).

.DESCRIPTION
Run this from an elevated x64 PowerShell 7.4+ session after
Uninstall-EndpointService.ps1. A retained identity is registered again and
started with the existing service.json. No bootstrap is submitted. A purged
identity does not start a worker and does not enroll the previous device;
use Install-DeviceAudit.ps1 with a new bootstrap after the empty directories
are removed. A server-ended admission (revoked or retired) is refused. This
script does not call the controller and does not clear a server retirement.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PackageDir,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{64}\z')][string]$SignerSHA256,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{40}\z')][string]$SourceCommit,
    [ValidatePattern('\A[0-9a-f]{64}\z')][string]$ModelPublisherSHA256,
    [switch]$ConfirmReport,
    [string]$EnrollmentConfig,
    [string]$ErrorLog,
    [string]$ReportFile,
    [ValidateRange(15, 600)][int]$StartupTimeoutSeconds = 180
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
if (-not $IsWindows -or [Runtime.InteropServices.RuntimeInformation]::OSArchitecture -ne 'X64' -or
    [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture -ne 'X64' -or
    [Environment]::OSVersion.Version.Build -lt 17763) {
    throw 'Use x64 PowerShell 7.4+ on Windows 10 1809 (build 17763) or later. See the release support matrix.'
}

$name = 'DeviceAuditEndpoint'
$programFiles = [Environment]::GetFolderPath('ProgramFiles')
$root = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'DeviceAudit\Endpoint'
$installDir = Join-Path $programFiles 'DeviceAudit'
$stage = Join-Path $programFiles ("DeviceAudit-install-" + [guid]::NewGuid())
$config = Join-Path $root 'service.json'
$sc = Join-Path ([Environment]::SystemDirectory) 'sc.exe'
$privateDacl = 'D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
$trustedAccounts = @('S-1-5-18', 'S-1-5-32-544', [Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
. (Join-Path $PSScriptRoot 'Distribution.ps1')

$lock = [Threading.Mutex]::new($false, 'Global\DeviceAuditEndpointReinstall')
$locked = $false
$stageOwned = $false
$registered = $false
try {
    try { $locked = $lock.WaitOne(0) } catch [Threading.AbandonedMutexException] { $locked = $true }
    if (-not $locked) { throw 'Another reinstall is in progress.' }
    if (Get-Service -Name $name -ErrorAction SilentlyContinue) { throw "Uninstall $name before reinstalling it." }
    New-PrivateDirectory $stage
    $stageOwned = $true
    $null = Read-Distribution
    if ($ConfirmReport -and ((Get-EndpointSetupState) -ne 'retained')) {
        throw 'Restore the retained service configuration and admission before running Setup again.'
    }
    if (-not (Test-Path -LiteralPath $config)) {
        if ($ConfirmReport) { throw 'Restore the missing service.json before retrying Setup.' }
        Write-Host 'No retained endpoint identity was found. Reinstall will not start a worker. Remove empty DeviceAudit directories and run Install-DeviceAudit.ps1 with a new bootstrap.'
        return
    }
    $agent = Join-Path $stage 'endpoint-agent.exe'
    $decision = @(& $agent --plan-reinstall --service-config $config | ForEach-Object { "$_" })
    if ($LASTEXITCODE -ne 0) { throw "Reinstall refused: $($decision -join ' ')" }
    if ($decision.Count -ne 1 -or $decision[0] -notin 'resume_retained', 'enroll_new') {
        throw "Unexpected reinstall plan: $($decision -join ' ')"
    }
    if ($decision[0] -eq 'enroll_new') {
        if ($ConfirmReport) { throw 'Restore the missing identity from backup before retrying Setup.' }
        Write-Host 'Local identity was purged. Reinstall will not start a worker or enroll the previous device. Remove empty DeviceAudit directories and run Install-DeviceAudit.ps1 with a new bootstrap.'
        return
    }
    # The retained keys open only under the account that created them. An
    # identity without the LocalSystem record came from a LocalService release.
    $account = Join-Path $root 'service-account'
    $recorded = if (Test-Path -LiteralPath $account -PathType Leaf) { [IO.File]::ReadAllText($account).Trim() } else { '' }
    if ($recorded -cne 'LocalSystem') {
        throw 'The retained identity was not created by a LocalSystem service, so this release cannot open it. Uninstall with -PurgeState after its queued evidence is delivered, then run Install-DeviceAudit.ps1 with a new bootstrap.'
    }
    if (-not (Test-Path -LiteralPath $installDir)) { throw 'The Program Files installation directory is missing.' }
    Copy-Item -LiteralPath $agent -Destination (Join-Path $installDir 'endpoint-agent.exe') -Force
    foreach ($file in 'Uninstall-EndpointService.ps1', 'provenance.json', 'provenance.p7s') {
        Copy-Item -LiteralPath (Join-Path $stage $file) -Destination (Join-Path $installDir $file) -Force
    }
    $installed = Join-Path $installDir 'endpoint-agent.exe'
    $binPath = "`"$installed`" --service --service-config `"$config`""
    function Invoke-Sc([string[]]$Arguments) {
        $out = & $sc @Arguments 2>&1
        if ($LASTEXITCODE -ne 0) { throw "sc.exe $($Arguments -join ' ') failed ($LASTEXITCODE): $out" }
    }
    if ($EnrollmentConfig) {
        $settings = Get-Content -LiteralPath $config -Raw | ConvertFrom-Json -AsHashtable
        $credential = Get-RepairCredentialPath $root $settings
        # The service checks the private receipt before contacting any replacement origin.
        $replacement = Copy-EnrollmentConfig $EnrollmentConfig $credential
    }
    $startup = if ($ConfirmReport) { 'demand' } else { 'auto' }
    Invoke-Sc @('create', $name, 'binPath=', $binPath, 'obj=', 'LocalSystem', 'start=', $startup, 'DisplayName=', 'Device Audit endpoint collector')
    $registered = $true
    Invoke-Sc @('description', $name, 'Samples endpoint telemetry and signs it with the admitted device identity.')
    Invoke-Sc @('sidtype', $name, 'unrestricted')
    Invoke-Sc @('privs', $name, 'SeChangeNotifyPrivilege')
    if ($ConfirmReport) {
        $settings = Get-Content -LiteralPath $config -Raw | ConvertFrom-Json -AsHashtable
        $report = Start-EndpointAndConfirm $name $root ($null -ne $settings['delivery']) $StartupTimeoutSeconds
    }
    Invoke-Sc @('failure', $name, 'reset=', '86400', 'actions=', 'restart/60000/restart/60000/restart/60000')
    Invoke-Sc @('failureflag', $name, '1')
    if ($ConfirmReport) {
        Set-Service -Name $name -StartupType Automatic
        if ((Get-Service -Name $name).Status -ne 'Running') { throw 'The repaired service stopped. Check evidence/service.log and rerun Setup.' }
        if ($EnrollmentConfig) { $report = Format-EnrollmentCompletionReport $report $replacement.RemovableMedia }
        Write-SetupMessage $ReportFile $report
        Write-Host $report
    } else {
        Start-Service -Name $name
    }
    Install-RatingPrompt $stage
    Write-Host "Reinstalled $name with the retained local identity."
} catch {
    $message = $_.Exception.Message
    if ($registered) {
        try {
            $null = Undo-EndpointInstall -Repair
            $message += ' Resolve the service error in evidence/service.log, then run DeviceAuditSetup.exe again with the retained identity.'
        } catch {
            $message += " Run Uninstall-EndpointService.ps1 -Retention keep before retrying Setup. $($_.Exception.Message)"
        }
    }
    Write-SetupMessage $ErrorLog $message
    throw $message
} finally {
    if ($stageOwned) {
        try { Remove-Item -LiteralPath $stage -Recurse -Force } catch {
            Write-Warning "Could not remove private staging directory $stage. Remove it from an elevated session."
        }
    }
    if ($locked) { $lock.ReleaseMutex() }
    $lock.Dispose()
}
