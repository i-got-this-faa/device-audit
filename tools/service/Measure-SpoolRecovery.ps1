#requires -Version 7.3
<#
.SYNOPSIS
Records a stopped-service checkpoint for the TST08 Windows qualification.
.DESCRIPTION
Run elevated on a dedicated endpoint. Keep the JSON report in the private lab.
The script reads the queue and selected loss counters. It does not start or
stop the service, move records, change permissions, or consume acknowledgements.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ServiceConfig,
    [Parameter(Mandatory)][string]$Report,
    [Parameter(Mandatory)][string]$Phase
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $IsWindows) { throw 'Run this checkpoint on the Windows test endpoint.' }

function Get-StoppedEndpoint {
    $endpoint = Get-CimInstance Win32_Service -Filter "Name='DeviceAuditEndpoint'"
    if ($null -eq $endpoint -or $endpoint.State -ne 'Stopped' -or
        $endpoint.StartName -notin @('NT AUTHORITY\LocalService', 'LocalService')) {
        throw 'Stop the installed LocalService endpoint before taking a checkpoint.'
    }
    $endpoint
}

function Read-SpoolRecord([IO.FileInfo]$File) {
    $bytes = [IO.File]::ReadAllBytes($File.FullName)
    $envelope = [Text.Encoding]::UTF8.GetString($bytes) | ConvertFrom-Json
    if ($envelope.schema_version -ne 'device-audit.evidence.v1' -or
        [long]$envelope.sequence -lt 2 -or [string]::IsNullOrEmpty($envelope.signature)) {
        throw "Invalid evidence envelope in $($File.Name)"
    }
    [ordered]@{
        sequence = [long]$envelope.sequence
        bytes = $bytes.Length
        file_sha256 = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
        signature_sha256 = [Convert]::ToHexString(
            [Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($envelope.signature))).ToLowerInvariant()
        payload_sha256 = $envelope.payload_sha256
        expires_at = $envelope.expires_at
    }
}

$started = [DateTimeOffset]::UtcNow
$endpoint = Get-StoppedEndpoint
$configPath = (Get-Item -LiteralPath $ServiceConfig).FullName
$expectedArgs = '--service --service-config "' + $configPath + '"'
if (-not $endpoint.PathName.EndsWith($expectedArgs, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'The supplied service config must match the installed service command.'
}
$config = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json -AsHashtable
$dir = (Get-Item -LiteralPath $config.evidence_dir).FullName
$reportPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Report)
if ($reportPath.StartsWith($dir.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase) -or
    $reportPath.StartsWith($config.state_dir.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Write checkpoints outside the service state and evidence directories.'
}
$drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($dir))
$freeBytes = $drive.AvailableFreeSpace
$records = @(Get-ChildItem -LiteralPath $dir -File -Force |
    Where-Object Name -Match '^spool-[0-9]{16}\.json$' | Sort-Object Name | ForEach-Object {
        $record = Read-SpoolRecord $_
        if ($_.Name -ne ('spool-{0:D16}.json' -f $record.sequence)) {
            throw 'Spool filename disagrees with its signed sequence.'
        }
        $record
    })
[long]$queueBytes = 0
foreach ($record in $records) { $queueBytes += $record.bytes }
$ack = Get-Item -LiteralPath (Join-Path $dir 'spool.acknowledged') -ErrorAction SilentlyContinue
$pending = Get-Item -LiteralPath (Join-Path $dir 'spool.pending') -ErrorAction SilentlyContinue
$ackRecord = if ($null -ne $ack) { Read-SpoolRecord $ack }
$logEvents = @(foreach ($name in @('service.log.previous', 'service.log')) {
    $path = Join-Path $dir $name
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { continue }
    foreach ($line in Get-Content -LiteralPath $path) {
        if ($line -match '^(\S+) .*; (\d+) snapshots, (\d+) not signed, (\d+) rejected by spool, last spool sequence (\d+)$') {
            @{ utc = $Matches[1]; event = 'sampling_summary'; snapshots = [long]$Matches[2]
               unsigned = [long]$Matches[3]; rejected = [long]$Matches[4]; last_spool_sequence = [long]$Matches[5] }
        } elseif ($line -match '^(\S+) signed evidence spool full; retained queued records and rejected new evidence$') {
            @{ utc = $Matches[1]; event = 'overflow_observed' }
        } elseif ($line -match '^(\S+) (\d+) snapshots rejected by spool before sampling failed$') {
            @{ utc = $Matches[1]; event = 'sampling_failed'; rejected = [long]$Matches[2] }
        }
    }
})
$os = Get-CimInstance Win32_OperatingSystem
$null = Get-StoppedEndpoint
$result = [ordered]@{
    phase = $Phase
    started_utc = $started.ToString('o')
    completed_utc = [DateTimeOffset]::UtcNow.ToString('o')
    boot_utc = $os.LastBootUpTime.ToUniversalTime().ToString('o')
    windows_build = $os.BuildNumber
    evidence_drive_free_bytes = $freeBytes
    max_evidence_records = ($config['max_evidence_records'] ?? 4096)
    max_evidence_bytes = $config.max_evidence_bytes
    queue_bytes = $queueBytes
    records = $records
    acknowledged = $ackRecord
    pending_bytes = if ($null -ne $pending) { $pending.Length } else { $null }
    log_events = $logEvents
}
# CreateNew preserves previous checkpoints, including after a reboot.
$stream = [IO.File]::Open($reportPath, [IO.FileMode]::CreateNew)
try {
    $json = [Text.Encoding]::UTF8.GetBytes(($result | ConvertTo-Json -Depth 6))
    $stream.Write($json)
} finally {
    $stream.Dispose()
}
