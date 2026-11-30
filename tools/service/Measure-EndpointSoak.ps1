#requires -Version 7.3
<#
.SYNOPSIS
Records live SCM, memory and queue observations for TST05.
.DESCRIPTION
Run elevated in the private Windows lab. The observer never stops the service,
opens an envelope, or changes service state. A run interrupted before the
end marker leaves a partial journal for investigation.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ServiceConfig,
    [Parameter(Mandatory)][string]$Report,
    [ValidateRange(1, 168)][int]$Hours = 72
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $IsWindows) { throw 'Run this observer on the Windows test endpoint.' }

function Get-Endpoint {
    Get-CimInstance Win32_Service -Filter "Name='DeviceAuditEndpoint'"
}

function Get-RunIdentity {
    $service = Get-Endpoint
    if ($null -eq $service -or $service.StartName -notin @('NT AUTHORITY\LocalService', 'LocalService') -or
        $service.PathName -notmatch '^"([^"]+)" --service --service-config "([^"]+)"$' -or
        $Matches[2] -ne $configPath) {
        throw 'The installed LocalService command must reference the supplied config.'
    }
    $exe = $Matches[1]
    $os = Get-CimInstance Win32_OperatingSystem
    @{
        windows_version = $os.Version
        windows_build = $os.BuildNumber
        boot_utc = $os.LastBootUpTime.ToUniversalTime().ToString('o')
        executable_sha256 = (Get-FileHash -LiteralPath $exe).Hash
        config_sha256 = (Get-FileHash -LiteralPath $configPath).Hash
        sampling_sha256 = (Get-FileHash -LiteralPath $config.sampling_config).Hash
    }
}

function Write-Row($Row) {
    $writer.WriteLine(($Row | ConvertTo-Json -Compress -Depth 5))
}

$configPath = (Get-Item -LiteralPath $ServiceConfig).FullName
$config = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json -AsHashtable
if (-not $config.sampling_config -or -not $config.inference -or
    -not $config.delivery -or -not $config.delivery.diagnostic_controller_key_file) {
    throw 'Configure sampling, inference and managed diagnostic delivery before observing.'
}
$evidence = (Get-Item -LiteralPath $config.evidence_dir).FullName
$reportPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Report)
foreach ($dir in @($evidence, $config.state_dir)) {
    if ($reportPath.StartsWith($dir.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Write the report outside the service state and evidence directories.'
    }
}

$identity = Get-RunIdentity
$stream = [IO.File]::Open($reportPath, [IO.FileMode]::CreateNew)
$writer = [IO.StreamWriter]::new($stream)
try {
    $writer.AutoFlush = $true
    $maxRecords = if ($config['max_evidence_records']) { $config['max_evidence_records'] } else { 4096 }
    Write-Row @{
        type = 'start'
        schema = 'tst05-observer.v1'
        hours = $Hours
        identity = $identity
        max_queue_records = $maxRecords
        max_queue_bytes = $config.max_evidence_bytes
    }
    $clock = [Diagnostics.Stopwatch]::StartNew()
    do {
        $elapsedHours = $clock.Elapsed.TotalHours
        $row = @{ type = 'sample'; utc = [DateTimeOffset]::UtcNow.ToString('o') }
        $process = $null
        $stage = 'service_query'
        try {
            $service = Get-Endpoint
            $row.state = if ($null -eq $service) { 'Missing' } else { $service.State }
            if ($row.state -eq 'Running') {
                $stage = 'process_query'
                $process = Get-Process -Id $service.ProcessId
                $row.pid = $process.Id
                $row.process_started_utc = $process.StartTime.ToUniversalTime().ToString('o')
                $row.working_set_bytes = $process.WorkingSet64
                $row.private_bytes = $process.PrivateMemorySize64
                $row.peak_working_set_bytes = $process.PeakWorkingSet64
            }
            $stage = 'queue_query'
            [long]$bytes = 0
            $count = 0
            foreach ($file in Get-ChildItem -LiteralPath $evidence -File -Filter 'spool-*.json') {
                if ($file.Name -match '^spool-[0-9]{16}\.json$') {
                    $count++
                    $bytes += $file.Length
                }
            }
            $row.queue_bytes = $bytes
            $row.queue_records = $count
        } catch {
            $row.error = $stage
        } finally {
            if ($null -ne $process) { $process.Dispose() }
        }
        Write-Row $row
        if ($elapsedHours -ge $Hours) { break }
        Start-Sleep -Seconds 5
    } while ($true)
    Write-Row @{ type = 'end'; identity = (Get-RunIdentity) }
} finally {
    $writer.Dispose()
}
