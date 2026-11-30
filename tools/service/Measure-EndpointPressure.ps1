#requires -Version 7.3
<#
.SYNOPSIS
Observes an installed test service during a bounded CPU and RAM pressure window.
.DESCRIPTION
Use on a dedicated Windows endpoint. The script leaves service configuration,
identity and evidence in place. Launch training or the inference worker probe
from another console after the measurement window opens.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Report,
    [Parameter(Mandatory)][ValidateRange(0, 32)][int]$CpuWorkers,
    [Parameter(Mandatory)][ValidateRange(0, 8192)][int]$MemoryMiB,
    [ValidateRange(120, 1800)][int]$Seconds = 300
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not $IsWindows) { throw 'This measurement requires Windows.' }
$machine = Get-CimInstance Win32_ComputerSystem
if ($CpuWorkers -ge $machine.NumberOfLogicalProcessors) {
    throw 'Reserve at least one logical processor outside the requested CPU load.'
}
$os = Get-CimInstance Win32_OperatingSystem
if ($CpuWorkers -eq 0 -and $MemoryMiB -ne 0) {
    throw 'Use at least one CPU worker when requesting memory pressure.'
}
if ($MemoryMiB * 1KB -gt $os.FreePhysicalMemory / 2) {
    throw 'Requested memory exceeds half the currently available physical memory.'
}
function Get-RunningService {
    $service = Get-CimInstance Win32_Service -Filter "Name='DeviceAuditEndpoint'"
    if ($null -eq $service -or $service.State -ne 'Running' -or
        $service.StartName -notin @('NT AUTHORITY\LocalService', 'LocalService')) {
        throw 'Start the installed DeviceAuditEndpoint service as LocalService.'
    }
    $service
}

$initial = Get-RunningService
$reportPath = (New-Item -ItemType File -Path $Report -ErrorAction Stop).FullName
$jobs = [Collections.Generic.List[System.Management.Automation.Job]]::new()
$workerPids = [Collections.Generic.List[int]]::new()
$samples = [Collections.Generic.List[object]]::new()
$result = [ordered]@{
    service_pid = $initial.ProcessId
    hardware_model = $machine.Model
    logical_processors = $machine.NumberOfLogicalProcessors
    windows_build = $os.BuildNumber
    image_sha256 = $null
    cpu_workers = $CpuWorkers
    memory_mib = $MemoryMiB
    requested_seconds = $Seconds
    window_start_utc = $null
    window_end_utc = $null
    pressure_window_completed = $false
    samples = $samples
}

try {
    $endpoint = Get-Process -Id $initial.ProcessId
    $result.image_sha256 = (Get-FileHash -LiteralPath $endpoint.Path -Algorithm SHA256).Hash
    for ($i = 0; $i -lt $CpuWorkers; $i++) {
        $ram = if ($i -eq 0) { $MemoryMiB } else { 0 }
        $job = Start-Job -ArgumentList $ram, ($Seconds + 90) -ScriptBlock {
            param([int]$Ram, [int]$MaxSeconds)
            $ErrorActionPreference = 'Stop'
            $timer = [Diagnostics.Stopwatch]::StartNew()
            $pages = [Collections.Generic.List[byte[]]]::new()
            for ($block = 0; $block -lt $Ram; $block++) {
                $bytes = [byte[]]::new(1MB)
                for ($offset = 0; $offset -lt $bytes.Length; $offset += [Environment]::SystemPageSize) {
                    $bytes[$offset] = 1
                }
                $pages.Add($bytes)
            }
            $PID
            while ($timer.Elapsed.TotalSeconds -lt $MaxSeconds) {
                # Keep one runnable thread and periodically touch the allocated pages.
                $slice = [Diagnostics.Stopwatch]::StartNew()
                while ($slice.ElapsedMilliseconds -lt 200) {}
                foreach ($bytes in $pages) {
                    for ($offset = 0; $offset -lt $bytes.Length; $offset += [Environment]::SystemPageSize) {
                        $bytes[$offset] = 1
                    }
                }
            }
        }
        $jobs.Add($job)
    }
    $ready = [Diagnostics.Stopwatch]::StartNew()
    foreach ($job in $jobs) {
        $worker = $null
        do {
            if ($job.State -notin @('NotStarted', 'Running') -or $ready.Elapsed.TotalSeconds -ge 60) {
                throw 'A pressure worker failed to become ready within 60 seconds.'
            }
            $worker = Receive-Job -Job $job
            if ($null -eq $worker) { Start-Sleep -Milliseconds 250 }
        } until ($null -ne $worker)
        $workerPids.Add([int]$worker)
    }
    $result.window_start_utc = [DateTime]::UtcNow.ToString('o')
    Write-Host "Pressure window open for $Seconds seconds."
    $window = [Diagnostics.Stopwatch]::StartNew()
    do {
        $current = Get-RunningService
        if ($current.ProcessId -ne $initial.ProcessId) { throw 'Service restarted during the pressure window.' }
        $endpoint = Get-Process -Id $initial.ProcessId
        $observedWorkers = foreach ($workerPid in $workerPids) {
            $p = Get-Process -Id $workerPid
            [ordered]@{ cpu_ms = $p.TotalProcessorTime.TotalMilliseconds; working_set_bytes = $p.WorkingSet64 }
        }
        $samples.Add([ordered]@{
            utc = [DateTime]::UtcNow.ToString('o')
            free_physical_kib = (Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory
            service_cpu_ms = $endpoint.TotalProcessorTime.TotalMilliseconds
            service_working_set_bytes = $endpoint.WorkingSet64
            service_process_lifetime_peak_working_set_bytes = $endpoint.PeakWorkingSet64
            pressure_workers = @($observedWorkers)
        })
        if ($window.Elapsed.TotalSeconds -ge $Seconds) { break }
        Start-Sleep -Seconds 5
    } while ($true)
    $result.pressure_window_completed = $true
} finally {
    $result.window_end_utc = [DateTime]::UtcNow.ToString('o')
    foreach ($job in $jobs) { Remove-Job -Job $job -Force -ErrorAction Continue }
    $result | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $reportPath -Encoding utf8NoBOM
}
