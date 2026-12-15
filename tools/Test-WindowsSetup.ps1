#requires -Version 7.0
# Exercise Setup's signal handling without a service or an elevated session.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$package = Join-Path $PSScriptRoot '../packaging/windows'
foreach ($script in 'Distribution.ps1', 'Install-DeviceAudit.ps1', 'Reinstall-DeviceAudit.ps1') {
    $tokens = $null
    $parseErrors = $null
    $null = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $package $script), [ref]$tokens, [ref]$parseErrors)
    if ($parseErrors) { throw "Fix the syntax in $script before packaging Setup. $parseErrors" }
}
. (Join-Path $package 'Distribution.ps1')

$root = Join-Path ([IO.Path]::GetTempPath()) ("setup-test-" + [guid]::NewGuid())
try {
    $evidence = Join-Path $root 'evidence'
    $null = New-Item -ItemType Directory -Path $evidence, (Join-Path $root 'identity') -Force
    if (Test-EndpointAdmission $root) { throw 'Fix rollback to purge when no admission exists.' }
    Set-Content (Join-Path $root 'identity/admission.json') '{}'
    if (-not (Test-EndpointAdmission $root)) { throw 'Fix rollback to keep an admitted identity.' }

    $offline = '2026-01-01T00:00:00Z first endpoint telemetry snapshot signed and queued'
    $online = '2026-01-01T00:00:00Z first endpoint telemetry snapshot queued for controller delivery sequence 42'
    $retired = Join-Path $evidence 'spool.acknowledged'
    if ((Get-EndpointReport $offline $evidence $false) -notlike '*queued locally*' -or
        (Get-EndpointReport $offline $evidence $true) -or
        (Get-EndpointReport "UTC mesh delivery configured from enrollment`n$offline" $evidence $false)) {
        throw 'Only report a local queue as sufficient when delivery is disabled.'
    }
    foreach ($explicit in $true, $false) {
        Remove-Item $retired -ErrorAction SilentlyContinue
        if (Get-EndpointReport $online $evidence $explicit) { throw 'Wait for controller acceptance before completing Setup.' }
        foreach ($bad in '{"seq', '{}', '{"sequence":null}', '{"sequence":-1}') {
            Set-Content $retired $bad
            if (Get-EndpointReport $online $evidence $explicit) { throw 'Retry an unreadable acknowledgement.' }
        }
        Set-Content $retired '{"sequence":41}'
        if (Get-EndpointReport $online $evidence $explicit) { throw 'Ignore acknowledgements from before this service start.' }
        Set-Content $retired '{"sequence":42}'
        if ((Get-EndpointReport $online $evidence $explicit) -notlike '*controller accepted*') {
            throw 'Recognize the current report after its acknowledgement is committed.'
        }
    }

    # A retained log and acknowledgement must never confirm another start.
    $log = Join-Path $evidence 'service.log'
    Set-Content $log $offline
    function Start-Service {}

    function Get-Service { return @{ Status = 'Running' } }
    try {
        $null = Start-EndpointAndConfirm 'fixture' $root $false 0
        throw 'Ignore the previous startup log when repairing a retained device.'
    } catch {
        if ($_.Exception.Message -notlike 'Telemetry confirmation timed out*') { throw }
    }

    function Start-Service {
        Add-Content $log 'UTC delivery relay "relay.example:443"'
        Add-Content $log ($online -replace '42$', '43')
    }
    $result = Start-EndpointAndConfirm 'fixture' $root $false 0
    if ($result -notlike 'Installed and enrolled.*queued*relay.example:443*' -or $result -like '*accepted*') {
        throw 'Keep a running admitted device pending while waiting for its first acknowledgement.'
    }
    Remove-Item (Join-Path $root 'identity/admission.json')
    try {
        $null = Start-EndpointAndConfirm 'fixture' $root $true 0
        throw 'Never claim enrollment when admission is missing.'
    } catch {
        if ($_.Exception.Message -notlike 'Telemetry confirmation timed out*') { throw }
    }
    Set-Content (Join-Path $root 'identity/admission.json') '{}'
    # Truncation can preserve file creation time on Windows.
    function Start-Service { Set-Content $log ($online -replace '42$', '43') }
    Set-Content $retired '{"sequence":43}'
    if ((Start-EndpointAndConfirm 'fixture' $root $false 0) -notlike '*controller accepted*') {
        throw 'Confirm the fresh report after its controller acknowledgement arrives.'
    }

    # The service may finish admission during shutdown. The fake uninstaller
    # records the selected policy without touching the machine's actual SCM.
    $name = 'fixture'
    $stage = $root
    $installDir = Join-Path $root 'program'
    $null = New-Item -ItemType Directory $installDir
    $receipt = Join-Path $root 'identity/admission.json'
    Remove-Item -LiteralPath $receipt
    Set-Content (Join-Path $stage 'Uninstall-EndpointService.ps1') @'
param($Root, $InstallDir, $Retention, [switch]$PurgeState)
if ($PurgeState) { $Retention = 'purge' }
Set-Content (Join-Path $Root 'policy') $Retention
'@
    $worker = [pscustomobject]@{ Status = 'Running' }
    $worker | Add-Member ScriptMethod WaitForStatus {
        if ($this.Status -ne 'StopPending') { throw 'Request a stop before checking admission.' }
        Set-Content $receipt '{}'
        $this.Status = 'Stopped'
    }
    $worker | Add-Member ScriptMethod Dispose {}
    function Get-CimInstance { return $worker }
    function Set-Service {}
    function Get-Service { return $worker }
    function Stop-Service { $worker.Status = 'StopPending' }
    $null = Undo-EndpointInstall
    if ((Get-Content (Join-Path $root 'policy')) -ne 'keep' -or -not (Test-Path $installDir)) {
        throw 'Wait for shutdown and preserve the installation when admission completes during stop.'
    }
    Remove-Item -LiteralPath $receipt
    $worker = $null
    $null = Undo-EndpointInstall
    if ((Get-Content (Join-Path $root 'policy')) -ne 'purge' -or (Test-Path $installDir)) {
        throw 'Remove the unadmitted installation after a failed clean install.'
    }

    # Setup must report the agent's own stop reason, because rollback of a
    # first install deletes service.log.
    $log = Join-Path $evidence 'service.log'
    if (Get-EndpointFailure $log ([IO.FileInfo]::new($log))) { throw 'Report no reason when the service wrote no log.' }
    [IO.File]::WriteAllText($log, "2026-01-01T00:00:00Z pipeline failed: installer expired`r`n")
    $before = [IO.FileInfo]::new($log)
    [IO.File]::AppendAllText($log, "2026-01-01T00:01:00Z starting: token`n")
    if (Get-EndpointFailure $log $before) { throw 'Ignore a stop reason from an earlier attempt.' }
    [IO.File]::AppendAllText($log, "2026-01-01T00:01:01Z refusing to start: evidence ACL`n2026-01-01T00:01:02Z pipeline failed: controller certificate is not trusted`n")
    if ((Get-EndpointFailure $log $before) -cne 'controller certificate is not trusted') { throw 'Report the last stop reason of this attempt.' }
    Rename-Item -LiteralPath $log -NewName 'service.log.previous'
    [IO.File]::WriteAllText($log, "2026-01-01T00:02:00Z refusing upgrade trial: state mismatch`n")
    if ((Get-EndpointFailure $log $before) -cne 'state mismatch') { throw 'Read a rotated log from its start.' }

    # The agent can refuse to start before the SCM reports Running.
    function Start-Service {
        [IO.File]::AppendAllText($log, "2026-01-01T00:03:00Z refusing to start: evidence directory is not private`n")
        throw 'Cannot start service fixture.'
    }
    try {
        $null = Start-EndpointAndConfirm 'fixture' $root $false 0
        throw 'Fail when the service cannot start.'
    } catch {
        if ($_.Exception.Message -cne 'The endpoint could not start: evidence directory is not private') { throw }
    }

    # An admitted identity keeps the installer config that fetches mesh
    # delivery on the next Setup run. Without admission both are removed.
    $enrollment = Join-Path $root 'enrollment'
    $null = New-Item -ItemType Directory $enrollment -Force
    foreach ($admitted in $true, $false) {
        Set-Content (Join-Path $enrollment 'bootstrap.json') '{}'
        Set-Content (Join-Path $enrollment 'installer.json') '{}'
        if (Remove-EnrollmentCredentials $root $admitted) { throw 'Remove credentials without reporting a problem.' }
        if ((Test-Path (Join-Path $enrollment 'bootstrap.json')) -or
            (Test-Path (Join-Path $enrollment 'installer.json')) -ne $admitted) {
            throw 'Keep only an admitted identity''s installer config after rollback.'
        }
    }

    # Post-enrollment delivery diagnostics must map each machine-readable failure
    # code to a concrete cause and fix, and keep an actionable message for
    # unknown codes.
    Set-Content (Join-Path $root 'identity/admission.json') '{}'
    Remove-Item $retired -ErrorAction SilentlyContinue
    function Get-Service { return @{ Status = 'Running' } }
    $diagnosticCases = @(
        @{ Code = 'relay_cert_pin_mismatch'; Expect = '*relay certificate changed*-PurgeState*' }
        @{ Code = 'relay_tls_failed'; Expect = '*TLS verification failed*relay.example:443*' }
        @{ Code = 'relay_unreachable'; Expect = '*relay.example:443*outbound TCP*' }
        @{ Code = 'relay_admission_denied'; Expect = '*refused this device*Manage device*' }
        @{ Code = 'mesh_admission_denied'; Expect = '*HTTP 403*Manage device*' }
        @{ Code = 'controller_unreachable'; Expect = '*controller did not answer*' }
        @{ Code = 'controller_unavailable'; Expect = '*HTTP 408/429/5xx*' }
        @{ Code = 'clock_skew_or_expired'; Expect = '*w32tm /resync*' }
        @{ Code = 'signature_rejected'; Expect = '*signing key*Revoke*-PurgeState*' }
        @{ Code = 'device_revoked'; Expect = '*PurgeState*' }
        @{ Code = 'sequence_replay'; Expect = '*snapshot or cloned*-PurgeState*' }
        @{ Code = 'enrollment_rejected'; Expect = '*Manage device*Onboarding*' }
        @{ Code = 'invalid_payload'; Expect = '*versions are compatible*' }
        @{ Code = 'ack_verification_failed'; Expect = '*acknowledgement key differs*' }
        @{ Code = 'future_unknown_code'; Expect = '*future_unknown_code*service.log*relay.example:443*' }
    )
    # Derive every deliveryReason* constant from Go source so a new reason without
    # a dedicated Windows diagnosis fails this check.
    $diagSource = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../apps/endpoint-agent/delivery_diagnostics.go') -Raw
    $goReasons = [regex]::Matches($diagSource, 'deliveryReason\w+\s*=\s*"([a-z0-9_]+)"') |
        ForEach-Object { $_.Groups[1].Value } | Where-Object { $_ -ne 'unknown' }
    if (-not $goReasons) { throw 'No deliveryReason constants found in delivery_diagnostics.go.' }
    foreach ($code in $goReasons) {
        $msg = Get-EndpointDeliveryDiagnosis $code 'relay.example:443'
        if (-not $msg -or $msg -like "Delivery failed with code '$code'*") {
            throw "Distribution.ps1 Get-EndpointDeliveryDiagnosis fell back to generic text for '$code': $msg"
        }
    }
    # A package that fails release verification names the one remedy.
    $badPackage = Join-Path $Root 'bad-package'
    $null = New-Item -ItemType Directory -Path $badPackage
    Set-Content -LiteralPath (Join-Path $badPackage 'provenance.json') '{}'
    Set-Content -LiteralPath (Join-Path $badPackage 'provenance.p7s') 'not a signature'
    # Read-Distribution reads $PackageDir and $stage from its caller's scope.
    $refusal = & {
        $PackageDir, $stage = $badPackage, (New-Item -ItemType Directory -Path (Join-Path $Root 'bad-stage')).FullName
        try { $null = Read-Distribution; 'accepted' } catch { $_.Exception.Message }
    }
    if ($refusal -notlike 'The release signature is not valid CMS.*Download Setup again from Onboarding*do not install*') {
        throw "Unexpected distribution refusal: $refusal"
    }
    foreach ($case in $diagnosticCases) {
        $code = $case.Code
        function Start-Service {
            [IO.File]::AppendAllText($log, "2026-01-01T00:00:00Z delivery relay `"relay.example:443`"`n2026-01-01T00:00:01Z first endpoint telemetry snapshot queued for controller delivery sequence 44`n2026-01-01T00:00:02Z delivery failed reason=$($code): synthetic detail`n")
        }
        $diag = Start-EndpointAndConfirm 'fixture' $root $false 0
        if ($diag -notlike "*($code)*" -or $diag -notlike $case.Expect) {
            throw "Unexpected Windows Setup diagnosis for '$code': $diag"
        }
    }

    # Timeout before a first sample is queued still reports the observed delivery
    # failure reason rather than a generic connectivity message.
    function Start-Service {
        [IO.File]::AppendAllText($log, "2026-01-01T00:00:00Z delivery relay `"relay.example:443`"`n2026-01-01T00:00:02Z delivery failed reason=relay_cert_pin_mismatch: synthetic detail`n")
    }
    try {
        $null = Start-EndpointAndConfirm 'fixture' $root $false 0
        throw 'Fail when confirmation times out before a sample is queued.'
    } catch {
        if ($_.Exception.Message -notlike 'Telemetry confirmation timed out (relay_cert_pin_mismatch).*relay certificate changed*') {
            throw "Expected timed-out diagnosis, got: $($_.Exception.Message)"
        }
    }

    # A service that stops cleanly on revoked_key without a pipeline failed line
    # must still report the device_revoked diagnosis instead of an unknown stop.
    function Start-Service {
        [IO.File]::AppendAllText($log, "2026-01-01T00:00:00Z delivery relay `"relay.example:443`"`n2026-01-01T00:00:01Z delivery failed reason=device_revoked: controller rejected evidence (revoked_key)`n2026-01-01T00:00:02Z server admission ended; service will not resume this identity`n")
    }
    function Get-Service { return @{ Status = 'Stopped' } }
    try {
        $null = Start-EndpointAndConfirm 'fixture' $root $false 0
        throw 'Fail when the service stops on device_revoked.'
    } catch {
        if ($_.Exception.Message -notlike '*device_revoked*' -or $_.Exception.Message -notlike '*PurgeState*') {
            throw "Expected device_revoked stop diagnosis, got: $($_.Exception.Message)"
        }
    }
} finally {
    Remove-Item -LiteralPath $root -Recurse -Force
}
