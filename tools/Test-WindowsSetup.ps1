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
    Set-Content $log "UTC Enrolled as old-name`n$offline"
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
    if ($result -notlike 'Installed and enrolled.*queued*relay.example:443*' -or $result -like '*accepted*' -or $result -like '*old-name*') {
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
    function Start-Service {
        Set-Content $log '2026-01-01T00:00:00Z Enrolled as win-lab-002'
        Add-Content $log ($online -replace '42$', '43')
    }
    Set-Content $retired '{"sequence":43}'
    if ((Start-EndpointAndConfirm 'fixture' $root $false 0) -notlike '*controller accepted*Device name: win-lab-002') {
        throw 'Show the name assigned during this attempt alongside the acknowledged report.'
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
    $marker = Join-Path $root 'identity/admission.pending'
    Set-Content $marker 'pending'
    $retry = Undo-EndpointInstall
    if ((Get-Content (Join-Path $root 'policy')) -ne 'keep' -or $retry -notlike '*DeviceAuditSetup.exe*') {
        throw 'Keep uncertain admissions and explain how to resume Setup.'
    }
    Remove-Item $marker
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

    # Keep the controller's naming conflict available to the wizard after
    # cleanup removes service.log. A later attempt must ignore that conflict.
    function Start-Service {
        [IO.File]::AppendAllText($log, "2026-01-01T00:04:00Z pipeline failed: HTTP 409: device name taken. Choose another ID.`n")
    }
    function Get-Service { return @{ Status = 'Stopped' } }
    $errorPath = Join-Path $root 'install-error.txt'
    try {
        $null = Start-EndpointAndConfirm 'fixture' $root $false 0
        throw 'Setup reported success with a duplicate device name.'
    } catch {
        Write-SetupMessage $errorPath $_.Exception.Message
    }
    $before = [IO.FileInfo]::new($log)
    if ((Get-Content -LiteralPath $errorPath -Raw) -notlike '*HTTP 409: device name taken*Choose another ID*' -or
        (Get-EndpointFailure $log $before)) {
        throw 'Report the duplicate name for this attempt only.'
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

    $settings = @{ enrollment = @{ config_file = Join-Path $enrollment 'installer.json' } }
    Set-Content $receipt '{}'
    if ((Get-RepairCredentialPath $root $settings) -ne $settings.enrollment.config_file) {
        throw 'Allow a replacement for an admitted identity missing mesh delivery.'
    }
    foreach ($file in 'controller-mesh.pub', 'controller-ack.pub', 'derp-region.json', 'mesh-address') {
        Set-Content (Join-Path $root "identity/$file") 'fixture'
    }
    try {
        $null = Get-RepairCredentialPath $root $settings
        throw 'Refuse replacement when mesh delivery is present.'
    } catch {
        if ($_.Exception.Message -notlike 'Mesh delivery is already provisioned*') { throw }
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
    # The installer's enrollment config keys must follow the Go contract.
    $contractSource = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../packages/contracts/enrollment_installer_v1.go') -Raw
    $configStruct = [regex]::Match($contractSource, '(?s)type EnrollmentConfigV1 struct \{(.*?)\n\}').Groups[1].Value
    $goKeys = [regex]::Matches($configStruct, 'json:"([a-z_]+)"') | ForEach-Object { $_.Groups[1].Value }
    if (-not $goKeys -or (Compare-Object @($goKeys) @($script:EnrollmentConfigKeys))) {
        throw "Distribution.ps1 enrollment config keys differ from contracts.EnrollmentConfigV1: $($goKeys -join ',')"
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

    # WP19-B: Copy-EnrollmentConfig ACL resilience, schema validation,
    # -Secret icacls fix, and DeviceAuditSetup.iss newest-config selection.
    $trustedSids = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-21-1000-2000-3000-500')
    $standardUserSid = 'S-1-5-21-1000-2000-3000-1001'
    $otherUserSid = 'S-1-5-21-1000-2000-3000-1002'
    $installerAdminSid = 'S-1-5-21-1000-2000-3000-500'
    $fixtureKey = 'b' * 64
    $validConfigObj = [ordered]@{
        schema_version = 'device-audit.enrollment-config.v1'
        deployment_id  = 'deployment:test-1'
        installer_id   = ('a' * 32)
        origins        = @('https://controller.example', 'https://backup.example:8443')
        ca_pem         = $null
        device_prefix  = 'win-lab'
        installer_key  = $fixtureKey
        expires_at     = '2027-06-01T12:00:00Z'
    }
    $validConfigJson = $validConfigObj | ConvertTo-Json -Depth 4 -Compress
    $configDir = Join-Path $root 'configs'
    $null = New-Item -ItemType Directory -Path $configDir -Force
    $validConfigPath = Join-Path $configDir 'device-audit-enrollment.json'
    [IO.File]::WriteAllText($validConfigPath, $validConfigJson, [Text.UTF8Encoding]::new($false))
    $selectedPath = Join-Path $root 'selected-config.txt'
    $prefixPath = Join-Path $root 'device-prefix.txt'
    [IO.File]::WriteAllLines($selectedPath, @($validConfigPath), [Text.UTF8Encoding]::new($true))
    Write-EnrollmentPrefixFile $selectedPath $prefixPath
    if ([IO.File]::ReadAllText($prefixPath) -cne 'win-lab') {
        throw 'The wizard preview file must contain only the validated device prefix.'
    }

    # 1. Copy-EnrollmentConfig accepts read-only broad ACLs on a file the
    # installing administrator owns (their Downloads), and no-ACL removable
    # media (FAT/exFAT).
    $broadReadAcl = @{
        SupportsAcls = $true
        HasDacl      = $true
        OwnerSid     = $installerAdminSid
        Aces         = @(
            @{ Sid = 'S-1-5-18'; Rights = 'FullControl'; Type = 'Allow' }
            @{ Sid = 'S-1-5-32-544'; Rights = 'FullControl'; Type = 'Allow' }
            @{ Sid = $installerAdminSid; Rights = 'FullControl'; Type = 'Allow' }
            @{ Sid = 'S-1-5-32-545'; Rights = 'ReadAndExecute'; Type = 'Allow' }
            @{ Sid = 'S-1-5-11'; Rights = 'Read'; Type = 'Allow' }
            @{ Sid = 'S-1-1-0'; Rights = 0x80000000u; Type = 'Allow' }
            @{ Sid = 'S-1-1-0'; Rights = 'Write'; Type = 'Deny' }
        )
    }
    $broadReadDecision = Test-EnrollmentConfigAcl -OwnerSid $broadReadAcl.OwnerSid -Aces $broadReadAcl.Aces -TrustedSids $trustedSids -SupportsAcls $true -HasDacl $true
    if (-not $broadReadDecision.Allowed -or $broadReadDecision.RemovableMedia) {
        throw "Accept read-only broad ACLs on an administrator-owned file: $($broadReadDecision | ConvertTo-Json -Compress)"
    }
    $stagedRead = Join-Path $root 'stage-read.json'
    $copyRead = Copy-EnrollmentConfig $validConfigPath $stagedRead -Acl $broadReadAcl -TrustedSids $trustedSids
    if ($copyRead.DevicePrefix -cne 'win-lab' -or $copyRead.RemovableMedia -or ([IO.File]::ReadAllText($stagedRead) -cne $validConfigJson)) {
        throw 'Copy-EnrollmentConfig must stage valid read-only config bytes without removable-media flag.'
    }
    $normalReport = Format-EnrollmentCompletionReport 'The controller accepted a signed telemetry report.' $false
    $normalLines = @($normalReport -split "`r?`n")
    if ($normalLines.Count -ne 2 -or $normalLines[1] -notlike '*delete*downloaded*' -or $normalLines[1] -like '*removable media*') {
        throw "Expected one short delete-downloaded-copy line, got: $normalReport"
    }

    # Valid config with an embedded PEM certificate must also pass.
    $rsa = [Security.Cryptography.RSA]::Create(2048)
    try {
        $req = [Security.Cryptography.X509Certificates.CertificateRequest]::new(
            'CN=device-audit-test-ca', $rsa,
            [Security.Cryptography.HashAlgorithmName]::SHA256,
            [Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $cert = $req.CreateSelfSigned([DateTimeOffset]::UtcNow.AddMinutes(-5), [DateTimeOffset]::UtcNow.AddHours(1))
        try { $testCaPem = $cert.ExportCertificatePem() } finally { $cert.Dispose() }
    } finally { $rsa.Dispose() }
    $caConfigObj = [ordered]@{}
    foreach ($k in $validConfigObj.Keys) { $caConfigObj[$k] = $validConfigObj[$k] }
    $caConfigObj['ca_pem'] = $testCaPem
    $caConfigPath = Join-Path $configDir 'with-ca.json'
    [IO.File]::WriteAllText($caConfigPath, ($caConfigObj | ConvertTo-Json -Depth 4 -Compress), [Text.UTF8Encoding]::new($false))
    $stagedCa = Join-Path $root 'stage-ca.json'
    $null = Copy-EnrollmentConfig $caConfigPath $stagedCa -Acl $broadReadAcl -TrustedSids $trustedSids
    if (-not (Test-Path -LiteralPath $stagedCa)) { throw 'Expected valid config with CA PEM to be staged.' }

    # FAT/exFAT filesystem without ACLs is accepted and recorded as removable media.
    $noAcl = @{ SupportsAcls = $false; HasDacl = $false; OwnerSid = $null; Aces = @() }
    $noAclDecision = Test-EnrollmentConfigAcl -OwnerSid $null -Aces @() -TrustedSids $trustedSids -SupportsAcls $false -HasDacl $false
    if (-not $noAclDecision.Allowed -or -not $noAclDecision.RemovableMedia) {
        throw "Accept filesystem without ACLs and mark removable media: $($noAclDecision | ConvertTo-Json -Compress)"
    }
    $stagedUsb = Join-Path $root 'stage-usb.json'
    $copyUsb = Copy-EnrollmentConfig $validConfigPath $stagedUsb -Acl $noAcl -TrustedSids $trustedSids
    if (-not $copyUsb.RemovableMedia) {
        throw 'Copy-EnrollmentConfig must record removable media when filesystem has no ACLs.'
    }
    $usbReport = Format-EnrollmentCompletionReport 'Installed and enrolled. The first report is queued.' $true
    $usbLines = @($usbReport -split "`r?`n")
    if (-not $usbReport.StartsWith('Installed and enrolled.') -or $usbLines.Count -ne 2 -or
        $usbLines[1] -notlike '*removable media*' -or $usbLines[1] -notlike '*delete*downloaded*') {
        throw "Expected pending prefix plus one removable-media + delete line, got: $usbReport"
    }

    # 2. Copy-EnrollmentConfig refuses broad write, permission changes,
    # shared-group owners, and missing DACLs on ACL-capable filesystems.
    $badAclCases = @(
        @{ Name = 'Everyone Write (C:\Temp)'; Acl = @{ SupportsAcls = $true; HasDacl = $true; OwnerSid = $installerAdminSid; Aces = @(@{ Sid = 'S-1-1-0'; Rights = 'Write'; Type = 'Allow' }) } }
        @{ Name = 'Users Modify'; Acl = @{ SupportsAcls = $true; HasDacl = $true; OwnerSid = $installerAdminSid; Aces = @(@{ Sid = 'S-1-5-32-545'; Rights = 'Modify'; Type = 'Allow' }) } }
        @{ Name = 'Authenticated Users FullControl'; Acl = @{ SupportsAcls = $true; HasDacl = $true; OwnerSid = $installerAdminSid; Aces = @(@{ Sid = 'S-1-5-11'; Rights = 'FullControl'; Type = 'Allow' }) } }
        @{ Name = 'Users WriteDAC'; Acl = @{ SupportsAcls = $true; HasDacl = $true; OwnerSid = $installerAdminSid; Aces = @(@{ Sid = 'S-1-5-32-545'; Rights = 'WriteDAC'; Type = 'Allow' }) } }
        @{ Name = 'Users WriteOwner'; Acl = @{ SupportsAcls = $true; HasDacl = $true; OwnerSid = $installerAdminSid; Aces = @(@{ Sid = 'S-1-5-32-545'; Rights = 'WriteOwner'; Type = 'Allow' }) } }
        @{ Name = 'Other user GenericWrite'; Acl = @{ SupportsAcls = $true; HasDacl = $true; OwnerSid = $installerAdminSid; Aces = @(@{ Sid = $otherUserSid; Rights = [uint32]0x40000000; Type = 'Allow' }) } }
        @{ Name = 'Other user GenericAll'; Acl = @{ SupportsAcls = $true; HasDacl = $true; OwnerSid = $installerAdminSid; Aces = @(@{ Sid = $otherUserSid; Rights = [uint32]0x10000000; Type = 'Allow' }) } }
        @{ Name = 'Other user Delete'; Acl = @{ SupportsAcls = $true; HasDacl = $true; OwnerSid = $installerAdminSid; Aces = @(@{ Sid = $otherUserSid; Rights = 'Delete'; Type = 'Allow' }) } }
        @{ Name = 'Shared group owner (Users)'; Acl = @{ SupportsAcls = $true; HasDacl = $true; OwnerSid = 'S-1-5-32-545'; Aces = @(@{ Sid = 'S-1-5-18'; Rights = 'FullControl'; Type = 'Allow' }) } }
        @{ Name = 'Null DACL on NTFS'; Acl = @{ SupportsAcls = $true; HasDacl = $false; OwnerSid = $installerAdminSid; Aces = @() } }
        @{ Name = 'Unsupported ACE type'; Acl = @{ SupportsAcls = $true; HasDacl = $true; OwnerSid = $installerAdminSid; Aces = @(@{ Sid = 'S-1-5-32-545'; Rights = 'Read'; Type = 'Unsupported' }) } }
    )
    $caseIdx = 0
    foreach ($case in $badAclCases) {
        $caseIdx++
        $outPath = Join-Path $root "stage-bad-acl-$caseIdx.json"
        $refused = $false
        try {
            $null = Copy-EnrollmentConfig $validConfigPath $outPath -Acl $case.Acl -TrustedSids $trustedSids
        } catch {
            $refused = $true
            if ($_.Exception.Message -notlike '*icacls*' -or $_.Exception.Message -like "*$fixtureKey*") {
                throw "Bad ACL refusal for '$($case.Name)' must suggest icacls and never leak secrets: $($_.Exception.Message)"
            }
            # An explicit write grant survives /inheritance:r, so the fix removes that principal too.
            $writer = $case.Acl.Aces | Where-Object { $_.Type -eq 'Allow' } | Select-Object -First 1
            if ($case.Acl.HasDacl -and $case.Acl.OwnerSid -eq $installerAdminSid -and $writer -and $writer.Rights -ne 'Read' -and
                $_.Exception.Message -notlike "*/remove:g `"*$($writer.Sid)`"*") {
                throw "Bad ACL refusal for '$($case.Name)' must remove the explicit grant for $($writer.Sid): $($_.Exception.Message)"
            }
        }
        if (-not $refused -or (Test-Path -LiteralPath $outPath)) {
            throw "Copy-EnrollmentConfig must refuse '$($case.Name)' and leave no staged file."
        }
    }

    # A config another user created (planted in Public Downloads or a shared
    # folder) is refused even when its ACL now grants that user nothing more
    # than read: the owner can rewrite the DACL at any time. The fix must not
    # suggest adopting the file with icacls.
    $planted = @{ SupportsAcls = $true; HasDacl = $true; OwnerSid = $standardUserSid; Aces = @(
        @{ Sid = 'S-1-5-18'; Rights = 'FullControl'; Type = 'Allow' }
        @{ Sid = 'S-1-5-32-544'; Rights = 'FullControl'; Type = 'Allow' }
        @{ Sid = $standardUserSid; Rights = 'Read'; Type = 'Allow' }) }
    $plantedOut = Join-Path $root 'stage-planted.json'
    $plantedMessage = $null
    try { $null = Copy-EnrollmentConfig $validConfigPath $plantedOut -Acl $planted -TrustedSids $trustedSids } catch { $plantedMessage = $_.Exception.Message }
    if ($null -eq $plantedMessage -or (Test-Path -LiteralPath $plantedOut) -or $plantedMessage -notlike "*owned by $standardUserSid*" -or
        $plantedMessage -notlike '*download it again*' -or $plantedMessage -like '*icacls*') {
        throw "A config owned by another user must be refused with a re-download fix: $plantedMessage"
    }

    # 3. Copy-EnrollmentConfig refuses reparse points, oversized files, invalid
    # JSON, and invalid device-audit.enrollment-config.v1 schema fields.
    $linkPath = Join-Path $configDir 'link-enrollment.json'
    $null = New-Item -ItemType SymbolicLink -Path $linkPath -Target $validConfigPath
    $stagedLink = Join-Path $root 'stage-link.json'
    $linkRefused = $false
    try {
        $null = Copy-EnrollmentConfig $linkPath $stagedLink -Acl $broadReadAcl -TrustedSids $trustedSids
    } catch { $linkRefused = $true }
    if (-not $linkRefused -or (Test-Path -LiteralPath $stagedLink)) {
        throw 'Copy-EnrollmentConfig must refuse a reparse point / symlink.'
    }

    $oversizedPath = Join-Path $configDir 'oversized.json'
    [IO.File]::WriteAllText($oversizedPath, (' ' * 32769), [Text.UTF8Encoding]::new($false))
    $stagedBig = Join-Path $root 'stage-big.json'
    $bigRefused = $false
    try {
        $null = Copy-EnrollmentConfig $oversizedPath $stagedBig -Acl $broadReadAcl -TrustedSids $trustedSids
    } catch { $bigRefused = $true }
    if (-not $bigRefused -or (Test-Path -LiteralPath $stagedBig)) {
        throw 'Copy-EnrollmentConfig must refuse files over the 32 KiB limit.'
    }

    function New-ConfigJson([hashtable]$Overrides = @{}) {
        $copy = [ordered]@{}
        foreach ($k in $validConfigObj.Keys) { $copy[$k] = $validConfigObj[$k] }
        foreach ($k in $Overrides.Keys) { $copy[$k] = $Overrides[$k] }
        return ($copy | ConvertTo-Json -Depth 4 -Compress)
    }
    $badPayloads = @(
        @{ Name = 'broken JSON'; Text = '{not json' }
        @{ Name = 'wrong schema_version'; Text = (New-ConfigJson @{ schema_version = 'device-audit.bootstrap-token.v1' }) }
        @{ Name = 'extra field'; Text = (New-ConfigJson @{ extra = 'x' }) }
        @{ Name = 'missing ca_pem'; Text = ((@{ schema_version = $validConfigObj.schema_version; deployment_id = $validConfigObj.deployment_id; installer_id = $validConfigObj.installer_id; origins = $validConfigObj.origins; device_prefix = $validConfigObj.device_prefix; installer_key = $validConfigObj.installer_key; expires_at = $validConfigObj.expires_at }) | ConvertTo-Json -Depth 4 -Compress) }
        @{ Name = 'plain HTTP origin'; Text = (New-ConfigJson @{ origins = @('http://controller.example') }) }
        @{ Name = 'origin with path'; Text = (New-ConfigJson @{ origins = @('https://controller.example/api') }) }
        @{ Name = 'duplicate origins'; Text = (New-ConfigJson @{ origins = @('https://controller.example', 'https://controller.example') }) }
        @{ Name = 'uppercase installer_id'; Text = (New-ConfigJson @{ installer_id = ('A' * 32) }) }
        @{ Name = 'short installer_key'; Text = (New-ConfigJson @{ installer_key = ('b' * 62) }) }
        @{ Name = 'non-cert ca_pem'; Text = (New-ConfigJson @{ ca_pem = "-----BEGIN PRIVATE KEY-----`nAAAA`n-----END PRIVATE KEY-----`n" }) }
        @{ Name = 'bad expires_at'; Text = (New-ConfigJson @{ expires_at = '2027-06-01 12:00:00' }) }
    )
    $badIdx = 0
    foreach ($payload in $badPayloads) {
        $badIdx++
        $badFile = Join-Path $configDir "bad-schema-$badIdx.json"
        $badStage = Join-Path $root "stage-bad-schema-$badIdx.json"
        [IO.File]::WriteAllText($badFile, $payload.Text, [Text.UTF8Encoding]::new($false))
        $schemaRefused = $false
        try {
            $null = Copy-EnrollmentConfig $badFile $badStage -Acl $broadReadAcl -TrustedSids $trustedSids
        } catch {
            $schemaRefused = $true
            if ($_.Exception.Message -like "*$fixtureKey*") {
                throw "Schema refusal for '$($payload.Name)' leaked installer_key."
            }
        }
        if (-not $schemaRefused -or (Test-Path -LiteralPath $badStage)) {
            throw "Copy-EnrollmentConfig must refuse '$($payload.Name)' and remove any staged file."
        }
    }

    # 4. -BootstrapFile stays on the strict -Secret path with exact icacls fix.
    $bootstrapPath = Join-Path $configDir 'bootstrap.json'
    [IO.File]::WriteAllText($bootstrapPath, '{"token":"fixture"}', [Text.UTF8Encoding]::new($false))
    $privateAcl = @{
        SupportsAcls = $true
        HasDacl      = $true
        OwnerSid     = $trustedSids[2]
        Aces         = @(
            @{ Sid = 'S-1-5-18'; Rights = 'FullControl'; Type = 'Allow' }
            @{ Sid = 'S-1-5-32-544'; Rights = 'FullControl'; Type = 'Allow' }
            @{ Sid = $trustedSids[2]; Rights = 'FullControl'; Type = 'Allow' }
        )
    }
    $stagedBootstrap = Join-Path $root 'stage-bootstrap.json'
    Copy-Input $bootstrapPath $stagedBootstrap 16KB -Secret -Acl $privateAcl -TrustedSids $trustedSids
    if (-not (Test-Path -LiteralPath $stagedBootstrap)) { throw 'Copy-Input -Secret must accept a private ACL.' }

    $secretBroadRead = @{
        SupportsAcls = $true
        HasDacl      = $true
        OwnerSid     = $trustedSids[2]
        Aces         = @(
            @{ Sid = 'S-1-5-18'; Rights = 'FullControl'; Type = 'Allow' }
            @{ Sid = 'S-1-5-32-544'; Rights = 'FullControl'; Type = 'Allow' }
            @{ Sid = 'S-1-5-32-545'; Rights = 'Read'; Type = 'Allow' }
        )
    }
    $secretMsg = $null
    try {
        Copy-Input $bootstrapPath (Join-Path $root 'stage-secret-fail.json') 16KB -Secret -Acl $secretBroadRead -TrustedSids $trustedSids
    } catch { $secretMsg = $_.Exception.Message }
    $expectedIcacls = "icacls `"$bootstrapPath`" /inheritance:r /grant:r `"*S-1-5-18:(F)`" `"*S-1-5-32-544:(F)`""
    if (-not $secretMsg -or $secretMsg -notlike '*Restrict the enrollment credential file*' -or -not $secretMsg.Contains($expectedIcacls)) {
        throw "Copy-Input -Secret refusal must include exact icacls fix ($expectedIcacls), got: $secretMsg"
    }

    $secretOwnerMsg = $null
    try {
        Copy-Input $bootstrapPath (Join-Path $root 'stage-secret-owner.json') 16KB -Secret -Acl $planted -TrustedSids $trustedSids
    } catch { $secretOwnerMsg = $_.Exception.Message }
    if (-not $secretOwnerMsg -or $secretOwnerMsg -notlike '*private owner and DACL*' -or
        -not $secretOwnerMsg.Contains("/setowner `"*S-1-5-32-544`"") -or -not $secretOwnerMsg.Contains($expectedIcacls)) {
        throw "Copy-Input -Secret owner refusal must include setowner and icacls fix, got: $secretOwnerMsg"
    }

    $secretUsbMsg = $null
    try {
        Copy-Input $bootstrapPath (Join-Path $root 'stage-secret-usb.json') 16KB -Secret -Acl $noAcl -TrustedSids $trustedSids
    } catch { $secretUsbMsg = $_.Exception.Message }
    if (-not $secretUsbMsg -or $secretUsbMsg -notlike '*NTFS*' -or -not $secretUsbMsg.Contains($expectedIcacls)) {
        throw "Copy-Input -Secret must refuse a no-ACL volume with NTFS + icacls guidance, got: $secretUsbMsg"
    }

    $installScript = Get-Content -LiteralPath (Join-Path $package 'Install-DeviceAudit.ps1') -Raw
    if ($installScript -notmatch 'Copy-EnrollmentConfig\s+\$EnrollmentConfig\s+\$credential' -or
        $installScript -notmatch 'Copy-Input\s+\$BootstrapFile\s+\$credential\s+16KB\s+-Secret') {
        throw 'Install-DeviceAudit.ps1 must use Copy-EnrollmentConfig for -EnrollmentConfig and keep Copy-Input -Secret for -BootstrapFile.'
    }

    # 5. WP23-B: multi-config candidate discovery, deduplication of identical
    # copies, and refusal of ambiguous silent installs.
    $candRoot = Join-Path $root 'candidates'
    $emptyCandDir = Join-Path $candRoot 'empty'
    $null = New-Item -ItemType Directory -Path $emptyCandDir -Force
    $emptySel = Find-EnrollmentConfigCandidates $emptyCandDir
    if ($emptySel.Status -cne 'none' -or @($emptySel.Candidates).Count -ne 0) {
        throw "Empty directory must report Status=none, got: $($emptySel | ConvertTo-Json -Compress)"
    }

    # Single candidate (including browser-numbered filename) stays one click and
    # ignores unrelated JSON files.
    $singleDir = Join-Path $candRoot 'single'
    $null = New-Item -ItemType Directory -Path $singleDir -Force
    $singleFile = Join-Path $singleDir 'device-audit-enrollment (1).json'
    [IO.File]::WriteAllText($singleFile, $validConfigJson, [Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllText((Join-Path $singleDir 'other.json'), '{}', [Text.UTF8Encoding]::new($false))
    $singleSel = Find-EnrollmentConfigCandidates $singleDir
    if ($singleSel.Status -cne 'single' -or @($singleSel.Candidates).Count -ne 1 -or
        $singleSel.Candidates[0].Path -cne $singleFile -or
        $singleSel.Candidates[0].Label -notlike '*deployment:test-1*' -or
        $singleSel.Candidates[0].Label -notlike '*win-lab*' -or
        $singleSel.Candidates[0].Label -notlike '*2027-06-01T12:00:00Z*' -or
        $singleSel.Candidates[0].Label -like "*$fixtureKey*") {
        throw "Single candidate must stay one-click with metadata and no secret: $($singleSel | ConvertTo-Json -Compress)"
    }

    # Several copies of the same config collapse to the newest copy by
    # LastWriteTimeUtc without short-circuiting on the exact filename.
    $dupDir = Join-Path $candRoot 'duplicates'
    $null = New-Item -ItemType Directory -Path $dupDir -Force
    $dupOlder = Join-Path $dupDir 'device-audit-enrollment.json'
    $dupNewer = Join-Path $dupDir 'device-audit-enrollment (1).json'
    [IO.File]::WriteAllText($dupOlder, $validConfigJson, [Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllText($dupNewer, ($validConfigObj | ConvertTo-Json -Depth 4), [Text.UTF8Encoding]::new($false))
    [IO.File]::SetLastWriteTimeUtc($dupOlder, [DateTime]::SpecifyKind([DateTime]'2026-06-01T10:00:00', [DateTimeKind]::Utc))
    [IO.File]::SetLastWriteTimeUtc($dupNewer, [DateTime]::SpecifyKind([DateTime]'2026-06-01T10:05:00', [DateTimeKind]::Utc))
    $dupSel = Find-EnrollmentConfigCandidates $dupDir
    if ($dupSel.Status -cne 'single' -or @($dupSel.Candidates).Count -ne 1 -or $dupSel.Candidates[0].Path -cne $dupNewer) {
        throw "Several copies of the same config must collapse to the newest copy: $($dupSel | ConvertTo-Json -Compress)"
    }

    # Multiple configs for different deployments require an explicit choice and
    # surface deployment_id, device_prefix and expires_at without leaking keys.
    $diffDeployDir = Join-Path $candRoot 'diff-deploy'
    $null = New-Item -ItemType Directory -Path $diffDeployDir -Force
    $deployAKey = 'c' * 64
    $deployBKey = 'd' * 64
    $deployAPath = Join-Path $diffDeployDir 'device-audit-enrollment.json'
    $deployBPath = Join-Path $diffDeployDir 'device-audit-enrollment (1).json'
    [IO.File]::WriteAllText($deployAPath, (New-ConfigJson @{
        deployment_id = 'deployment:prod-a'
        installer_id  = ('1' * 32)
        device_prefix = 'win-prod'
        installer_key = $deployAKey
        expires_at    = '2027-06-01T12:00:00Z'
    }), [Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllText($deployBPath, (New-ConfigJson @{
        deployment_id = 'deployment:stage-b'
        installer_id  = ('2' * 32)
        device_prefix = 'win-stage'
        installer_key = $deployBKey
        expires_at    = '2027-07-15T09:30:00Z'
    }), [Text.UTF8Encoding]::new($false))
    [IO.File]::SetLastWriteTimeUtc($deployAPath, [DateTime]::SpecifyKind([DateTime]'2026-06-01T10:00:00', [DateTimeKind]::Utc))
    [IO.File]::SetLastWriteTimeUtc($deployBPath, [DateTime]::SpecifyKind([DateTime]'2026-06-01T10:10:00', [DateTimeKind]::Utc))
    $diffDeploySel = Find-EnrollmentConfigCandidates $diffDeployDir
    if ($diffDeploySel.Status -cne 'multiple' -or @($diffDeploySel.Candidates).Count -ne 2 -or
        $diffDeploySel.Candidates[0].Path -cne $deployBPath -or $diffDeploySel.Candidates[1].Path -cne $deployAPath) {
        throw "Different deployments must return multiple candidates newest first: $($diffDeploySel | ConvertTo-Json -Compress)"
    }
    if ($diffDeploySel.Candidates[0].Label -notlike '*deployment:stage-b*' -or
        $diffDeploySel.Candidates[0].Label -notlike '*win-stage*' -or
        $diffDeploySel.Candidates[0].Label -notlike '*2027-07-15T09:30:00Z*' -or
        $diffDeploySel.Candidates[1].Label -notlike '*deployment:prod-a*' -or
        $diffDeploySel.Candidates[1].Label -notlike '*win-prod*' -or
        $diffDeploySel.Candidates[1].Label -notlike '*2027-06-01T12:00:00Z*' -or
        ($diffDeploySel | ConvertTo-Json -Depth 5) -match "$deployAKey|$deployBKey") {
        throw "Different-deployment choices must show deployment, prefix, expiry and no installer_key: $($diffDeploySel | ConvertTo-Json -Compress)"
    }

    # Same deployment with different installers (plus a duplicate of one) must
    # collapse the duplicate and still require choosing between the installers.
    $diffInstDir = Join-Path $candRoot 'diff-installer'
    $null = New-Item -ItemType Directory -Path $diffInstDir -Force
    $inst1Json = New-ConfigJson @{ installer_id = ('3' * 32); device_prefix = 'win-laptop'; installer_key = ('e' * 64); expires_at = '2027-08-01T00:00:00Z' }
    $inst2Json = New-ConfigJson @{ installer_id = ('4' * 32); device_prefix = 'win-server'; installer_key = ('f' * 64); expires_at = '2027-09-01T00:00:00Z' }
    $inst1Old = Join-Path $diffInstDir 'device-audit-enrollment.json'
    $inst1New = Join-Path $diffInstDir 'device-audit-enrollment (1).json'
    $inst2File = Join-Path $diffInstDir 'device-audit-enrollment (2).json'
    [IO.File]::WriteAllText($inst1Old, $inst1Json, [Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllText($inst1New, $inst1Json, [Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllText($inst2File, $inst2Json, [Text.UTF8Encoding]::new($false))
    [IO.File]::SetLastWriteTimeUtc($inst1Old, [DateTime]::SpecifyKind([DateTime]'2026-06-01T09:00:00', [DateTimeKind]::Utc))
    [IO.File]::SetLastWriteTimeUtc($inst1New, [DateTime]::SpecifyKind([DateTime]'2026-06-01T10:00:00', [DateTimeKind]::Utc))
    [IO.File]::SetLastWriteTimeUtc($inst2File, [DateTime]::SpecifyKind([DateTime]'2026-06-01T09:30:00', [DateTimeKind]::Utc))
    $diffInstSel = Find-EnrollmentConfigCandidates $diffInstDir
    if ($diffInstSel.Status -cne 'multiple' -or @($diffInstSel.Candidates).Count -ne 2 -or
        $diffInstSel.Candidates[0].Path -cne $inst1New -or $diffInstSel.Candidates[1].Path -cne $inst2File) {
        throw "Different installers in the same deployment must return 2 deduplicated choices: $($diffInstSel | ConvertTo-Json -Compress)"
    }

    # Same deployment_id and installer_id with altered origins must not collapse.
    $alteredDir = Join-Path $candRoot 'altered'
    $null = New-Item -ItemType Directory -Path $alteredDir -Force
    [IO.File]::WriteAllText((Join-Path $alteredDir 'device-audit-enrollment.json'), $validConfigJson, [Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllText((Join-Path $alteredDir 'device-audit-enrollment (1).json'), (New-ConfigJson @{ origins = @('https://other.example') }), [Text.UTF8Encoding]::new($false))
    $alteredSel = Find-EnrollmentConfigCandidates $alteredDir
    if ($alteredSel.Status -cne 'multiple' -or @($alteredSel.Candidates).Count -ne 2) {
        throw "Altered config with the same deployment/installer IDs must not silently collapse: $($alteredSel | ConvertTo-Json -Compress)"
    }

    # A valid config alongside a corrupt or symlinked match must stay ambiguous
    # and never silently ignore the broken match or leak secrets.
    $mixedDir = Join-Path $candRoot 'mixed'
    $null = New-Item -ItemType Directory -Path $mixedDir -Force
    $mixedValid = Join-Path $mixedDir 'device-audit-enrollment.json'
    $mixedBad = Join-Path $mixedDir 'device-audit-enrollment (1).json'
    $mixedLink = Join-Path $mixedDir 'device-audit-enrollment (2).json'
    [IO.File]::WriteAllText($mixedValid, $validConfigJson, [Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllText($mixedBad, "{broken $fixtureKey", [Text.UTF8Encoding]::new($false))
    $null = New-Item -ItemType SymbolicLink -Path $mixedLink -Target $mixedValid
    $mixedSel = Find-EnrollmentConfigCandidates $mixedDir
    foreach ($path in $mixedBad, $mixedLink) {
        [IO.File]::WriteAllLines($selectedPath, @($path), [Text.UTF8Encoding]::new($true))
        Remove-Item -LiteralPath $prefixPath -ErrorAction SilentlyContinue
        $rejected = $false
        try { Write-EnrollmentPrefixFile $selectedPath $prefixPath } catch { $rejected = $true }
        if (-not $rejected -or (Test-Path -LiteralPath $prefixPath)) {
            throw 'The wizard must refuse invalid configs and symlinks before previewing a name.'
        }
    }
    if ($mixedSel.Status -cne 'multiple' -or @($mixedSel.Candidates).Count -ne 3 -or
        ($mixedSel | ConvertTo-Json -Depth 5) -like "*$fixtureKey*") {
        throw "Invalid or symlinked candidates must stay ambiguous without leaking content: $($mixedSel | ConvertTo-Json -Compress)"
    }

    # Handoff file round-trip: UTF-8 BOM directory file -> UTF-8 BOM tab-separated candidates file.
    $handoffDirFile = Join-Path $root 'config-dir.txt'
    $handoffOutFile = Join-Path $root 'config-candidates.txt'
    [IO.File]::WriteAllLines($handoffDirFile, @($diffDeployDir), [Text.UTF8Encoding]::new($true))
    Write-EnrollmentConfigCandidatesFile -DirectoryFile $handoffDirFile -OutputFile $handoffOutFile
    $handoffBytes = [IO.File]::ReadAllBytes($handoffOutFile)
    if ($handoffBytes.Length -lt 3 -or $handoffBytes[0] -ne 0xEF -or $handoffBytes[1] -ne 0xBB -or $handoffBytes[2] -ne 0xBF) {
        throw 'Write-EnrollmentConfigCandidatesFile must emit UTF-8 with BOM for Inno Setup LoadStringsFromFile.'
    }
    $handoffLines = [IO.File]::ReadAllLines($handoffOutFile, [Text.Encoding]::UTF8)
    if ($handoffLines.Count -ne 3 -or $handoffLines[0] -cne 'multiple' -or
        $handoffLines[1] -notlike "$deployBPath`t*deployment:stage-b*win-stage*2027-07-15T09:30:00Z*" -or
        $handoffLines[2] -notlike "$deployAPath`t*deployment:prod-a*win-prod*2027-06-01T12:00:00Z*" -or
        ($handoffLines -join "`n") -match "$deployAKey|$deployBKey") {
        throw "Unexpected Write-EnrollmentConfigCandidatesFile output: $($handoffLines -join ' | ')"
    }

    # 6. Static checks on DeviceAuditSetup.iss for WP23-B findings 4 and 5:
    # - Finding 5: delegate discovery to Distribution.ps1, refuse ambiguous
    #   silent installs with /CONFIG=, require an interactive choice when
    #   multiple configs exist, and keep single-config prefill + Ready memo.
    # - Finding 4: explain ended admission, state local evidence is purged, and
    #   name the supported Uninstall-EndpointService.ps1 -PurgeState recovery.
    $iss = Get-Content -LiteralPath (Join-Path $package 'DeviceAuditSetup.iss') -Raw
    $repairScript = Get-Content (Join-Path $package 'Reinstall-DeviceAudit.ps1') -Raw
    if ($iss -notmatch 'ConfirmReport[\s\S]{1,150}-EnrollmentConfig' -or
        $repairScript -notmatch 'Copy-EnrollmentConfig \$EnrollmentConfig') {
        throw 'Pass an optional replacement through the verified enrollment config copy on repair.'
    }
    $findMatch = [regex]::Match($iss, '(?s)function\s+FindDefaultConfig\([^)]*\):\s*Boolean;.*?\r?\nend;')
    if (-not $findMatch.Success) { throw 'Could not locate FindDefaultConfig in DeviceAuditSetup.iss.' }
    $findBody = [regex]::Replace($findMatch.Value, '(?s)\{.*?\}', '')
    $findBody = [regex]::Replace($findBody, '//[^\r\n]*', '')
    if ($findBody -match 'FileExists\s*\(' -or $findBody -match 'device-audit-enrollment\.json') {
        throw 'FindDefaultConfig must not short-circuit on the exact device-audit-enrollment.json filename.'
    }
    if ($findBody -notmatch 'SaveStringsToUTF8File' -or $findBody -notmatch 'Write-EnrollmentConfigCandidatesFile' -or $findBody -notmatch 'LoadStringsFromFile') {
        throw 'FindDefaultConfig must pass {src} via UTF-8 file to Distribution.ps1 Write-EnrollmentConfigCandidatesFile and read the results.'
    }
    if ($iss -notmatch "CandidateStatus\s*=\s*'multiple'" -or
        $iss -notmatch 'Multiple enrollment configs.*(/CONFIG=)' -or
        $iss -notmatch 'CreateInputOptionPage\s*\(' -or
        $iss -notmatch 'ChoicePage\.SelectedValueIndex\s*:=\s*-1' -or
        $iss -notmatch 'ChoicePage\.SelectedValueIndex\s*<\s*0' -or
        $iss -notmatch 'function\s+ShouldSkipPage\s*\(') {
        throw 'DeviceAuditSetup.iss must require an interactive pick via ChoicePage and refuse ambiguous silent installs with /CONFIG=.'
    }
    if ($iss -notmatch 'ConfigPage\.Values\[0\]\s*:=\s*ConfigPath' -or $iss -notmatch 'function\s+UpdateReadyMemo\s*\(') {
        throw 'DeviceAuditSetup.iss must prefill ConfigPage and show the selected enrollment config on the Ready page.'
    }
    $endedMatch = [regex]::Match($iss, '(?s)\b16:\s*Result\s*:=\s*(.*?);')
    if (-not $endedMatch.Success) { throw 'Could not locate ended-admission handler (case 16) in DeviceAuditSetup.iss.' }
    $endedText = $endedMatch.Groups[1].Value
    if ($endedText -match 'Ask the controller administrator to arrange a new enrollment') {
        throw 'Case 16 in DeviceAuditSetup.iss must not dead-end without recovery steps.'
    }
    if ($endedText -notmatch 'admission-ended\.json' -or
        $endedText -notmatch 'revoked or retired' -or
        $endedText -notmatch 'local evidence' -or
        $endedText -notmatch 'Uninstall-EndpointService\.ps1.*-PurgeState' -or
        $endedText -notmatch 'ProgramData\\DeviceAudit' -or
        $endedText -notmatch 'Program Files\\DeviceAudit' -or
        $endedText -notmatch 'new enrollment config') {
        throw "Case 16 in DeviceAuditSetup.iss must explain the marker, local evidence purge, and concrete Uninstall-EndpointService.ps1 -PurgeState steps: $endedText"
    }

    # 7. WP26-C: an old or x86 PowerShell is caught before install, a failed
    # PowerShell install is named with its fix, and an interrupted upgrade is restored by
    # the bundled script instead of a script the admin does not have.
    $pwshMatch = [regex]::Match($iss, '(?s)function\s+PwshVersionOK\([^)]*\):\s*Boolean;.*?\r?\nend;')
    if (-not $pwshMatch.Success -or $pwshMatch.Value -notmatch 'GetVersionNumbers' -or
        $pwshMatch.Value -notmatch '>\s*7\)' -or $pwshMatch.Value -notmatch '>=\s*4') {
        throw 'DeviceAuditSetup.iss must check the pwsh.exe file version is 7.4 or later.'
    }
    $findPwsh = [regex]::Match($iss, '(?s)function\s+FindPwsh\(\):\s*String;.*?\r?\nend;')
    if (-not $findPwsh.Success -or ([regex]::Matches($findPwsh.Value, 'PwshVersionOK\(')).Count -lt 2 -or
        ([regex]::Matches($findPwsh.Value, 'IsX64Exe\(')).Count -lt 2 -or
        $iss -notmatch "(?s)function\s+IsX64Exe.*?Ord\(Buf\[1\]\)\s*=\s*\`$64\).*?Ord\(Buf\[2\]\)\s*=\s*\`$86") {
        throw 'FindPwsh must version-check every candidate and read its PE header for x64.'
    }
    # WinGet offers only MSIX from PowerShell 7.7 and fails as SYSTEM, so Setup
    # installs the pinned x64 MSI of 7.6 LTS itself, verified by SHA-256.
    if ($iss -match '(?i)winget\.exe|FindWinget') {
        throw 'DeviceAuditSetup.iss must not depend on winget for PowerShell.'
    }
    if ($iss -notmatch "PwshMsiUrl\s*=\s*'https://github\.com/PowerShell/PowerShell/releases/download/v7\.6\.\d+/PowerShell-7\.6\.\d+-win-x64\.msi'" -or
        $iss -notmatch "PwshMsiSHA256\s*=\s*'[0-9a-f]{64}'" -or
        $iss -notmatch 'DownloadTemporaryFile\(PwshMsiUrl,\s*''[^'']+'',\s*PwshMsiSHA256' -or
        $iss -notmatch '/qn /norestart' -or
        $iss -notmatch 'ResultCode\s*<>\s*3010' -or
        $iss -notmatch 'exited with code' -or
        $iss -notmatch "PwshHelp\s*=\s*'[^;]*'\s*\+\s*PwshMsiUrl") {
        throw 'DeviceAuditSetup.iss must install the pinned, hash-checked PowerShell MSI silently and name its URL in the fix.'
    }
    if ($iss -notmatch 'Source:\s*"Update-DeviceAudit\.ps1";[^\r\n]*dontcopy' -or
        $iss -notmatch "ExtractTemporaryFile\('Update-DeviceAudit\.ps1'\)" -or
        $iss -notmatch 'Update-DeviceAudit\.ps1''\)\s*\+\s*''"\s*-Recover') {
        throw 'DeviceAuditSetup.iss must bundle Update-DeviceAudit.ps1 and run -Recover for an interrupted upgrade.'
    }
    if ($iss -notmatch '\b15:\s*Result\s*:=\s*UpgradeInterrupted;' -or
        $iss -notmatch "(?s)UpgradeInterrupted\s*=\s*'[^;]*-Recover[^;]*upgrade-pending\.json") {
        throw 'Case 15 must name the -Recover fix and the upgrade journal to keep.'
    }
} finally {
    Remove-Item -LiteralPath $root -Recurse -Force
}
