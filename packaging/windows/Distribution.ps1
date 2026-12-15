function New-PrivateDirectory([string]$Path) {
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetSecurityDescriptorSddlForm($privateDacl, 'Access')
    $null = [IO.FileSystemAclExtensions]::CreateDirectory($acl, $Path)
    $created = Get-Item -LiteralPath $Path -Force
    $actual = Get-Acl -LiteralPath $Path
    if (($created.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $actual.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trustedAccounts -or
        $actual.GetSecurityDescriptorSddlForm('Access') -cne $privateDacl) {
        throw 'Cannot establish a private installation directory.'
    }
}

function Copy-Input([string]$InputPath, [string]$OutputPath, [long]$Limit, [switch]$Secret) {
    $file = Get-Item -LiteralPath $InputPath -Force
    if ($file -isnot [IO.FileInfo] -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'An installation input must be an ordinary file.'
    }
    $stream = [IO.File]::Open($file.FullName, 'Open', 'Read', 'Read')
    try {
        if ($stream.Length -lt 1 -or $stream.Length -gt $Limit) { throw 'An installation input exceeds its size limits.' }
        if ($Secret) {
            $acl = [IO.FileSystemAclExtensions]::GetAccessControl($stream)
            $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(), 0)
            if ($descriptor.Owner.Value -notin $trustedAccounts -or $null -eq $descriptor.DiscretionaryAcl) {
                throw 'The enrollment credential file must have a private owner and DACL.'
            }
            foreach ($ace in $descriptor.DiscretionaryAcl) {
                if ($ace -isnot [Security.AccessControl.CommonAce] -or $ace.SecurityIdentifier.Value -notin $trustedAccounts) {
                    throw 'Restrict the enrollment credential file to SYSTEM, Administrators and the installing administrator.'
                }
            }
        }
        $outputStream = [IO.File]::Open($OutputPath, 'CreateNew', 'Write', 'None')
        try { $stream.CopyTo($outputStream) } finally { $outputStream.Dispose() }
    } finally { $stream.Dispose() }
}

function Invoke-Sc([string[]]$Arguments) {
    $result = & $sc @Arguments 2>&1
    if ($LASTEXITCODE -ne 0) { throw "SCM command $($Arguments[0]) failed ($LASTEXITCODE): $result" }
}

# Read-Distribution verifies the signed package. Every refusal has one remedy:
# fetch Setup again, and never install a package that keeps failing.
function Read-Distribution {
    try { Read-VerifiedDistribution } catch {
        throw "$($_.Exception.Message) Download Setup again from Onboarding in the console and rerun it. If this repeats, do not install this package: it did not pass release verification."
    }
}

function Read-VerifiedDistribution {
    $zip = Join-Path $stage 'device-audit-windows-amd64.zip'
    $manifestPath = Join-Path $stage 'provenance.json'
    $signaturePath = Join-Path $stage 'provenance.p7s'
    Copy-Input (Join-Path $PackageDir 'provenance.json') $manifestPath 16KB
    Copy-Input (Join-Path $PackageDir 'provenance.p7s') $signaturePath 64KB

    Add-Type -AssemblyName System.Security.Cryptography.Pkcs
    $manifest = [IO.File]::ReadAllBytes($manifestPath)
    $cms = [Security.Cryptography.Pkcs.SignedCms]::new([Security.Cryptography.Pkcs.ContentInfo]::new($manifest), $true)
    try { $cms.Decode([IO.File]::ReadAllBytes($signaturePath)) } catch { throw 'The release signature is not valid CMS.' }
    if ($cms.SignerInfos.Count -ne 1) { throw 'Expected exactly one release signer.' }
    $signer = $cms.SignerInfos[0]
    if ($null -eq $signer.Certificate -or $signer.Certificate.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256) -ine $SignerSHA256 -or
        $signer.DigestAlgorithm.Value -cne '2.16.840.1.101.3.4.2.1' -or
        $cms.ContentInfo.ContentType.Value -cne '1.2.840.113549.1.7.1') {
        throw 'The release signer does not match the pinned certificate or signing policy.'
    }
    # Format 'u' labels a time UTC without converting it, so convert first.
    $now = [DateTime]::UtcNow
    $validFrom = $signer.Certificate.NotBefore.ToUniversalTime()
    $validTo = $signer.Certificate.NotAfter.ToUniversalTime()
    if ($now -lt $validFrom -or $now -gt $validTo) {
        throw "The release signer is valid from $($validFrom.ToString('u')) to $($validTo.ToString('u')), and this computer's clock says $($now.ToString('u')). Correct the clock (w32tm /resync), or use a newer release if it has expired."
    }
    try { $cms.CheckSignature($true) } catch { throw 'The detached release signature is invalid.' }
    # Require the verified content to be the exact detached input, even if a
    # producer mistakenly supplied CMS with embedded content.
    if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($cms.ContentInfo.Content)) -cne
        [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($manifest))) {
        throw 'The signature content differs from the detached provenance file.'
    }

    $release = [Text.Encoding]::UTF8.GetString($manifest) | ConvertFrom-Json -AsHashtable
    if ($release.schema_version -cne 'device-audit.windows-release.v1' -or
        $release.source_repository -cne 'https://github.com/i-got-this-faa/device-audit' -or
        $release.source_commit -ine $SourceCommit -or $release.target -cne 'windows/amd64' -or
        $release.runtime -cne 'native-endpoint-agent' -or $release.model_included -isnot [bool] -or
        $release.archive_sha256 -cnotmatch '\A[0-9a-f]{64}\z' -or $release.go_toolchain -cnotmatch '\Ago[0-9]+\.[0-9]+\.[0-9]+\z') {
        throw 'The signed provenance does not match the requested source, package schema and target.'
    }
    if ($release.model_included -ne [bool]$ModelPublisherSHA256) {
        throw 'A model-bearing package requires an explicit publisher key pin. A telemetry-only package requires no model pin.'
    }
    Copy-Input (Join-Path $PackageDir 'device-audit-windows-amd64.zip') $zip 96MB
    if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ine $release.archive_sha256) {
        throw 'The archive digest differs from the signed provenance.'
    }

    $files = [Collections.Generic.Dictionary[string, long]]::new([StringComparer]::Ordinal)
    $files.Add('endpoint-agent.exe', 64MB)
    $files.Add('Install-EndpointService.ps1', 64KB)
    $files.Add('Uninstall-EndpointService.ps1', 64KB)
    if ($release.model_included) {
        $null = New-Item -ItemType Directory -Path (Join-Path $stage 'model')
        $files.Add('model/artifact.json', 16MB)
        foreach ($file in 'evaluation.json', 'manifest.json', 'publisher.pem') { $files.Add("model/$file", 128KB) }
    }
    $bundle = [IO.Compression.ZipFile]::OpenRead($zip)
    try {
        foreach ($entry in $bundle.Entries) {
            $limit = 0L
            if (-not $files.TryGetValue($entry.FullName, [ref]$limit) -or $entry.Length -lt 1 -or $entry.Length -gt $limit) {
                throw 'Unexpected, duplicate or oversized archive entry.'
            }
            $null = $files.Remove($entry.FullName)
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, (Join-Path $stage $entry.FullName))
        }
        if ($files.Count -ne 0) { throw 'The signed archive is missing required files.' }
    } finally { $bundle.Dispose() }
    if ($release.model_included -and (Get-FileHash -LiteralPath (Join-Path $stage 'model/publisher.pem')).Hash -ine $ModelPublisherSHA256) {
        throw 'The bundled model publisher key differs from the deployment pin.'
    }
    return $release
}

# The parent state directory grants Administrators access, but the service's
# private identity DACL can deny even a metadata query. Never interpret that
# as an absent receipt or change the DACL to inspect it.
function Test-EndpointAdmission([string]$Root) {
    try {
        $null = [IO.File]::GetAttributes((Join-Path $Root 'identity/admission.json'))
        return $true
    } catch [IO.FileNotFoundException], [IO.DirectoryNotFoundException] {
        return $false
    } catch [UnauthorizedAccessException] {
        return $true
    }
}

function Get-EndpointSetupState {
    $parent = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'DeviceAudit'
    $root = Join-Path $parent 'Endpoint'
    $install = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'DeviceAudit'
    $service = Get-CimInstance Win32_Service -Filter "Name='DeviceAuditEndpoint'" -ErrorAction Stop
    if (-not $service -and -not (Test-Path -LiteralPath $parent) -and -not (Test-Path -LiteralPath $install)) {
        return 'fresh'
    }
    $config = Join-Path $root 'service.json'
    if (Test-Path -LiteralPath (Join-Path $install 'upgrade-pending.json')) { return 'upgrade' }
    if (Test-Path -LiteralPath (Join-Path $root 'evidence/admission-ended.json')) { return 'ended' }
    # An admitted identity may keep its installer config until mesh delivery
    # is fetched; Repair resumes that fetch. Without admission it is incomplete.
    if (-not (Test-Path -LiteralPath $config -PathType Leaf) -or
        -not (Test-Path -LiteralPath $install -PathType Container) -or
        (Test-Path -LiteralPath (Join-Path $root 'enrollment/bootstrap.json')) -or
        -not (Test-EndpointAdmission $root)) {
        return 'incomplete'
    }
    if (-not $service) { return 'retained' }
    # An upgrade can run from a release slot under the install directory.
    $command = '^"' + [regex]::Escape($install) + '\\(?:release-[0-9a-f]{32}\\)?endpoint-agent\.exe" --service --service-config "' + [regex]::Escape($config) + '"$'
    if ($service.State -eq 'Running' -and $service.StartMode -eq 'Auto' -and $service.StartName -eq 'LocalSystem' -and
        $service.PathName -match $command -and (Test-Path -LiteralPath $service.PathName.Split('"')[1] -PathType Leaf)) {
        return 'healthy'
    }
    return 'damaged'
}

# A queued snapshot is sufficient only in offline mode. The spool atomically
# replaces spool.acknowledged after verifying an accepted, matching signature.
# Its sequence must cover this start's first sample, even with a backlog.
function Get-EndpointReport([string]$LogText, [string]$EvidenceDir, [bool]$Delivery) {
    if ($LogText -match '(?m) first endpoint telemetry snapshot queued for controller delivery sequence ([0-9]+)\r?$') {
        $sequence = [uint64]$Matches[1]
        $retired = Join-Path $EvidenceDir 'spool.acknowledged'
        try {
            $stream = [IO.File]::Open($retired, 'Open', 'Read', 'ReadWrite, Delete')
            try {
                $record = [Text.Json.JsonDocument]::Parse($stream)
                try {
                    $ack = $record.RootElement.GetProperty('sequence').GetUInt64()
                    if ($ack -ge $sequence) { return 'The controller accepted a signed telemetry report.' }
                } finally { $record.Dispose() }
            } finally { $stream.Dispose() }
        } catch [IO.IOException], [Text.Json.JsonException], [Collections.Generic.KeyNotFoundException],
                [InvalidOperationException], [FormatException] {
            # A replacement may be in flight. Only a readable sequence confirms delivery.
            return $null
        }
    } elseif (-not $Delivery -and $LogText -notmatch ' mesh delivery configured from enrollment' -and
        $LogText -match '(?m) first endpoint telemetry snapshot signed and queued\r?$') {
        return 'A signed telemetry report was queued locally. Controller delivery is not configured.'
    }
}

function Read-EndpointAttemptLog([string]$Log, [IO.FileInfo]$Before) {
    if (-not (Test-Path -LiteralPath $Log)) { return '' }
    $stream = [IO.File]::Open($Log, 'Open', 'Read', 'ReadWrite, Delete')
    try {
        if ($Before.Exists -and $Before.Length -le $stream.Length -and
            (-not $IsWindows -or [IO.File]::GetCreationTimeUtc($Log) -eq $Before.CreationTimeUtc)) {
            $stream.Position = $Before.Length
        }
        return [IO.StreamReader]::new($stream).ReadToEnd()
    } finally { $stream.Dispose() }
}

# Get-EndpointFailure returns the agent's own reason for stopping from the part
# of service.log this attempt wrote. Callers put it in the thrown message,
# because rolling back a first install deletes the log. The agent only renames
# a nearly full log and starts a new one, so a shorter log is read whole.
# The agent never writes keys or tokens to this log.
function Get-EndpointFailure([string]$Log, [IO.FileInfo]$Before) {
    $text = Read-EndpointAttemptLog $Log $Before
    if (-not $text) { return $null }
    $found = [regex]::Matches($text, '(?m)^\S+ (?:pipeline failed|refusing to start|refusing upgrade trial): (.+?)\r?$')
    if ($found.Count) { return $found[$found.Count - 1].Groups[1].Value }
}

function Get-EndpointDeliveryReason([string]$LogText) {
    if (-not $LogText) { return $null }
    $found = [regex]::Matches($LogText, '(?m)(?:^\S+ )?delivery failed reason=([a-z0-9_]+):')
    if ($found.Count) { return $found[$found.Count - 1].Groups[1].Value }
}

function Get-EndpointDeliveryDiagnosis([string]$Reason, [string]$Relay) {
    if (-not $Relay) { $Relay = 'the configured relay' }
    switch -Exact ($Reason) {
        'relay_cert_pin_mismatch' { return "The relay certificate changed after this device enrolled. Restore the previous relay.crt and relay.key on the controller host. If they are lost, delete both there and rerun setup, which issues a new certificate and pin; then on this device run Uninstall-EndpointService.ps1 -PurgeState and install it with a new installer." }
        'relay_tls_failed' { return "TLS verification failed when connecting to $Relay; check the relay certificate chain, hostname, and this machine's clock." }
        'relay_unreachable' { return "Cannot reach the relay at $Relay; allow outbound TCP on the relay port and verify the relay service is running." }
        'relay_admission_denied' { return "The relay at $Relay refused this device's network key. Open the device in Devices > Manage device. If it is revoked, retired or removed, run Uninstall-EndpointService.ps1 -PurgeState and install it with a new installer. If it is active, look for 'relay admission could not be published' in the controller log." }
        'mesh_admission_denied' { return "The controller refused this device (HTTP 403). Open the device in Devices > Manage device. If it is revoked, retired or removed, run Uninstall-EndpointService.ps1 -PurgeState and install it with a new installer." }
        'controller_unreachable' { return "The relay at $Relay connected, but the controller did not answer over the mesh; check that the controller mesh listener is running and this device's network key is admitted." }
        'controller_unavailable' { return 'The controller returned a temporary error (HTTP 408/429/5xx); check controller and database health while the endpoint retries.' }
        'clock_skew_or_expired' { return "The controller rejected the report timestamp (expired or ahead of clock); synchronize this machine's clock (w32tm /resync) and restart the DeviceAuditEndpoint service." }
        'signature_rejected' { return "The controller does not accept this device's signing key. Revoke the device in Devices > Manage device, then run Uninstall-EndpointService.ps1 -PurgeState and install it with a new installer." }
        'device_revoked' { return 'The controller revoked or retired this device; run Uninstall-EndpointService.ps1 -PurgeState and re-enroll with a new installer if this machine should keep reporting.' }
        'sequence_replay' { return "This device's saved state is older than reports the controller already accepted, usually because the machine was restored from a snapshot or cloned from another enrolled machine. Give it its own enrollment: run Uninstall-EndpointService.ps1 -PurgeState and install it with a new installer." }
        'enrollment_rejected' { return "The controller rejected enrollment. Check the device identity in Devices > Manage device, then retry enrollment with a fresh installer from Onboarding." }
        'invalid_payload' { return 'The controller rejected the report payload format; check that the endpoint agent and controller versions are compatible.' }
        'ack_verification_failed' { return "The controller's acknowledgement key differs from the one this device received at enrollment, usually because the controller was rebuilt without its previous state. Restore the controller's previous state, or run Uninstall-EndpointService.ps1 -PurgeState and install it with a new installer." }
        default { return "Delivery failed with code '$Reason'; check evidence/service.log and connectivity to $Relay, then retry." }
    }
}

function Start-EndpointAndConfirm([string]$Name, [string]$Root, [bool]$Delivery, [int]$TimeoutSeconds) {
    $evidence = Join-Path $Root 'evidence'
    $log = Join-Path $evidence 'service.log'
    $before = [IO.FileInfo]::new($log)
    $before.Refresh()
    try { Start-Service -Name $Name } catch {
        # The agent can refuse to start before it reports Running to the SCM.
        $reason = Get-EndpointFailure $log $before
        if ($reason) { throw "The endpoint could not start: $reason" }
        throw 'The endpoint could not start. Check the Windows System event log and retry Setup.'
    }
    $pending = $null
    $lastReason = $null
    $lastRelay = 'the configured relay'
    $deadline = [Diagnostics.Stopwatch]::StartNew()
    do {
        if ((Get-Service -Name $Name).Status -ne 'Running') {
            $reason = Get-EndpointFailure $log $before
            if ($reason) { throw "The endpoint stopped: $reason" }
            $attemptText = Read-EndpointAttemptLog $log $before
            $deliveryReason = Get-EndpointDeliveryReason $attemptText
            if ($deliveryReason) {
                $relay = if ($attemptText -match '(?m) delivery relay "([a-zA-Z0-9.:\[\]%-]+)"\r?$') { $Matches[1] } else { 'the configured relay' }
                $diagnosis = Get-EndpointDeliveryDiagnosis $deliveryReason $relay
                throw "The endpoint stopped ($deliveryReason): $diagnosis"
            }
            throw 'The endpoint stopped before it logged a reason. Check the Device Audit service exit code in the Windows System event log and retry Setup.'
        }
        if ((Test-Path -LiteralPath $log) -and
            -not (Test-Path -LiteralPath (Join-Path $Root 'enrollment/bootstrap.json')) -and
            -not (Test-Path -LiteralPath (Join-Path $Root 'enrollment/installer.json'))) {
            $text = Read-EndpointAttemptLog $log $before
            $report = Get-EndpointReport $text $evidence $Delivery
            if ($report) { return $report }
            $relay = if ($text -match '(?m) delivery relay "([a-zA-Z0-9.:\[\]%-]+)"\r?$') { $Matches[1] } else { 'the configured relay' }
            $deliveryReason = Get-EndpointDeliveryReason $text
            if ($deliveryReason) {
                $lastReason = $deliveryReason
                $lastRelay = $relay
            }
            if ($text -match '(?m) first endpoint telemetry snapshot queued for controller delivery sequence [0-9]+\r?$') {
                if ($deliveryReason) {
                    $diagnosis = Get-EndpointDeliveryDiagnosis $deliveryReason $relay
                    $pending = "Installed and enrolled. The first report is queued, but delivery failed ($deliveryReason). $diagnosis The console shows the device once a report is accepted."
                    if ($text -match '(?m) spool delivery stopped:') { break }
                } else {
                    $pending = "Installed and enrolled. The first report is queued. The controller has not confirmed receipt yet. Check that this machine can reach $relay. The console shows the device once the report arrives."
                }
            }
        }
        Start-Sleep -Milliseconds 500
    } while ($deadline.Elapsed.TotalSeconds -lt $TimeoutSeconds)
    if ($pending -and (Test-EndpointAdmission $Root)) { return $pending }
    if ($lastReason) {
        $diagnosis = Get-EndpointDeliveryDiagnosis $lastReason $lastRelay
        throw "Telemetry confirmation timed out ($lastReason). $diagnosis"
    }
    throw 'Telemetry confirmation timed out. Check evidence/service.log and controller connectivity, then retry Setup.'
}

# Disable recovery and wait for SCM shutdown before deciding whether purge is
# safe. A failed stop or state inspection must leave the installation intact.
function Undo-EndpointInstall([switch]$Repair) {
    if (Get-CimInstance Win32_Service -Filter "Name='$name'") {
        Set-Service -Name $name -StartupType Disabled
        $service = Get-Service -Name $name
        try {
            if ($service.Status -notin 'Stopped', 'StopPending') {
                try { Stop-Service -InputObject $service -NoWait -Force } catch {
                    $service.Refresh()
                    if ($service.Status -notin 'Stopped', 'StopPending') { throw }
                }
            }
            $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
        } finally { $service.Dispose() }
    }
    $uninstall = Join-Path $stage 'Uninstall-EndpointService.ps1'
    if ($Repair -or (Test-EndpointAdmission $root)) {
        & $uninstall -Root $root -InstallDir $installDir -Retention keep | Out-Null
        return 'This device is enrolled and its identity was kept. Resolve the error in evidence/service.log, then run DeviceAuditSetup.exe again to repair it without using another installer slot.'
    }
    & $uninstall -Root $root -InstallDir $installDir -PurgeState | Out-Null
    Remove-Item -LiteralPath $installDir -Recurse -Force
}

# Remove-EnrollmentCredentials deletes provisioned credentials after a failed
# clean install and returns any repair instruction. An admitted identity keeps
# its installer config: it is the only credential that can fetch mesh delivery
# when Setup runs again, and the agent deletes it once delivery is saved or the
# controller refuses the installer.
function Remove-EnrollmentCredentials([string]$Root, [bool]$Admitted) {
    $problems = ''
    $secrets = @(Join-Path $Root 'enrollment/bootstrap.json')
    if (-not $Admitted) { $secrets += Join-Path $Root 'enrollment/installer.json' }
    foreach ($secret in $secrets) {
        try {
            if (Test-Path -LiteralPath $secret) { Remove-Item -LiteralPath $secret -Force }
        } catch { $problems += " Remove the private credential $secret from an elevated session." }
    }
    return $problems
}

function Write-SetupMessage([string]$Path, [string]$Message) {
    if ($Path) {
        try { Set-Content -LiteralPath $Path -Value $Message -Encoding utf8NoBOM }
        catch { Write-Warning "Could not write $Path. Check the permissions on the Setup temporary directory." }
    }
}
