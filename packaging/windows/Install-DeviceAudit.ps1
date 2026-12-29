#requires -Version 7.4
#requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PackageDir,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{64}\z')][string]$SignerSHA256,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{40}\z')][string]$SourceCommit,
    [Parameter(Mandatory, ParameterSetName = 'Bootstrap')][string]$EnrollmentOrigin,
    [Parameter(Mandatory, ParameterSetName = 'Bootstrap')][string]$BootstrapFile,
    # An installer's enrollment-config.v1 from the console's Onboarding page.
    # It names the controller origins and CA, and the service exchanges its
    # installer key for a one-use bootstrap token on first start.
    [Parameter(Mandatory, ParameterSetName = 'Installer')][string]$EnrollmentConfig,
    # The custom ID after the installer prefix; omit it for automatic numbering.
    # Checked here, before Setup creates anything it would have to roll back.
    [Parameter(ParameterSetName = 'Installer')]
    [ValidateScript({ $_ -cmatch '\A[a-z0-9](?:[a-z0-9-]{0,29}[a-z0-9])?\z' }, ErrorMessage = 'Use 1 to 31 lowercase letters, digits or inner hyphens, or omit -NameSuffix for automatic numbering.')]
    [string]$NameSuffix,
    [Parameter(ParameterSetName = 'Installer')][string]$ExpectedPrefix,
    [Parameter(ParameterSetName = 'Bootstrap')][string]$CAFile,
    [string]$SamplingConfig,
    [ValidatePattern('\A[0-9a-f]{64}\z')][string]$ModelPublisherSHA256,
    [string]$MeshServerKey,
    [string]$DERPRegionFile,
    [string]$ControllerAckKeyFile,
    [string]$DiagnosticControllerKeyFile,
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
$delivery = $MeshServerKey -or $DERPRegionFile -or $ControllerAckKeyFile -or $DiagnosticControllerKeyFile
if ($delivery -and -not ($MeshServerKey -and $DERPRegionFile -and $ControllerAckKeyFile)) {
    throw 'Mesh delivery requires -MeshServerKey, -DERPRegionFile and -ControllerAckKeyFile together.'
}

$name = 'DeviceAuditEndpoint'
$programFiles = [Environment]::GetFolderPath('ProgramFiles')
$stateParent = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'DeviceAudit'
$root = Join-Path $stateParent 'Endpoint'
$installDir = Join-Path $programFiles 'DeviceAudit'
$stage = Join-Path $programFiles ("DeviceAudit-install-" + [guid]::NewGuid())
$sc = Join-Path ([Environment]::SystemDirectory) 'sc.exe'
$privateDacl = 'D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
$trustedAccounts = @('S-1-5-18', 'S-1-5-32-544', [Security.Principal.WindowsIdentity]::GetCurrent().User.Value)

. (Join-Path $PSScriptRoot 'Distribution.ps1')

$lock = [Threading.Mutex]::new($false, 'Global\DeviceAuditEndpointCleanInstall')
$locked = $false
$stageOwned = $false
$stateOwned = $false
$installOwned = $false
try {
    try { $locked = $lock.WaitOne(0) } catch [Threading.AbandonedMutexException] { $locked = $true }
    if (-not $locked) { throw 'Another clean install is in progress.' }
    if ((Get-Service -Name $name -ErrorAction SilentlyContinue) -or
        (Test-Path -LiteralPath $stateParent) -or (Test-Path -LiteralPath $installDir)) {
        throw 'Clean install requires the service, Program Files installation and ProgramData state to be absent.'
    }
    New-PrivateDirectory $stage
    $stageOwned = $true
    $release = Read-Distribution
    $arguments = @{
        AgentPath = (Join-Path $stage 'endpoint-agent.exe')
        Root = $root
        InstallDir = $installDir
        StartType = 'Manual'
        DeferRecovery = $true
    }
    $enrollmentCopy = $null
    if ($EnrollmentConfig) {
        $credential = Join-Path $stage 'installer.json'
        $enrollmentCopy = Copy-EnrollmentConfig $EnrollmentConfig $credential
        if ($ExpectedPrefix -and $ExpectedPrefix -cne $enrollmentCopy.DevicePrefix) {
            throw 'The enrollment prefix changed. Go back and select the config again to review your device name.'
        }
        $arguments['EnrollmentConfig'] = $credential
        if ($NameSuffix) { $arguments['NameSuffix'] = $NameSuffix }
    } else {
        $credential = Join-Path $stage 'bootstrap.json'
        Copy-Input $BootstrapFile $credential 16KB -Secret
        $arguments['EnrollmentOrigin'] = $EnrollmentOrigin
        $arguments['BootstrapFile'] = $credential
    }
    foreach ($inputFile in @{ CAFile = $CAFile; SamplingConfig = $SamplingConfig }.GetEnumerator()) {
        if ($inputFile.Value) {
            $snapshot = Join-Path $stage $inputFile.Key
            Copy-Input $inputFile.Value $snapshot 256KB
            $arguments[$inputFile.Key] = $snapshot
        }
    }

    New-PrivateDirectory $stateParent
    $stateOwned = $true
    New-PrivateDirectory $installDir
    $installOwned = $true
    & (Join-Path $stage 'Install-EndpointService.ps1') @arguments | Out-Null
    $config = Join-Path $root 'service.json'
    $settings = Get-Content -LiteralPath $config -Raw | ConvertFrom-Json -AsHashtable
    $sid = ([Security.Principal.NTAccount]"NT SERVICE\$name").Translate([Security.Principal.SecurityIdentifier]).Value
    $parentAcl = Get-Acl -LiteralPath $stateParent
    $parentAcl.SetSecurityDescriptorSddlForm("$privateDacl(A;;0x1200a0;;;$sid)", 'Access')
    Set-Acl -LiteralPath $stateParent -AclObject $parentAcl
    $imageAcl = Get-Acl -LiteralPath $installDir
    $imageAcl.SetSecurityDescriptorSddlForm("$privateDacl(A;OICI;GRGX;;;$sid)", 'Access')
    Set-Acl -LiteralPath $installDir -AclObject $imageAcl
    if ($release.model_included) {
        $model = Join-Path $installDir 'model'
        Copy-Item -LiteralPath (Join-Path $stage 'model') -Destination $model -Recurse
        $evaluation = Join-Path $model 'evaluation.json'
        $settings['inference'] = @{
            manifest_file = (Join-Path $model 'manifest.json')
            artifact_file = (Join-Path $model 'artifact.json')
            publisher_key_file = (Join-Path $model 'publisher.pem')
            evaluation_file = $evaluation
            evaluation_sha256 = (Get-FileHash -LiteralPath $evaluation).Hash.ToLowerInvariant()
        }
    }
    if ($delivery) {
        $settings['delivery'] = @{ mesh_server_key = $MeshServerKey }
        $inputs = @{
            derp_region_file = $DERPRegionFile
            controller_ack_key_file = $ControllerAckKeyFile
            diagnostic_controller_key_file = $DiagnosticControllerKeyFile
        }
        foreach ($entry in $inputs.GetEnumerator()) {
            if ($entry.Value) {
                $path = Join-Path $installDir $entry.Key
                Copy-Input $entry.Value $path 64KB
                $settings.delivery[$entry.Key] = $path
            }
        }
    }
    $settings | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $config -Encoding utf8NoBOM
    $check = & (Join-Path $installDir 'endpoint-agent.exe') --check-service-config --service-config $config 2>&1
    if ($LASTEXITCODE -ne 0) { throw "The endpoint rejected its release configuration: $(($check | Out-String).Trim())" }

    foreach ($file in 'Uninstall-EndpointService.ps1', 'provenance.json', 'provenance.p7s') {
        Copy-Item -LiteralPath (Join-Path $stage $file) -Destination $installDir
    }
    $report = Start-EndpointAndConfirm $name $root $delivery $StartupTimeoutSeconds
    Invoke-Sc @('failure', $name, 'reset=', '86400', 'actions=', 'restart/60000/restart/60000/restart/60000')
    Invoke-Sc @('failureflag', $name, '1')
    Set-Service -Name $name -StartupType Automatic
    if ((Get-Service -Name $name).Status -ne 'Running') { throw 'The endpoint stopped before install completed.' }
    Install-RatingPrompt $stage
    if ($null -ne $enrollmentCopy) {
        $report = Format-EnrollmentCompletionReport $report $enrollmentCopy.RemovableMedia
    }
    Write-SetupMessage $ReportFile $report
    Write-Host "Installed $name from $($release.source_commit). $report"
} catch {
    $message = $_.Exception.Message
    if ($installOwned) {
        $retained = $null
        try {
            $retained = Undo-EndpointInstall
            if ($retained) { $message += " $retained" }
        } catch {
            $message += " Rollback was incomplete. Run Uninstall-EndpointService.ps1 -Retention keep from a trusted release before retrying Setup. $($_.Exception.Message)"
        }
        # Even a failed stop must not strand a provisioned credential.
        # A failed rollback says nothing about admission, so check it directly.
        $message += Remove-EnrollmentCredentials $root ([bool]$retained -or (Test-EndpointAdmission $root -IncludePending))
    }
    if ($stateOwned -and -not (Test-Path -LiteralPath $root)) { Remove-Item -LiteralPath $stateParent -Force }
    Write-SetupMessage $ErrorLog $message
    throw $message
} finally {
    try {
        if ($stageOwned) {
            try { Remove-Item -LiteralPath $stage -Recurse -Force } catch {
                Write-Warning "Could not remove private staging directory $stage. Remove it from an elevated session."
            }
        }
    } finally {
        if ($locked) { $lock.ReleaseMutex() }
        $lock.Dispose()
    }
}
