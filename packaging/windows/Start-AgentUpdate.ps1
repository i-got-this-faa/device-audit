#requires -Version 7.4
#requires -RunAsAdministrator
param(
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{40}\z')][string]$Commit,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{32}\z')][string]$Attempt
)
$ErrorActionPreference = 'Stop'
# This process outlives the service that launched it. The prior agent reads
# the result after the package updater has restored its service registration.
$result = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'DeviceAudit\Endpoint\update\result.json'
try {
    $pin = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'signer.sha256'))
    & (Join-Path $PSScriptRoot 'Update-DeviceAudit.ps1') -PackageDir $PSScriptRoot -SignerSHA256 $pin -SourceCommit $Commit
} catch {
    [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($result)) | Out-Null
    $failure = @{attempt_id=$Attempt; reason='start_failed'} | ConvertTo-Json -Compress
    [IO.File]::WriteAllText("$result.new", $failure)
    [IO.File]::Move("$result.new", $result, $true)
    # The console shows only the reason. This stays on the computer.
    [IO.File]::WriteAllText((Join-Path (Split-Path $result) 'error.log'), ($_ | Out-String))
    throw
}
finally {
    # The original service can no longer clean up its private staging folder.
    $parent = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'DeviceAudit\Endpoint\identity\update'
    if ((Split-Path $PSScriptRoot -Parent) -ieq $parent -and (Split-Path $PSScriptRoot -Leaf) -cmatch '^package-[0-9]+$') {
        Remove-Item -LiteralPath $PSScriptRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
