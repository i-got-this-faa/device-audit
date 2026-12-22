$script:EnrollmentConfigMaxBytes = 32KB
$script:EnrollmentConfigCAPEMMaxBytes = 16KB
$script:BroadPrincipalSids = @('S-1-1-0', 'S-1-5-11', 'S-1-5-32-545', 'S-1-5-32-546', 'S-1-5-7', 'S-1-5-4')
# Mutating file rights: WriteData, AppendData, WriteExtendedAttributes,
# DeleteSubdirectoriesAndFiles, WriteAttributes, Delete, ChangePermissions
# (WriteDAC), TakeOwnership (WriteOwner), GenericAll and GenericWrite.
$script:MutatingFileRightsMask = [uint32]0x500D0156

function ConvertTo-FileRightsMask([object]$Rights) {
    if ($null -eq $Rights) { throw 'ACL entry is missing file rights.' }
    if ($Rights -is [Security.AccessControl.FileSystemRights] -or $Rights -is [int] -or $Rights -is [long] -or $Rights -is [uint32]) {
        return [uint32]([long]$Rights -band 0xFFFFFFFFL)
    }
    if ($Rights -is [string]) {
        $mask = [uint32]0
        $tokens = $Rights.Split(',', [StringSplitOptions]::RemoveEmptyEntries)
        if ($tokens.Length -eq 0) { throw 'ACL entry has empty file rights.' }
        foreach ($raw in $tokens) {
            $token = $raw.Trim()
            switch -Exact ($token) {
                'WriteDAC'       { $mask = $mask -bor [uint32]0x00040000 }
                'WriteOwner'     { $mask = $mask -bor [uint32]0x00080000 }
                'GenericAll'     { $mask = $mask -bor [uint32]0x10000000 }
                'GenericExecute' { $mask = $mask -bor [uint32]0x20000000 }
                'GenericWrite'   { $mask = $mask -bor [uint32]0x40000000 }
                'GenericRead'    { $mask = $mask -bor 0x80000000u }
                default {
                    $parsed = [Security.AccessControl.FileSystemRights]0
                    if (-not [Enum]::TryParse([Security.AccessControl.FileSystemRights], $token, $true, [ref]$parsed)) {
                        throw "Unsupported ACL right '$token'."
                    }
                    $mask = $mask -bor [uint32]([long]$parsed -band 0xFFFFFFFFL)
                }
            }
        }
        return $mask
    }
    throw "Unsupported ACL rights value of type '$($Rights.GetType().FullName)'."
}

function Get-FileAclDescriptor([IO.FileStream]$Stream) {
    if (-not $IsWindows) {
        throw 'Windows ACL inspection requires Windows.'
    }
    if (-not ('DeviceAudit.VolumeNative' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
namespace DeviceAudit {
    public static class VolumeNative {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern bool GetVolumeInformationByHandleW(
            SafeFileHandle hFile,
            StringBuilder lpVolumeNameBuffer,
            int nVolumeNameSize,
            out uint lpVolumeSerialNumber,
            out uint lpMaximumComponentLength,
            out uint lpFileSystemFlags,
            StringBuilder lpFileSystemNameBuffer,
            int nFileSystemNameSize);
    }
}
'@
    }
    $serial = [uint32]0
    $maxComp = [uint32]0
    $fsFlags = [uint32]0
    $fsNameBuf = [Text.StringBuilder]::new(64)
    $supportsAcls = $true
    $fileSystem = ''
    if ([DeviceAudit.VolumeNative]::GetVolumeInformationByHandleW(
            $Stream.SafeFileHandle, $null, 0, [ref]$serial, [ref]$maxComp, [ref]$fsFlags, $fsNameBuf, $fsNameBuf.Capacity)) {
        # FILE_PERSISTENT_ACLS = 0x00000008
        $supportsAcls = (($fsFlags -band [uint32]0x00000008) -ne 0)
        $fileSystem = $fsNameBuf.ToString()
    }
    if (-not $supportsAcls) {
        return @{
            SupportsAcls = $false
            FileSystem   = $fileSystem
            HasDacl      = $false
            OwnerSid     = $null
            Aces         = @()
        }
    }
    $acl = [IO.FileSystemAclExtensions]::GetAccessControl($Stream)
    $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(), 0)
    $ownerSid = if ($null -ne $descriptor.Owner) { $descriptor.Owner.Value } else { $null }
    $hasDacl = ($null -ne $descriptor.DiscretionaryAcl)
    $aces = [Collections.Generic.List[hashtable]]::new()
    if ($hasDacl) {
        foreach ($ace in $descriptor.DiscretionaryAcl) {
            if ($ace -is [Security.AccessControl.CommonAce]) {
                if (($ace.AceFlags -band [Security.AccessControl.AceFlags]::InheritOnly) -ne 0) { continue }
                $aceType = switch ($ace.AceQualifier) {
                    ([Security.AccessControl.AceQualifier]::AccessAllowed) { 'Allow' }
                    ([Security.AccessControl.AceQualifier]::AccessDenied)  { 'Deny' }
                    default { $ace.AceQualifier.ToString() }
                }
                $aces.Add(@{
                    Sid    = $ace.SecurityIdentifier.Value
                    Rights = [uint32]([long]$ace.AccessMask -band 0xFFFFFFFFL)
                    Type   = $aceType
                })
            } else {
                $aces.Add(@{ Sid = ''; Rights = [uint32]0; Type = 'Unsupported' })
            }
        }
    }
    return @{
        SupportsAcls = $true
        FileSystem   = $fileSystem
        HasDacl      = $hasDacl
        OwnerSid     = $ownerSid
        Aces         = $aces.ToArray()
    }
}

# Pure ACL check for enrollment-config.v1: integrity matters, not secrecy.
# Broad read is accepted, and filesystems without ACLs (FAT/exFAT) are accepted
# with a removable-media note, while any non-admin/non-owner write or
# permission-change grant on an ACL-capable volume is refused.
function Test-EnrollmentConfigAcl {
    param(
        [AllowNull()][string]$OwnerSid,
        [AllowNull()][object[]]$Aces,
        [string[]]$TrustedSids = @('S-1-5-18', 'S-1-5-32-544'),
        [bool]$SupportsAcls = $true,
        [bool]$HasDacl = $true
    )
    if (-not $SupportsAcls) {
        return @{ Allowed = $true; RemovableMedia = $true; Reason = $null }
    }
    if (-not $HasDacl) {
        return @{ Allowed = $false; RemovableMedia = $false; Reason = 'the file has no DACL on an ACL-capable filesystem' }
    }
    if ([string]::IsNullOrWhiteSpace($OwnerSid)) {
        return @{ Allowed = $false; RemovableMedia = $false; Reason = 'the file owner could not be determined' }
    }
    if ($OwnerSid -in $script:BroadPrincipalSids) {
        return @{ Allowed = $false; RemovableMedia = $false; Reason = "the file is owned by a shared group ($OwnerSid)" }
    }
    $allowedWriters = @($TrustedSids | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    # An owner can always rewrite the DACL, so a file another account created
    # is never trusted, whatever its ACL says now.
    if ($OwnerSid -notin $allowedWriters) {
        return @{ Allowed = $false; RemovableMedia = $false; Reason = "the file is owned by $OwnerSid, not by SYSTEM, Administrators or the account running Setup"; UntrustedOwner = $true }
    }
    foreach ($ace in @($Aces)) {
        if ($null -eq $ace) { continue }
        $aceType = $ace['Type']
        if ([string]::IsNullOrWhiteSpace($aceType)) {
            return @{ Allowed = $false; RemovableMedia = $false; Reason = 'an ACL entry is missing its access type' }
        }
        if ($aceType -ieq 'Deny' -or $aceType -ieq 'AccessDenied') { continue }
        if ($aceType -ine 'Allow' -and $aceType -ine 'AccessAllowed') {
            return @{ Allowed = $false; RemovableMedia = $false; Reason = "the file contains an unsupported ACL entry ($aceType)" }
        }
        $aceSid = $ace['Sid']
        if ([string]::IsNullOrWhiteSpace($aceSid)) {
            return @{ Allowed = $false; RemovableMedia = $false; Reason = 'an ACL entry is missing its principal SID' }
        }
        if ($aceSid -in $allowedWriters) { continue }
        $mask = ConvertTo-FileRightsMask $ace['Rights']
        if (($mask -band $script:MutatingFileRightsMask) -ne 0) {
            return @{ Allowed = $false; RemovableMedia = $false; Reason = "principal $aceSid has write, modify, full control, WriteDAC or WriteOwner access"; Principal = $aceSid }
        }
    }
    return @{ Allowed = $true; RemovableMedia = $false; Reason = $null }
}

# Pure strict ACL check for -BootstrapFile (-Secret): secrecy and integrity
# both require an ACL-capable volume restricted to SYSTEM, Administrators and
# the installing administrator.
function Test-SecretFileAcl {
    param(
        [AllowNull()][string]$OwnerSid,
        [AllowNull()][object[]]$Aces,
        [string[]]$TrustedSids = @('S-1-5-18', 'S-1-5-32-544'),
        [bool]$SupportsAcls = $true,
        [bool]$HasDacl = $true
    )
    $trusted = @($TrustedSids | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if (-not $SupportsAcls -or -not $HasDacl -or [string]::IsNullOrWhiteSpace($OwnerSid) -or $OwnerSid -notin $trusted) {
        return @{ Allowed = $false; Kind = 'OwnerOrDacl' }
    }
    foreach ($ace in @($Aces)) {
        if ($null -eq $ace) { continue }
        $aceType = $ace['Type']
        $aceSid = $ace['Sid']
        if ($aceType -ine 'Allow' -and $aceType -ine 'AccessAllowed' -and $aceType -ine 'Deny' -and $aceType -ine 'AccessDenied') {
            return @{ Allowed = $false; Kind = 'Principal' }
        }
        if ([string]::IsNullOrWhiteSpace($aceSid) -or $aceSid -notin $trusted) {
            return @{ Allowed = $false; Kind = 'Principal' }
        }
    }
    return @{ Allowed = $true; Kind = $null }
}

function Test-CanonicalEnrollmentOrigin([string]$Origin) {
    if ([string]::IsNullOrEmpty($Origin) -or $Origin -cnotmatch '\Ahttps://') { return $false }
    $authority = $Origin.Substring(8)
    if ([string]::IsNullOrEmpty($authority) -or $authority.EndsWith(':') -or
        $authority -cmatch '[/?#@\s]' -or $authority -cne $authority.ToLowerInvariant()) {
        return $false
    }
    $uri = $null
    if (-not [Uri]::TryCreate($Origin, [UriKind]::Absolute, [ref]$uri)) { return $false }
    if ($uri.Scheme -cne 'https' -or [string]::IsNullOrEmpty($uri.Host) -or $uri.UserInfo -ne '' -or
        $uri.AbsolutePath -cne '/' -or $uri.Query -ne '' -or $uri.Fragment -ne '') {
        return $false
    }
    return $true
}

function Assert-EnrollmentCAPEM([string]$Value) {
    $utf8Bytes = [Text.Encoding]::UTF8.GetByteCount($Value)
    if ($utf8Bytes -lt 1 -or $utf8Bytes -gt $script:EnrollmentConfigCAPEMMaxBytes) {
        throw 'ca_pem exceeds the 16 KiB size limit'
    }
    $rest = $Value.TrimStart(" `t`r`n")
    $count = 0
    while ($rest.Length -gt 0) {
        if (-not $rest.StartsWith('-----BEGIN CERTIFICATE-----', [StringComparison]::Ordinal)) {
            throw 'ca_pem must contain only CERTIFICATE blocks'
        }
        $fields = [Security.Cryptography.PemFields]::new()
        if (-not [Security.Cryptography.PemEncoding]::TryFind($rest, [ref]$fields) -or $fields.Location.Start.Value -ne 0) {
            throw 'ca_pem contains an invalid PEM block'
        }
        $label = $rest.Substring($fields.Label.Start.Value, $fields.Label.End.Value - $fields.Label.Start.Value)
        if ($label -cne 'CERTIFICATE') {
            throw 'ca_pem must contain only CERTIFICATE blocks'
        }
        $block = $rest.Substring(0, $fields.Location.End.Value)
        try {
            $cert = [Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem($block)
            $cert.Dispose()
        } catch {
            throw 'ca_pem contains an invalid X.509 certificate'
        }
        $count++
        $rest = $rest.Substring($fields.Location.End.Value).TrimStart(" `t`r`n")
    }
    if ($count -lt 1) { throw 'ca_pem must contain at least one certificate' }
}

# EnrollmentConfigKeys mirrors contracts.EnrollmentConfigV1; Test-WindowsSetup
# compares it with the Go struct tags.
$script:EnrollmentConfigKeys = @('schema_version', 'deployment_id', 'installer_id', 'origins', 'ca_pem', 'device_prefix', 'installer_key', 'expires_at')

function Assert-EnrollmentConfigBytes([byte[]]$Bytes, [switch]$ReturnPrefix) {
    if ($null -eq $Bytes -or $Bytes.Length -lt 1 -or $Bytes.Length -gt $script:EnrollmentConfigMaxBytes) {
        throw 'The enrollment config exceeds the 32 KiB size limit. Download a fresh config from Onboarding in the console.'
    }
    $doc = $null
    try {
        try {
            $ms = [IO.MemoryStream]::new($Bytes)
            try { $doc = [Text.Json.JsonDocument]::Parse($ms) } finally { $ms.Dispose() }
        } catch {
            throw 'The enrollment config is not valid JSON. Download a fresh config from Onboarding in the console.'
        }
        if ($doc.RootElement.ValueKind -ne [Text.Json.JsonValueKind]::Object) {
            throw 'The enrollment config must be a JSON object. Download a fresh config from Onboarding in the console.'
        }
        $expectedKeys = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($key in $script:EnrollmentConfigKeys) {
            $null = $expectedKeys.Add($key)
        }
        $fields = @{}
        foreach ($prop in $doc.RootElement.EnumerateObject()) {
            if (-not $expectedKeys.Contains($prop.Name) -or $fields.ContainsKey($prop.Name)) {
                throw "The enrollment config has an unexpected or duplicate field '$($prop.Name)'. Download a fresh config from Onboarding in the console."
            }
            $fields[$prop.Name] = $prop.Value
        }
        if ($fields.Count -ne $expectedKeys.Count) {
            throw 'The enrollment config is missing required device-audit.enrollment-config.v1 fields. Download a fresh config from Onboarding in the console.'
        }
        if ($fields['schema_version'].ValueKind -ne [Text.Json.JsonValueKind]::String -or
            $fields['schema_version'].GetString() -cne 'device-audit.enrollment-config.v1') {
            throw 'The enrollment config does not match schema device-audit.enrollment-config.v1. Download a fresh config from Onboarding in the console.'
        }
        if ($fields['deployment_id'].ValueKind -ne [Text.Json.JsonValueKind]::String -or
            $fields['deployment_id'].GetString() -cnotmatch '\A[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\z') {
            throw 'The enrollment config has an invalid deployment_id. Download a fresh config from Onboarding in the console.'
        }
        if ($fields['installer_id'].ValueKind -ne [Text.Json.JsonValueKind]::String -or
            $fields['installer_id'].GetString() -cnotmatch '\A[0-9a-f]{32}\z') {
            throw 'The enrollment config has an invalid installer_id. Download a fresh config from Onboarding in the console.'
        }
        if ($fields['device_prefix'].ValueKind -ne [Text.Json.JsonValueKind]::String -or
            $fields['device_prefix'].GetString() -cnotmatch '\A[a-z0-9][a-z0-9-]{0,31}\z') {
            throw 'The enrollment config has an invalid device_prefix. Download a fresh config from Onboarding in the console.'
        }
        if ($fields['installer_key'].ValueKind -ne [Text.Json.JsonValueKind]::String -or
            $fields['installer_key'].GetString() -cnotmatch '\A[0-9a-f]{64}\z') {
            throw 'The enrollment config has an invalid installer_key. Download a fresh config from Onboarding in the console.'
        }
        $expiresText = if ($fields['expires_at'].ValueKind -eq [Text.Json.JsonValueKind]::String) { $fields['expires_at'].GetString() } else { '' }
        $parsedExpiry = [DateTimeOffset]::MinValue
        if ($expiresText -cnotmatch '\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\z' -or
            -not [DateTimeOffset]::TryParseExact($expiresText, 'yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$parsedExpiry) -or
            $parsedExpiry.Year -lt 2) {
            throw 'The enrollment config has an invalid expires_at timestamp. Download a fresh config from Onboarding in the console.'
        }
        if ($fields['origins'].ValueKind -ne [Text.Json.JsonValueKind]::Array) {
            throw 'The enrollment config origins must be an array of HTTPS origins. Download a fresh config from Onboarding in the console.'
        }
        $seenOrigins = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $originCount = 0
        foreach ($entry in $fields['origins'].EnumerateArray()) {
            $originCount++
            if ($originCount -gt 8 -or $entry.ValueKind -ne [Text.Json.JsonValueKind]::String) {
                throw 'The enrollment config must contain 1 to 8 distinct lowercase https://host[:port] origins. Download a fresh config from Onboarding in the console.'
            }
            $originValue = $entry.GetString()
            if (-not (Test-CanonicalEnrollmentOrigin $originValue) -or -not $seenOrigins.Add($originValue)) {
                throw 'The enrollment config must contain 1 to 8 distinct lowercase https://host[:port] origins. Download a fresh config from Onboarding in the console.'
            }
        }
        if ($originCount -lt 1) {
            throw 'The enrollment config must contain 1 to 8 distinct lowercase https://host[:port] origins. Download a fresh config from Onboarding in the console.'
        }
        $caKind = $fields['ca_pem'].ValueKind
        if ($caKind -ne [Text.Json.JsonValueKind]::Null) {
            if ($caKind -ne [Text.Json.JsonValueKind]::String) {
                throw 'The enrollment config ca_pem must be null or a PEM certificate bundle. Download a fresh config from Onboarding in the console.'
            }
            try {
                Assert-EnrollmentCAPEM $fields['ca_pem'].GetString()
            } catch {
                throw "The enrollment config has an invalid ca_pem ($($_.Exception.Message)). Download a fresh config from Onboarding in the console."
            }
        }
        if ($ReturnPrefix) { return $fields['device_prefix'].GetString() }
    } finally {
        if ($null -ne $doc) { $doc.Dispose() }
    }
}

# The wizard reads only the validated prefix. The selected path is data,
# never embedded in the elevated PowerShell command line.
function Write-EnrollmentPrefixFile([string]$PathFile, [string]$OutputFile) {
    $path = [IO.File]::ReadAllText($PathFile, [Text.Encoding]::UTF8).TrimEnd([char[]]"`r`n")
    $item = Get-Item -LiteralPath $path -Force
    if ($item -isnot [IO.FileInfo] -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Select an ordinary enrollment config file.'
    }
    $stream = [IO.File]::Open($item.FullName, 'Open', 'Read', 'Read')
    try {
        if ($stream.Length -gt $script:EnrollmentConfigMaxBytes) { throw 'Enrollment config too large.' }
        $bytes = [byte[]]::new($stream.Length)
        $stream.ReadExactly($bytes, 0, $bytes.Length)
    } finally { $stream.Dispose() }
    $prefix = Assert-EnrollmentConfigBytes $bytes -ReturnPrefix
    [IO.File]::WriteAllText($OutputFile, $prefix, [Text.UTF8Encoding]::new($true))
}

function Copy-EnrollmentConfig([string]$InputPath, [string]$OutputPath, [hashtable]$Acl, [string[]]$TrustedSids) {
    $file = Get-Item -LiteralPath $InputPath -Force
    if ($file -isnot [IO.FileInfo] -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'The enrollment config must be an ordinary file, not a directory or link.'
    }
    $stream = [IO.File]::Open($file.FullName, 'Open', 'Read', 'Read')
    $removableMedia = $false
    $created = $false
    try {
        if ($stream.Length -lt 1 -or $stream.Length -gt $script:EnrollmentConfigMaxBytes) {
            throw 'The enrollment config exceeds the 32 KiB size limit. Download a fresh config from Onboarding in the console.'
        }
        $aclState = if ($null -ne $Acl) { $Acl } else { Get-FileAclDescriptor $stream }
        $trusted = if ($TrustedSids) { $TrustedSids } elseif (Test-Path variable:trustedAccounts) { $trustedAccounts } else { @('S-1-5-18', 'S-1-5-32-544') }
        $supportsAcls = if ($aclState.ContainsKey('SupportsAcls')) { [bool]$aclState['SupportsAcls'] } else { $true }
        $hasDacl = if ($aclState.ContainsKey('HasDacl')) { [bool]$aclState['HasDacl'] } else { $true }
        $decision = Test-EnrollmentConfigAcl -OwnerSid $aclState['OwnerSid'] -Aces $aclState['Aces'] -TrustedSids $trusted -SupportsAcls $supportsAcls -HasDacl $hasDacl
        if ($decision['UntrustedOwner']) {
            throw "Refusing enrollment config because $($decision.Reason), so that account could have replaced it. If you downloaded it yourself from Onboarding, download it again while signed in as the administrator who runs Setup, then rerun Setup."
        }
        if (-not $decision.Allowed) {
            $icacls = "icacls `"$($file.FullName)`" /inheritance:r /grant:r `"*S-1-5-18:(F)`" `"*S-1-5-32-544:(F)`""
            # /inheritance:r drops only inherited entries; an explicit grant needs its own removal.
            if ($decision['Principal']) { $icacls += " /remove:g `"*$($decision['Principal'])`"" }
            throw "Refusing enrollment config because $($decision.Reason). Move the file to a private folder or run: $icacls"
        }
        $removableMedia = [bool]$decision.RemovableMedia
        $outputStream = [IO.File]::Open($OutputPath, 'CreateNew', 'Write', 'None')
        $created = $true
        try {
            $buffer = [byte[]]::new(4096)
            $total = 0L
            while (($read = $stream.Read($buffer, 0, $buffer.Length)) -gt 0) {
                $total += $read
                if ($total -gt $script:EnrollmentConfigMaxBytes) {
                    throw 'The enrollment config exceeds the 32 KiB size limit. Download a fresh config from Onboarding in the console.'
                }
                $outputStream.Write($buffer, 0, $read)
            }
        } finally { $outputStream.Dispose() }
    } catch {
        if ($created) { Remove-Item -LiteralPath $OutputPath -Force -ErrorAction SilentlyContinue }
        throw
    } finally { $stream.Dispose() }
    try {
        $copied = [IO.File]::ReadAllBytes($OutputPath)
        $prefix = Assert-EnrollmentConfigBytes $copied -ReturnPrefix
    } catch {
        Remove-Item -LiteralPath $OutputPath -Force -ErrorAction SilentlyContinue
        throw
    }
    return @{ RemovableMedia = $removableMedia; DevicePrefix = $prefix }
}

function Format-EnrollmentCompletionReport([string]$Report, [bool]$RemovableMedia) {
    $note = if ($RemovableMedia) {
        'Enrollment config was read from removable media without ACLs. Delete the downloaded copy.'
    } else {
        'Delete the downloaded enrollment config copy.'
    }
    if ([string]::IsNullOrWhiteSpace($Report)) { return $note }
    return "$Report$([Environment]::NewLine)$note"
}

# Inspect device-audit-enrollment*.json files next to Setup without leaking
# installer_key. Identical copies of the same config collapse to the newest
# file by LastWriteTimeUtc; different deployments, installers, altered fields
# or unreadable/symlinked files stay distinct so Setup requires a choice
# (interactive) or /CONFIG= (silent).
function Find-EnrollmentConfigCandidates([string]$Directory) {
    if ([string]::IsNullOrWhiteSpace($Directory) -or -not (Test-Path -LiteralPath $Directory -PathType Container)) {
        return @{ Status = 'none'; Candidates = @() }
    }
    $files = @(Get-ChildItem -LiteralPath $Directory -File -Force |
        Where-Object { $_.Name -like 'device-audit-enrollment*.json' } |
        Sort-Object @{ Expression = { $_.LastWriteTimeUtc }; Descending = $true }, @{ Expression = { $_.Name }; Descending = $false })
    if ($files.Count -eq 0) {
        return @{ Status = 'none'; Candidates = @() }
    }
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $distinct = [Collections.Generic.List[hashtable]]::new()
    foreach ($item in $files) {
        $safeName = ($item.Name -replace '[\r\n\t]', ' ')
        $identityKey = "invalid:$($item.FullName)"
        $candidate = @{
            Path         = $item.FullName
            Name         = $item.Name
            Valid        = $false
            DeploymentId = $null
            InstallerId  = $null
            DevicePrefix = $null
            ExpiresAt    = $null
            Label        = "invalid or unreadable enrollment config ($safeName)"
        }
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) {
            try {
                $stream = [IO.File]::Open($item.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
                try {
                    if ($stream.Length -lt 1 -or $stream.Length -gt $script:EnrollmentConfigMaxBytes) {
                        throw 'size out of range'
                    }
                    $ms = [IO.MemoryStream]::new()
                    try {
                        $buffer = [byte[]]::new(4096)
                        $total = 0L
                        while (($read = $stream.Read($buffer, 0, $buffer.Length)) -gt 0) {
                            $total += $read
                            if ($total -gt $script:EnrollmentConfigMaxBytes) { throw 'size out of range' }
                            $ms.Write($buffer, 0, $read)
                        }
                        $bytes = $ms.ToArray()
                    } finally { $ms.Dispose() }
                } finally { $stream.Dispose() }
                Assert-EnrollmentConfigBytes $bytes
                $parseStream = [IO.MemoryStream]::new($bytes)
                try { $doc = [Text.Json.JsonDocument]::Parse($parseStream) } finally { $parseStream.Dispose() }
                try {
                    $rootEl = $doc.RootElement
                    $schemaVersion = $rootEl.GetProperty('schema_version').GetString()
                    $deploymentId = $rootEl.GetProperty('deployment_id').GetString()
                    $installerId = $rootEl.GetProperty('installer_id').GetString()
                    $devicePrefix = $rootEl.GetProperty('device_prefix').GetString()
                    $expiresAt = $rootEl.GetProperty('expires_at').GetString()
                    $installerKey = $rootEl.GetProperty('installer_key').GetString()
                    [string[]]$originsList = @($rootEl.GetProperty('origins').EnumerateArray() | ForEach-Object { $_.GetString() })
                    $caValue = if ($rootEl.GetProperty('ca_pem').ValueKind -eq [Text.Json.JsonValueKind]::String) {
                        $rootEl.GetProperty('ca_pem').GetString()
                    } else {
                        $null
                    }
                } finally { $doc.Dispose() }
                $canonicalJson = ([ordered]@{
                    schema_version = $schemaVersion
                    deployment_id  = $deploymentId
                    installer_id   = $installerId
                    origins        = $originsList
                    ca_pem         = $caValue
                    device_prefix  = $devicePrefix
                    installer_key  = $installerKey
                    expires_at     = $expiresAt
                } | ConvertTo-Json -Depth 4 -Compress)
                $configHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($canonicalJson))).ToLowerInvariant()
                $identityKey = "valid:$configHash"
                $candidate = @{
                    Path         = $item.FullName
                    Name         = $item.Name
                    Valid        = $true
                    DeploymentId = $deploymentId
                    InstallerId  = $installerId
                    DevicePrefix = $devicePrefix
                    ExpiresAt    = $expiresAt
                    Label        = "deployment: $deploymentId, prefix: $devicePrefix, expires: $expiresAt ($safeName)"
                }
            } catch {
                # Keep the safe invalid-config entry without exposing file contents.
            }
        }
        if ($seen.Add($identityKey)) {
            $distinct.Add($candidate)
        }
    }
    $status = if ($distinct.Count -eq 0) { 'none' } elseif ($distinct.Count -eq 1) { 'single' } else { 'multiple' }
    return @{
        Status     = $status
        Candidates = @($distinct.ToArray())
    }
}

function Write-EnrollmentConfigCandidatesFile([string]$DirectoryFile, [string]$OutputFile) {
    $directory = [IO.File]::ReadAllText($DirectoryFile, [Text.Encoding]::UTF8).Trim("`r", "`n")
    $selection = Find-EnrollmentConfigCandidates $directory
    $lines = [Collections.Generic.List[string]]::new()
    $lines.Add($selection.Status)
    foreach ($candidate in @($selection.Candidates)) {
        $safePath = ($candidate.Path -replace '[\r\n\t]', '')
        $safeLabel = ($candidate.Label -replace '[\r\n\t]', ' ')
        $lines.Add("$safePath`t$safeLabel")
    }
    [IO.File]::WriteAllLines($OutputFile, $lines, [Text.UTF8Encoding]::new($true))
}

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

function Copy-Input([string]$InputPath, [string]$OutputPath, [long]$Limit, [switch]$Secret, [hashtable]$Acl, [string[]]$TrustedSids) {
    $file = Get-Item -LiteralPath $InputPath -Force
    if ($file -isnot [IO.FileInfo] -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'An installation input must be an ordinary file.'
    }
    $stream = [IO.File]::Open($file.FullName, 'Open', 'Read', 'Read')
    try {
        if ($stream.Length -lt 1 -or $stream.Length -gt $Limit) { throw 'An installation input exceeds its size limits.' }
        if ($Secret) {
            $aclState = if ($null -ne $Acl) { $Acl } else { Get-FileAclDescriptor $stream }
            $trusted = if ($TrustedSids) { $TrustedSids } elseif (Test-Path variable:trustedAccounts) { $trustedAccounts } else { @('S-1-5-18', 'S-1-5-32-544') }
            $supportsAcls = if ($aclState.ContainsKey('SupportsAcls')) { [bool]$aclState['SupportsAcls'] } else { $true }
            $hasDacl = if ($aclState.ContainsKey('HasDacl')) { [bool]$aclState['HasDacl'] } else { $true }
            $check = Test-SecretFileAcl -OwnerSid $aclState['OwnerSid'] -Aces $aclState['Aces'] -TrustedSids $trusted -SupportsAcls $supportsAcls -HasDacl $hasDacl
            if (-not $check.Allowed) {
                $icacls = "icacls `"$($file.FullName)`" /inheritance:r /grant:r `"*S-1-5-18:(F)`" `"*S-1-5-32-544:(F)`""
                if ($check.Kind -eq 'OwnerOrDacl') {
                    if (-not $supportsAcls) {
                        throw "The enrollment credential file must live on an NTFS volume with a private owner and DACL. Move it to an administrator-only NTFS folder and run: $icacls"
                    }
                    throw "The enrollment credential file must have a private owner and DACL. Run: icacls `"$($file.FullName)`" /setowner `"*S-1-5-32-544`" && $icacls"
                }
                throw "Restrict the enrollment credential file to SYSTEM, Administrators and the installing administrator. Run: $icacls"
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
    # Releases before the rating prompt do not carry these two.
    $promptFiles = 'Install-PeripheralSurveyPrompt.ps1', 'Show-PeripheralSurvey.ps1'
    foreach ($file in $promptFiles) { $files.Add($file, 64KB) }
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
        if (@($files.Keys | Where-Object { $_ -notin $promptFiles }).Count -ne 0) { throw 'The signed archive is missing required files.' }
    } finally { $bundle.Dispose() }
    if ($release.model_included -and (Get-FileHash -LiteralPath (Join-Path $stage 'model/publisher.pem')).Hash -ine $ModelPublisherSHA256) {
        throw 'The bundled model publisher key differs from the deployment pin.'
    }
    return $release
}

# Installs the window that asks signed-in users for a rating. Telemetry does
# not depend on it, so a failure here must not undo a working service.
function Install-RatingPrompt([string]$Source) {
    $installer = Join-Path $Source 'Install-PeripheralSurveyPrompt.ps1'
    if (-not (Test-Path -LiteralPath $installer)) { return }
    try { & $installer | Out-Null } catch {
        Write-Warning "The rating prompt was not installed. Telemetry is not affected. $($_.Exception.Message)"
    }
}

# The parent state directory grants Administrators access, but the service's
# private identity DACL can deny even a metadata query. Never interpret that
# as an absent receipt or change the DACL to inspect it.
function Test-EndpointAdmission([string]$Root, [switch]$IncludePending) {
    foreach ($file in 'identity/admission.json', 'identity/admission.pending') {
        try {
            $null = [IO.File]::GetAttributes((Join-Path $Root $file))
            return $true
        } catch [IO.FileNotFoundException], [IO.DirectoryNotFoundException] {
            if (-not $IncludePending) { return $false }
        } catch [UnauthorizedAccessException] {
            return $true
        }
    }
    return $false
}

function Get-RepairCredentialPath([string]$Root, [hashtable]$Settings) {
    $credential = Join-Path $Root 'enrollment' 'installer.json'
    if (-not (Test-EndpointAdmission $Root) -or $Settings['delivery'] -or
        -not $Settings['enrollment'] -or $Settings['enrollment']['config_file'] -ne $credential -or
        (Test-Path -LiteralPath $credential)) {
        throw 'A replacement requires an admitted installer identity with no retained credential or explicit delivery. Rerun Setup without selecting a config.'
    }
    $missing = $false
    foreach ($file in 'controller-mesh.pub', 'controller-ack.pub', 'derp-region.json', 'mesh-address') {
        try { $null = [IO.File]::GetAttributes((Join-Path $Root "identity/$file")) }
        catch [IO.FileNotFoundException] { $missing = $true }
        catch [UnauthorizedAccessException] { continue } # Private metadata is not proof of absence.
    }
    if (-not $missing) { throw 'Mesh delivery is already provisioned. Rerun Setup without selecting a config.' }
    return $credential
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
    # is fetched; Repair resumes that fetch. A pending POST can recover its receipt.
    if (-not (Test-Path -LiteralPath $config -PathType Leaf) -or
        -not (Test-Path -LiteralPath $install -PathType Container) -or
        (Test-Path -LiteralPath (Join-Path $root 'enrollment/bootstrap.json')) -or
        -not (Test-EndpointAdmission $root -IncludePending)) {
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
            $nameLine = if ($text -cmatch '(?m)^\S+ Enrolled as ([a-z0-9][a-z0-9-]{0,63})\r?$') {
                "$([Environment]::NewLine)Device name: $($Matches[1])"
            } else { '' }
            $report = Get-EndpointReport $text $evidence $Delivery
            if ($report) { return "$report$nameLine" }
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
    if ($pending -and (Test-EndpointAdmission $Root)) { return "$pending$nameLine" }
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
    if ($Repair -or (Test-EndpointAdmission $root -IncludePending)) {
        & $uninstall -Root $root -InstallDir $installDir -Retention keep | Out-Null
        return 'Setup kept the identity because admission may have completed. Resolve the error in evidence/service.log, then run DeviceAuditSetup.exe again to repair it without using another installer slot.'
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
