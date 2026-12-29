# Install and verify the Windows endpoint

Use the signed Windows amd64 ZIP and the release scripts. Installs are allowed
on x64 Windows 10 1809 (build 17763) and later, and on x64 Windows 11. The
selected V1 qualification target is an HP Victus 15-fb0xxx with a Ryzen 5 5600H,
16 GB RAM, AMD integrated graphics and an RTX 3050 Laptop GPU, running Windows 11
Home Single Language 25H2 x64, baseline 26200.9711. Other builds are allowed but
unqualified. Record the actual Windows build, including the cumulative update,
and the package commits. See the
[release platform matrix](../roadmap/release-scope.md#endpoint-platform-matrix)
for the scope of the claim.

For an enrolled endpoint with collection, delivery or model failures, see
[endpoint troubleshooting](endpoint-troubleshooting.md).

## Prepare and verify the release

1. Use a clean, restorable machine or image and a dedicated test admission.
   Open native x64 PowerShell 7.4 or later as administrator. Clean install
   requires `DeviceAuditEndpoint`, `%ProgramFiles%\DeviceAudit` and
   `%ProgramData%\DeviceAudit` to be absent. Use the upgrade or retained
   reinstall path for an existing endpoint.
2. Get `device-audit-windows-amd64.zip`, `provenance.json` and `provenance.p7s`
   in one directory. Get the full reviewed Git commit and SHA-256 of the DER
   release signing certificate through the publisher's trusted channel.
   Check out that commit from the repository and run its scripts from the
   checkout root. Keep `Distribution.ps1` next to the package entry points.
   The [package README](../../packaging/windows/README.md#build-and-sign)
   describes how the publisher builds, compares and signs the release.
3. Set `$releaseCertificatePin` and `$reviewedCommit` to the trusted values.
   Leave the ZIP unopened. The installer checks the detached CMS signature,
   pinned certificate and its validity period, exact source and target, and
   ZIP SHA-256 before extracting or running any package code. Stop if it
   rejects the distribution. The same verification runs on upgrade and
   retained reinstall.

## Install and enroll

Use a controller configured for the
[administrator enrollment flow](../../infra/enrollment/README.md#enable-the-controller-routes).
Confirm the endpoint can reach its bare HTTPS origin and trusts its
certificate. If needed, pass `-CAFile` with the deployment CA PEM. It replaces
the system trust roots for enrollment.

Have a signed-in administrator
[issue the bootstrap JSON](../../infra/enrollment/README.md#issue-and-redeem-one-credential)
just before installation. It is single use and expires after ten minutes.
Save the response directly in an admin-only NTFS directory. `-BootstrapFile`
keeps the strict secret check and accepts only SYSTEM, Administrators and the
installing administrator in the file's owner and access checks, printing an
exact `icacls` fix command if refused. Keep the JSON out of command arguments,
history and logs. The command takes the file path.

With an Onboarding config, run `DeviceAuditSetup.exe`, confirm the JSON
file and choose a custom ID or leave it blank for the next number.
The wizard previews the name using the installer prefix. See the
[Windows package README](../../packaging/windows/README.md#install-with-an-installer-config)
for silent installs and PowerShell options.
Setup accepts read-only broad ACLs on a file the installing administrator owns
and FAT/exFAT removable media, refuses files owned by other accounts and
non-admin write/DAC/owner grants,
validates the staged `device-audit.enrollment-config.v1` bytes, and reminds the
operator to delete the downloaded copy after success.

For a telemetry-only package with local queuing, run:

```powershell
./packaging/windows/Install-DeviceAudit.ps1 `
    -PackageDir C:\Downloads\device-audit-release `
    -SignerSHA256 $releaseCertificatePin -SourceCommit $reviewedCommit `
    -EnrollmentOrigin 'https://enrollment.example.org' `
    -BootstrapFile C:\Private\bootstrap.json
```

Replace the example paths and origin. For delivery, add `-MeshServerKey`
with the controller's X25519 public key, `-DERPRegionFile` with the approved
self-hosted region JSON, and `-ControllerAckKeyFile` with the controller's
Ed25519 acknowledgement public key PEM. Supply all three together. After
enrollment, [admit the endpoint's network public key at the relay](deployment.md#after-enrolling-endpoints).
A model-bearing package also requires `-ModelPublisherSHA256` with the
independently trusted hash of the exact publisher PEM. Use the telemetry-only
package if the deployment has no approved model.

The installer starts SCM under LocalSystem. That worker enrolls using the
provisioned copy, stores its DPAPI identity and signs its first sample. The
installer waits for signed queueing and bootstrap removal before enabling
Automatic startup and restart recovery. Remove the original private
bootstrap once the outcome is known. On failure, follow the
[install recovery procedure](../../packaging/windows/README.md#failed-or-interrupted-install)
and check whether the controller already admitted the device before retrying.

Mesh authentication uses the X25519 network identity. The endpoint signs
evidence with its separate Ed25519 device identity. Chain commitments are a
separate controller function and carry no raw logs or device identifiers.

## Verify the installed service

In the elevated session, run:

```powershell
$root = Join-Path $env:ProgramData 'DeviceAudit\Endpoint'
$evidence = Join-Path $root 'evidence'
sc.exe query DeviceAuditEndpoint
sc.exe qc DeviceAuditEndpoint
sc.exe qsidtype DeviceAuditEndpoint
sc.exe qprivs DeviceAuditEndpoint
Test-Path -LiteralPath (Join-Path $root 'enrollment\bootstrap.json')
Select-String -LiteralPath (Join-Path $evidence 'service.log') `
    -SimpleMatch 'first endpoint telemetry snapshot signed and queued' -Quiet
```

Expect `RUNNING`, `AUTO_START`, `LocalSystem`, SID type
`UNRESTRICTED`, and only `SeChangeNotifyPrivilege` in the required privilege
list. The image should be under Program Files with `--service --service-config`
and the ProgramData `service.json` path. The last two checks should return
`False` and `True`, respectively, immediately after clean install. The
installed provenance and signature should match the supplied files.

With local queuing, count `spool-*.json` under `$evidence` without opening or
sharing envelopes. With delivery enabled, the queue may already have drained.
Check the enrolled device in the authenticated controller's
[`/console/devices` inventory](../../apps/web-console/README.md#enrolled-devices-and-freshness).
Require a durable sample observed after this install. A device row with
`No sample` only establishes enrollment. Check relay admission and delivery
entries in the private service log if a sample does not arrive.

## Verify sensor access under the service account

The package grants the per-service SID read/execute access to the install
image, read access to config, read/traverse and create-directory access at the
endpoint state root, and modify access in evidence and enrollment. The
worker creates its identity directory with a protected DACL for SYSTEM and
the service SID. Leave these ACLs in place, including OWNER RIGHTS on evidence
and identity. Administrator access is for lifecycle operations. Use
`Get-Acl` on the image, config, state root and evidence to check the installer
grants. Use controller admission and new signed samples to verify that the
worker can reopen its private identity.

| Source | Minimum access used by the collector |
| --- | --- |
| CPU and memory | Read Windows system time counters and physical memory status. |
| Fixed disks and network | Query fixed-volume capacity and local interface counters. |
| Battery | Read system power status. |
| Thermal and GPU engine | Read the PDH Thermal Zone Information and GPU Engine counters where the OS exposes them to the service. |
| Battery and drive condition | Open the battery devices and `\\.\PhysicalDriveN` for read-only IOCTLs. This is why the service runs as LocalSystem. |
| NVIDIA GPU | Execute the existing vendor tool at `%SystemRoot%\System32\nvidia-smi.exe` and read bounded utilization output. |

The installer grants no sensor-specific privileges. Preserve defaults when
a provider denies access. Use the recorded reason to determine which source
needs follow-up. Avoid widening the privilege list, adding performance or event-log
reader groups, changing WMI ACLs, or installing drivers to make a check pass.
The separate `--collect-errors` CLI uses read access to System and Application
event metadata and error presence. The packaged sampler does not run that
command or read the Security log. See the
[sensor null reasons](../validation/sensors-92.md#null-reasons).

For the default schedule, let the installed service run for at least three
minutes. Stop it cleanly to flush the report, then restart it:

```powershell
$stoppedAfter = [DateTime]::UtcNow
Stop-Service -Name DeviceAuditEndpoint -ErrorAction Stop
try {
    $reportFile = Get-ChildItem -LiteralPath $evidence -Filter 'sampling-report-*.json' -File |
        Where-Object LastWriteTimeUtc -GE $stoppedAfter |
        Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1
    if (-not $reportFile) { throw 'No sampling report from this stop' }
    $report = Get-Content -LiteralPath $reportFile.FullName -Raw | ConvertFrom-Json
    $report | Select-Object schema, emits
    $report.sources | Select-Object source, reads, known_readings, null_readings, reasons, details
} finally {
    Start-Service -Name DeviceAuditEndpoint -ErrorAction Stop
}
```

Expect schema `device-audit.sampling-report.v1`, positive emits and reads for
each configured source, and known readings for CPU, memory, fixed disk and
network on the selected laptop. Investigate absent or denied required sources.
Battery, thermal and GPU may be null. Record the source, reason and detail
rather than treating a null as zero. `permission_denied` records denied
access. `sensor_unavailable` includes a missing provider or counter,
`not_applicable` includes a machine without a battery, and `collection_error`
covers failed or invalid reads. Confirm SCM is running again and another
signed sample queues or arrives after restart. An interactive sensor probe
uses a different token.

## Upgrade and verify continuity

Use the [supported upgrade procedure](../../packaging/windows/README.md#upgrade-a-signed-installation)
with the first supported prior package at
`792361a21bd696db605577bc1168893ba501d012` and a candidate with signed
`endpoint_state_version: 1`. For the upgrade test, start with the prior package
installed and enrolled on a clean image. Block evidence delivery while leaving
collection running so there is a backlog, then use the stopped-service
checkpoints in the [TST09 walkthrough](../validation/windows-lifecycle-141.md#run-the-release-packages-on-the-selected-physical-target).
Keep checkpoints outside the service directories and private.

From the trusted candidate checkout, set the pin and commit for the candidate
and run:

```powershell
./packaging/windows/Update-DeviceAudit.ps1 `
    -PackageDir C:\Downloads\device-audit-candidate `
    -SignerSHA256 $releaseCertificatePin -SourceCommit $reviewedCommit
```

Add `-ModelPublisherSHA256` if the candidate ZIP contains a model. The
updater keeps the existing model configuration. After the trial succeeds, verify
`sc.exe qc DeviceAuditEndpoint` references the candidate `release-*` slot
with Automatic startup and candidate provenance beside the executable.
Confirm the original queue records persist while delivery is blocked. New
sequences must exceed the prior reservation high-water mark. Confirm the
admission, mesh binding and provisioned or last-working model where present
survive. Restore delivery and verify acknowledgement of the backlog and
subsequent samples at the controller. If interrupted, use
[`Update-DeviceAudit.ps1 -Recover`](../../packaging/windows/README.md#recover-an-interrupted-upgrade)
before retrying or uninstalling. Recovery uses the live state.

## Uninstall and check retention

Use the reviewed candidate checkout after an upgrade. While offline, choose
`./tools/service/Uninstall-EndpointService.ps1` to keep state or add
`-PurgeState` to delete it. Both paths stop the worker, unregister the service
and remove the managed executable from the original install path and release
slots. Repeat the chosen command, then require `sc.exe query DeviceAuditEndpoint`
to return 1060. Check for no `endpoint-agent.exe` process from the install
directory and no managed executable there or in its release slots.

| Choice | Expected local state | Next install |
| --- | --- | --- |
| Keep (default) | ProgramData state remains, including the DPAPI keys, admission or retirement marker, sequence reservation, spool, logs and sampling reports. Local model state and any bundled model files remain. `retention.json` records the choice. | Use the signed [reinstall entry point](../../packaging/windows/README.md#reinstall) without a bootstrap. Verify the same admission and continuing sequence. An already recorded ended admission prevents restart. |
| Purge | Removes the recognized ProgramData endpoint directory and known bundled model files. A foreign entry or nonempty state without an image to classify it can block purge. Program Files metadata and empty parent directories may remain. | Signed reinstall leaves the service absent. After checking what remains, remove the leftover package metadata and empty directories from this test and install with a fresh bootstrap for a new admission. |

Neither choice changes controller admission or deletes controller records.
Record keep, reinstall and purge separately. The
[PKG04 retention record](../validation/service-uninstall-137.md) covers the
offline retirement case and what happens once the endpoint observes
`revoked_key`.

## Rotate device keys

Rotate when a key is suspected but not proven exposed, or on a schedule. If the
device is lost or compromised, revoke it from the console and enroll a new
device instead. The identity is private to the service account, so an
administrator's own PowerShell cannot open it: the rotation runs inside the
service, at its next start, from a request in `service.json`. The service needs
the `delivery` settings already; the request uses the same mesh path as
evidence.

1. Read the current key: the signing key id (`ed25519:...`) or the network
   public key, from the device page in the console or the service log line
   `identity admitted: signing key ...`.
2. Deliver the spool and let it empty (the troubleshooting spool section). A
   signing rotation refuses to start while evidence is queued, because the
   controller would reject it after the key changes.
3. Stop the service, add the request to `service.json` (one kind at a time) and
   start it:

   ```powershell
   $config = Join-Path $env:ProgramData '<install root>\service.json'
   Stop-Service -Name DeviceAuditEndpoint -ErrorAction Stop
   $settings = Get-Content -LiteralPath $config -Raw | ConvertFrom-Json -AsHashtable
   $settings['rotate_identity'] = @{ kind = 'signing'; from_key = '<current signing key id>' }
   $settings | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $config -Encoding utf8NoBOM
   Start-Service -Name DeviceAuditEndpoint -ErrorAction Stop
   ```

   Keep the file's ACL (`Set-Content` preserves it; check with `Get-Acl`). The
   service rotates before it samples, logs `identity rotated`, then continues
   under the new key. The request names the key to replace, so once it is applied
   it does nothing on later starts. Remove `rotate_identity` afterwards.
4. Confirm: the log shows `identity rotated`, the console shows the new key,
   the next evidence is accepted at a higher sequence, and for a network
   rotation `relay-admission.json` on the controller holds the new network key
   and not the old one within a minute. Repeat with `kind = 'network'` and the
   new network public key if both are due.

If the service stops with `rotation outcome is unknown ... run the same command
again`, the relay or controller did not answer. The service manager restarts it
and each start resumes `rotation.journal`; sampling waits until it finishes. A
`rotation denied` message is the controller's signed refusal and leaves the
identity unchanged. Never delete `rotation.journal` or edit `identity.keys`.

A state owner with a maintenance path that can open the identity (a test lab, or
Linux) can instead run `endpoint-agent --rotate-identity signing|network
--service-config <file>` with the service stopped; it takes the same checks and
prints the new public receipt. The [decision record](../validation/rotation-operator-313.md)
lists what is untested on Windows, including DPAPI key replacement and the
`service.json` request on a real service.

## PKG02 dry-run record

30 November 2026, Linux amd64, PowerShell 7.4.13, Go 1.27.4 for the
repository checks and Go 1.27.1 pinned by the package builder. Python 3.14.10
ran the builder and Python 3.13.14 with pinned test dependencies ran the
model checks.

| Local check | Result |
| --- | --- |
| Built the telemetry-only ZIPs with `packaging/windows/build.py` | Passed for prior `792361a21bd696db605577bc1168893ba501d012` and candidate `8724959f156dcda91b6eaf52461e79004a6f0326`. Two candidate builds produced identical ZIP and provenance bytes. |
| Ran `Read-Distribution` from `Distribution.ps1` on Linux with temporary ordinary directories and a disposable CMS signer | Both packages verified and extracted the Windows x64 executable and both service scripts. Wrong pin, wrong commit and modified ZIP were rejected. Candidate provenance declared state version 1. This check used no production signing key. |
| Parsed the four packaging scripts, both service lifecycle scripts, the spool checkpoint script and the PowerShell blocks above using the PowerShell AST parser | Passed syntax checks. |
| Ran focused Go race tests for local retention, refusal with a live spool lock or foreign files, ended-admission reinstall, planned/denied sensor profiles and null isolation | Passed against temporary state and fixture inputs. |
| Ran `make check cross-build` with the model test environment | Passed Go vet, race tests, 106 model tests, fake-controller scenarios and the formatting check. Windows amd64 and Darwin arm64 cross-builds passed. The Windows endpoint test binary also cross-compiled. |

A fresh physical Windows walkthrough was not performed. Windows installer ACLs,
SCM start and restart, DPAPI enrollment, LocalSystem sensor reads, real
controller receipt, upgrade and rollback, and offline keep, reinstall and
purge still need execution on the selected laptop. The local dry-run used
telemetry-only fixture-signed packages. See the
[TST09 evidence procedure](../validation/windows-lifecycle-141.md) for the
machine, package and per-case outcomes to record.
