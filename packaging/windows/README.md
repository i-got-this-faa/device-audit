# Windows endpoint package

Installs are allowed on x64 Windows 10 1809 (build 17763) and later, and on
x64 Windows 11. The qualified and tested target is still the Windows 11 25H2
HP Victus configuration. Other builds are allowed but unqualified. Hosted
Windows Server 2025 runs the clean-install test. The
[release platform matrix](../../docs/roadmap/release-scope.md#endpoint-platform-matrix)
governs support claims. An operator runs the installer once from an elevated,
native x64 PowerShell 7.4+ session. The service and its inference worker run
from the same native Go executable. Collection needs no Go, Python, model
server or third-party driver installation on the endpoint.

Follow the [Windows endpoint walkthrough](../../docs/operations/windows-endpoint.md)
for operator checks, minimum sensor access and the dry-run record.

## Build and sign

Use an exact reviewed Git commit, Python 3.12+ and a Go launcher that can run
the patch version pinned in that commit's `go.mod`. The builder exports the
tracked source directly from Git. The package is reproducible for the same
commit and the same optional model files. Run a second build to a new directory
and compare the ZIP and provenance JSON before signing.

```sh
python3 packaging/windows/build.py --revision <40-character-commit> --version <release-tag> --output dist
```

To bundle an approved model, pass `--model-dir <directory>` containing
`manifest.json`, `artifact.json`, `publisher.pem` and `evaluation.json`.
The CT10 manifest must be signed for the compiled inference runtime. The
evaluation must pass the endpoint policy for that exact artifact. The
installer checks the model publisher pin and the agent validates the model
before first start. Preserve the exact bytes of the four files for
reproduction. Omit `--model-dir` for telemetry-only collection. The current
repository baseline failed the evaluation gate and cannot be shipped as an
approved model.

The distribution owner signs the exact `provenance.json` bytes with a
dedicated release signing certificate. For example, on the signing host
with OpenSSL and the release key available to the publisher:

```sh
openssl cms -sign -binary -md sha256 -nosmimecap \
  -in dist/provenance.json -signer release.crt -inkey release.key \
  -outform DER -out dist/provenance.p7s
openssl x509 -in release.crt -outform DER | sha256sum
```

Distribute the ZIP, provenance JSON and detached CMS signature together.
Publish the expected full commit and SHA-256 of the DER release certificate
through a trusted operator channel outside the download. Run the installer or updater from a trusted checkout at the reviewed commit,
with `Distribution.ps1` alongside it. When rotating or
revoking a release signer, distribute the updated pin through that same
channel. The installer checks the pinned certificate and its current validity
period. The pin is the trust anchor for this CMS signature.

## Clean install

Obtain an unexpired one-use bootstrap JSON file from the deployment and its
trusted HTTPS enrollment origin. Create the file in an administrator-only NTFS
directory. The file ACL may grant access only to SYSTEM, Administrators and the
installing administrator; if another principal is present, the installer
refuses the file and prints an exact `icacls` command to restrict it. Supply a
CA PEM only when the controller requires an explicit CA. Keep the input
bootstrap file private and remove it once the outcome is known. The installer
provisions a private copy and the service deletes that copy after enrollment.

```powershell
./packaging/windows/Install-DeviceAudit.ps1 `
    -PackageDir C:\Downloads\device-audit-release `
    -SignerSHA256 $releaseCertificatePin -SourceCommit $reviewedCommit `
    -EnrollmentOrigin 'https://enrollment.example.org' `
    -BootstrapFile C:\Private\bootstrap.json
```

### Install with an installer config

An installer from the console's Onboarding page replaces the bootstrap file
and origin. Download `device-audit-enrollment.json` for Windows. Unlike
`-BootstrapFile`, the primary threat for `-EnrollmentConfig` is integrity
(preventing a low-privilege user from modifying the controller origins or CA):
the installer accepts broad read access (such as Users or Authenticated Users
read) on a file owned by SYSTEM, Administrators or the administrator running
Setup (for example, their own Downloads folder), or a file on removable media
without ACLs (FAT/exFAT, recorded in the completion note). On ACL-capable
volumes it refuses a file owned by any other account, because an owner can
rewrite the ACL at any time; download the config again while signed in as the
administrator who runs Setup. It also refuses any file where another principal
holds write, modify, full control, `WriteDAC` or `WriteOwner` access (for
example, shared write locations such as `C:\Temp`). In every accepted case, the
installer copies the file into its private staging directory immediately and
validates the copied bytes as `device-audit.enrollment-config.v1` (32 KiB
maximum). Delete the downloaded copy after Setup completes. Then run:

```powershell
./packaging/windows/Install-DeviceAudit.ps1 `
    -PackageDir C:\Downloads\device-audit-release `
    -SignerSHA256 $releaseCertificatePin -SourceCommit $reviewedCommit `
    -EnrollmentConfig C:\Private\device-audit-enrollment.json
```

The service probes the configured origins in order, exchanges the installer key
for a one-use token and enrolls. It deletes its private copy of the config
after admission. The same config enrolls each machine it runs on, up to the
installer's device limit. Add `-NameSuffix front-desk` to request a custom
ID for this machine or omit the option for automatic numbering.

### One-click setup program

`DeviceAuditSetup.iss` builds `DeviceAuditSetup.exe` with Inno Setup 6 on a
Windows build host. The EXE bundles the signed release ZIP, its provenance and
CMS signature, `Install-DeviceAudit.ps1`, `Reinstall-DeviceAudit.ps1` and
`Distribution.ps1`. It also embeds the release certificate pin and source
commit. The EXE holds no secret.

```powershell
iscc /DPackageDir=C:\release\dist /DSignerSHA256=$releaseCertificatePin `
     /DSourceCommit=$reviewedCommit /DAppVersion=1.2.3 packaging\windows\DeviceAuditSetup.iss
```

Sign the EXE with the publisher's Authenticode certificate. To install, put
`device-audit-enrollment.json` next to `DeviceAuditSetup.exe` and run it, pass
`/CONFIG="path"`, or browse to the JSON file in the setup wizard.

On **Name this device**, leave **Custom ID** blank to get the next number
for the installer prefix (for example, `lab-001`). Enter `front-desk` to
preview `lab-front-desk`. Use up to 31 letters, digits and inner hyphens;
Setup lowercases what you type. Review the name and config before installing.
If another device already has the name, Setup stops before spending an
installer use and asks you to click **Back** and choose another ID. Administrators
can rename the device later in the dashboard. Repair keeps its existing
identity and skips naming.

Silent installs also use automatic numbering by default. To supply an ID
per machine, run `DeviceAuditSetup.exe /VERYSILENT /CONFIG="C:\Private\device-audit-enrollment.json" /NAMESUFFIX=front-desk`.

Setup inspects `device-audit-enrollment*.json` next to the EXE through
`Distribution.ps1`. For one config or identical copies, Setup preselects
the newest file by `LastWriteTime`, including browser downloads such as
`device-audit-enrollment (1).json`. The Ready page shows its deployment,
prefix, expiry and path. When multiple
configs for different deployments or installers (or an unreadable/invalid
match) sit next to the EXE, interactive Setup displays each choice's
deployment, installer prefix and expiry and requires the administrator to pick
one (or browse to another file), and silent installs refuse with a fix naming
`/CONFIG="path"`. Setup skips a healthy running service,
installs x64 PowerShell 7.6 LTS from its pinned, hash-checked MSI when no
x64 PowerShell 7.4 or later is present (silent installs do this unprompted), surfaces the exact
installer error if enrollment fails, and appends one short reminder line after
success to delete the downloaded enrollment config copy (noting removable media
when read from a filesystem without ACLs). If the release check or enrollment fails,
setup stops with exit code 7 and does not report success. A per-download EXE is
not built: it would carry the installer key and void the signature. For a
package that bundles a model, also pass `/DModelPublisherSHA256=<64 hex>` to
`iscc`. To wire mesh telemetry delivery into the setup EXE, optionally pass
`/DMeshServerKey=<hex>`, `/DDERPRegionFile=<path>`, and
`/DControllerAckKeyFile=<path>` (plus `/DDiagnosticControllerKeyFile=<path>` if
using assigned diagnostics).

With a retained admission and no registered service, run the same Setup
again without a config. It verifies the release and runs
`Reinstall-DeviceAudit.ps1 -ConfirmReport` with the retained configuration.
It never submits a new enrollment credential during repair.

For a model package, add `-ModelPublisherSHA256` with the independently
trusted SHA-256 of the exact publisher PEM. For mesh delivery, supply
`-MeshServerKey` (controller X25519 public key), `-DERPRegionFile` (approved
self-hosted region JSON) and `-ControllerAckKeyFile` (controller Ed25519
acknowledgement public key PEM) together. For assigned diagnostics add
`-DiagnosticControllerKeyFile`. The service can also receive mesh settings during enrollment.
When delivery is configured by either route, Setup waits for a verified
controller acknowledgement covering the first signed sample from this
service start. If the device is enrolled and the report is queued but
confirmation times out, Setup shows **Report confirmation pending** and
exits with code 10. The running service keeps retrying with automatic startup
and recovery enabled. Check connectivity to the relay shown by Setup and
verify the device in the console. Code 10 also covers an unreadable Setup
report file. With delivery disabled, Setup confirms only local queuing.

The installer verifies the release signature, expected source and archive
digest before extracting or invoking package code. The service starts as
LocalSystem with a per-service SID and only `SeChangeNotifyPrivilege`.
The service can read the installed image and config and write its evidence
and identity state. It gets automatic startup and restart recovery after it
enrolls, removes the provisioned credential and queues the first report. The signed release provenance is retained under
`%ProgramFiles%\DeviceAudit`. The package release signer, model publisher,
mesh identity, application signing and chain commitments have separate
trust roles.

Setup also installs the task that shows signed-in users a question when an
administrator [asks for feedback](../../docs/operations/user-feedback.md). An
upgrade adds it to an older installation, and uninstall removes it. A failure
to install the task is a warning and leaves the service in place.

## Failed or interrupted install

Rollback disables and stops the service before checking for an admission
receipt. It removes the provisioned credential. The original private input
stays with the operator.

- If the device is enrolled, rollback removes the service with the keep
  policy. The identity, configuration, model, delivery files and queued
  evidence stay in place. Resolve any errors in
  `%ProgramData%\DeviceAudit\Endpoint\evidence\service.log`, then rerun
  `DeviceAuditSetup.exe`. Repair uses no additional installer slot.
- If no local admission was saved, rollback purges the new installation.
  A controller admission can still have committed before a local write
  failed. Reconcile any such admission with the controller operator before
  enrolling again.
- If a stopped or incomplete service remains, inspect the log and the
  Windows System event log. For an interrupted upgrade, run
  `Update-DeviceAudit.ps1 -Recover`. Otherwise use the trusted
  `Uninstall-EndpointService.ps1 -Retention keep` in an elevated session
  before rerunning Setup. Restore missing configuration or assets from a
  trusted backup. If admission ended (`evidence\admission-ended.json`),
  re-enrolling as a new device requires purging local keys, model and
  undelivered local evidence: run
  `& "C:\Program Files\DeviceAudit\Uninstall-EndpointService.ps1" -PurgeState`
  in elevated PowerShell 7, verify no other files remain and remove the
  leftover `C:\ProgramData\DeviceAudit` and `C:\Program Files\DeviceAudit`
  directories, then rerun Setup with a new enrollment config from Onboarding.
  After a confirmed purge, remove empty DeviceAudit installation directories
  under Program Files and ProgramData before a fresh install.

Remove any private `DeviceAudit-install-*` staging directory identified by
the installer after an interrupted attempt.

For a successful installation, choose keep or purge before removing it.
Keep is the default. Purge is explicit.

## Uninstall

Use an elevated x64 PowerShell 7.4+ session. Uninstall stops and removes
the service and its worker processes. It does not contact the controller,
so it completes while the endpoint is offline. Running it again is safe:
the second run finds no service and no worker.

After an upgrade, use the uninstall script from the reviewed candidate
checkout. Uninstall uses the registered release image to apply the retention
policy, then removes the endpoint executables from the original location and
release slots. Recover any pending upgrade before uninstalling.

```powershell
./tools/service/Uninstall-EndpointService.ps1
./tools/service/Uninstall-EndpointService.ps1 -PurgeState
```

`-Retention keep` (the default) leaves the device keys, the local model and
queued evidence under `%ProgramData%\DeviceAudit\Endpoint`. `-PurgeState`,
or `-Retention purge`, deletes those three classes and then removes that
directory when it contains only the endpoint's own entries. The model class
is `%ProgramFiles%\DeviceAudit\model`. A stop that is still pending after 30
seconds is followed by stopping the installed worker, and retention runs
only after that worker is gone. If `endpoint-agent.exe` is already gone,
purge still removes an empty state directory and refuses a nonempty one.
A directory that contains anything else is refused before a file is deleted.
Keep does not restore a directory that was already purged.

The record of the choice is `retention.json` next to `service.json` until a
purge removes the directory. It names the policy and the three classes. It
does not contain a device identifier, key, log line or evidence bytes.
Device signing keys and the mesh key live in the same private identity
file; purge removes that file. The model publisher file in the model
directory is the model pin, not a device key and not a chain key.

## Reinstall

Reinstall uses the same signed package check as a clean install. It does
not submit a bootstrap and it does not clear a server retirement.

```powershell
./packaging/windows/Reinstall-DeviceAudit.ps1 `
    -PackageDir C:\Downloads\device-audit-release `
    -SignerSHA256 $releaseCertificatePin -SourceCommit $reviewedCommit
```

A retained identity is registered again and started with the existing
`service.json`. A purged identity does not start a worker. Remove any empty
DeviceAudit directories and run a clean install with a new bootstrap. That
enrollment is a new device. It does not present the deleted key and it does
not restore the previous device's admission.

If evidence delivery was rejected with `revoked_key`, the endpoint has
recorded that the controller ended admission. Retirement uses that same
admission flag. Reinstall then refuses to start the service. Uninstall with
keep does not delete that marker. The controller record is unchanged.

## Upgrade a signed installation

Use an elevated x64 PowerShell 7.4+ session. The starting point is a
successfully enrolled PKG01 release installed at the standard Program Files
and ProgramData paths with Automatic startup. The first supported prior
package is main commit `792361a21bd696db605577bc1168893ba501d012`. Keep the
existing service registration and state. Obtain the new package, release
certificate pin and exact source commit through the same process as clean
install.

```powershell
./packaging/windows/Update-DeviceAudit.ps1 `
    -PackageDir C:\Downloads\device-audit-release `
    -SignerSHA256 $releaseCertificatePin -SourceCommit $reviewedCommit
```

Use `-ModelPublisherSHA256` if the candidate archive includes a model. The
updater verifies the bundle's publisher pin and keeps the model and publisher
already provisioned for the service. A telemetry-only candidate archive
can upgrade a model-bearing installation. Model activation continues through
[the endpoint's existing activation path](../../apps/endpoint-agent/README.md).

The signed provenance must declare `endpoint_state_version: 1`. Migration
records `1` in the administrator-owned `endpoint-state.version` beside
`service.json` when adopting the unmarked PKG01 layout. This migration is
additive. Both images use the original DPAPI identity, admission, sequence
reservation, spool, delivery settings, and model journal and slots. The trial
runs under the existing LocalService account and SID. It validates the live
counter against durable evidence, opens the signed spool and checks the
provisioned model and any active or last-working slots before reporting
readiness. Ephemeral controller outages can delay delivery after a successful
upgrade. Confirm catch-up by checking controller receipt and the endpoint's
backlog.

## Recover an interrupted upgrade

The updater records the prior image before changing the registration. A
failed trial attempts to restore the prior image and Automatic startup. If the
updater was terminated or automatic recovery could not finish, use the same
trusted checkout in an elevated shell:

```powershell
./packaging/windows/Update-DeviceAudit.ps1 -Recover
```

The prior service resumes on the live ProgramData files. It retains sequence
reservations and acknowledged or queued evidence from the trial. Retry the
upgrade after recovery completes. If recovery fails, keep
`%ProgramFiles%\DeviceAudit\upgrade-pending.json` and both image directories
intact and review the SCM errors and
`%ProgramData%\DeviceAudit\Endpoint\evidence\service.log`. Avoid restoring
old copies of identity or spool files, which could rewind reservations or
reintroduce retired evidence. A prior installation and its bundled model files
may still be referenced from `service.json`. Keep them in place. A forced stop
during package verification may leave an administrator-only
`DeviceAudit-install-*` staging directory. Remove that abandoned directory
after confirming no installer is using it.

## Qualify a release

Use the [TST09 procedure and coverage record](../../docs/validation/windows-lifecycle-141.md)
to exercise the signed packages and retention policies on the selected
physical target.

For a running or previously enrolled installation, use
[endpoint troubleshooting](../../docs/operations/endpoint-troubleshooting.md)
to diagnose sensor, spool, identity, model and relay failures.
