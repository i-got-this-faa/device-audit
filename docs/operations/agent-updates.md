# Agent updates

Linux and packaged Windows x64 agents update themselves to the version that comes with your controller.
Upgrade the controller, and the devices follow. Open **Devices > Agent
updates** as an administrator to see and control this.

## Choose who approves

- **Install automatically** (the default) approves each version when you
  upgrade the controller to it.
- **Wait for my approval** holds each new version until you select
  **Approve**. An approval is for one version only. **Withdraw approval** stops
  devices that have not begun to install.

## Choose when updates can start

The default allows updates at any time. Under **Maintenance window**, enter
a daily start and end in UTC. A window from 22:00 to 02:00 crosses midnight.
The end time is exclusive. Choose **Clear window** to allow any time again.
Changing the window preserves approval and any failure pause.

Allow time for a device to check in and download the release. The controller
checks the window again before installation. A download that finishes too
late waits for the next window. Installations already underway can finish.

## What a device does

1. The agent asks the controller every 10 minutes.
2. One device in ten, and at least one, gets the update at a time.
3. The agent downloads the new version and checks its signature. A slow or
   interrupted download continues where it stopped.
4. On Linux a root command verifies the release again and restarts the service.
   On Windows the package updater checks the certificate pin, signed provenance
   and package digest before it starts a trial under the service manager.
5. On Linux, if the new agent does not start, or stops within 20 seconds, the command
   puts the old agent back. The same happens after a power cut if the new agent
   does not work.
6. The update counts as done when the controller accepts a report from the new
   version.

A device keeps its place for one hour. Revoking or retiring the device frees
its place immediately. An install permit already issued remains valid for up
to 60 seconds. A device that began to install and has
not reported with the new version after an hour counts as failed.

## When an update pauses

If two devices have trouble with a version, no other device gets it. The
console shows an alert. Under **Devices with an older agent**, choose **Failed**
in **Update status** to see the affected devices and reasons across the entire
deployment. Use the page controls to see more results. The summary cards
always count the whole fleet. Filtering the list does not limit which devices
retry.

For a failed Linux device, check the service logs.

```sh
journalctl -u device-audit-update.service -u device-audit-endpoint.service
```

Then select **Try again on all devices**, or upgrade the controller to a
version that fixes the problem.

## Which devices update themselves

| Installation | Updates |
| --- | --- |
| Linux, installed with the onboarding script of v1.3.0 or later | Automatic |
| Linux, installed with an earlier version | Run the install command from **Onboarding** once. The device keeps its identity. |
| Linux, agent installed another way, such as a Nix profile | Update it the same way as you installed it |
| Windows x64, standard signed package with an update key and PowerShell 7 in Program Files | Automatic after a one-time upgrade to an OTA-capable package |
| Other Windows installations | Use the Windows package upgrade procedure |
| macOS | Run the install command again |

The page shows these devices as **By hand**.

### Recover a Windows upgrade

If a background update fails, the console shows a short reason. The full error
is in `C:\ProgramData\DeviceAudit\Endpoint\update\error.log` on the computer.
Only administrators can read it.

The updater preserves the service identity and queue. If the candidate fails
the readiness check, the installer restores the prior service.

If the computer stops during an automatic update, a startup task restores the
prior service at the next boot. The console then shows the update as
interrupted. The task, `DeviceAuditUpdateRecovery`, exists only during an update.

If the computer stops while you upgrade by hand, or the startup task fails,
rerun Setup or run `Update-DeviceAudit.ps1 -Recover` from an elevated
PowerShell 7 session. Keep `upgrade-pending.json` in place until recovery
succeeds. Windows OTA still needs native SCM qualification.

## What protects the devices

- A release key signs the list of agents of each release. Its private half
  exists only for the release workflow. Agents carry the public half, so a
  controller cannot make them run anything else, even if someone takes it over.
- An agent never installs a version that is not newer than its own.
- The Linux agent has no root rights. It can only ask for an installation. The root
  command has no network access. It checks both the release signature and
  a 60-second installation permit signed by the controller for this device,
  attempt and version. Withdrawal stops new permits. An issued permit can
  still be used until it expires.
- Linux pins the enrollment identity and controller acknowledgement key in
  the root-owned update directory during installation. If either changes,
  an administrator must verify the new enrollment and reinstall the updater.
- Nothing but the Device Audit agent can be installed this way.

A controller image that you build from source has no signed release, so its
agents do not update themselves. The page says so.

## Production signing is disabled

Keep the GitHub variable `OTA_WINDOWS_QUALIFIED` unset until the Windows
x64 service has passed native installation, upgrade, rollback, interrupted
upgrade recovery and signed delivery with its original identity and queue.
Record the evidence before setting the variable to `true`. A secret alone
cannot enable signing. The tagged code must also trust the public key.

## Replace the release key

1. Add the new public key next to the old one in
   `internal/releasekeys/releasekeys.go` and publish a release that is signed
   with the old key.
2. When every device runs that release, change the `RELEASE_SIGNING_KEY` secret
   and sign with the new key.
3. Remove the old public key in a later release.

A device that missed step 1 refuses the new releases. Run the install command
on it once. If the private key is stolen, do the steps at once.
