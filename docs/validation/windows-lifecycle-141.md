# Windows package lifecycle qualification, TST09 #141

The physical release gate is open. The
[release scope](../roadmap/release-scope.md#endpoint-platform-matrix) selects
one endpoint configuration. The
[CAP01 evidence](../requirements.md#measured-release-capability-matrix-cap01-58),
[INT05 product gate](product-failure-gate-60.md), and
[PKG04 retention record](service-uninstall-137.md) describe the evidence that
predates this run.

| Environment | Role | Clean install | Supported upgrade | Offline uninstall and reinstall |
| --- | --- | --- | --- | --- |
| HP Victus 15-fb0xxx, Ryzen 5 5600H, 16 GB, AMD iGPU and NVIDIA RTX 3050 Laptop GPU, Windows 11 Home Single Language 25H2 x64, 26200.9711 | Selected physical target | Untested | Untested | Untested |
| GitHub-hosted Windows Server 2025 x64 | Package fixture | Existing workflow runs the signed fixture. CAP01 records a failed clean install. | A separate hosted job now exercises upgrade, rollback, recovery and delivery. CAP01 records that the prior upgrade step was skipped. | The upgrade test now continues through repeat keep, retained reinstall, repeat purge and post-purge reinstall. Native result pending. |
| Linux amd64 | Local checks | Windows and Darwin binaries cross-built | Windows test binary cross-compiled | Go retention and reinstall-planning tests executed against temporary state. No SCM or DPAPI execution. |

Later cumulative builds need their own regression evidence. Other Windows
editions, architectures and hardware, including hosted Server 2025, and other
endpoint OSes are outside the V1 endpoint claim. A second physical endpoint
remains a separate open integration gate.

## Run the package fixture

Use a disposable Windows host or restorable clean image and an elevated native
x64 PowerShell 7.4+ session. The service, Program Files install and ProgramData
state must be absent. The test creates and removes its own installation and
uses a temporary loopback controller and relay. Do not run it against an
existing installation.

Follow the build and sign steps of the
[Windows package workflow](../../.github/workflows/windows-package.yml). Use
the exact tested checkout, the first supported prior commit
`792361a21bd696db605577bc1168893ba501d012`, and the ephemeral fixture signer
and model. The workflow lists the package paths and required
`DEVICE_AUDIT_INSTALLER_TEST_*` and `DEVICE_AUDIT_UPGRADE_TEST_*` inputs. Run:

```powershell
go test -count=1 -v -run '^TestWindowsReleaseCleanInstall$' ./apps/endpoint-agent
go test -count=1 -v -run '^TestWindowsReleaseUpgrade$' ./apps/endpoint-agent
```

Require both named tests and the `offline_retention_after_upgrade` subtest to
pass without skips. The clean-install test checks invalid signer, source,
archive, provenance, model pin and expired enrollment before verifying a
valid install and native Windows telemetry signatures. The upgrade test
preserves the original admission, model, reservation counter and queued
evidence, including through an interrupted upgrade and recovery. It verifies
delivery of the original queue with signed acknowledgements before shutting
down its fixture controller and testing offline retention. Save the machine
and package metadata logged by the tests with the results. A successful
fixture run, including one on the physical target, provides evidence for the
identified fixture packages and dependencies.

## Run the release packages on the selected physical target

Start from a clean, restorable Windows image. Use a test admission on the
intended release controller/mesh, a test deployment and dedicated credentials.
Use the reviewed scripts and independently obtained release signer pin and
commit. Follow the [package runbook](../../packaging/windows/README.md).
Verify and record reproducible archive digests for both packages. Keep
bootstrap files, keys, logs, raw spool data and machine identifiers out of the
shared report. Use the machine and package fields logged by the fixture as the
record template. Also record the UTC run date, controller and relay revisions,
which delivery mode was used, and pass, fail or untested for each case.

1. **Clean install.** Install the candidate directly on a clean image. Verify
   SCM is Automatic and running under LocalService with the per-service SID,
   the provisioned bootstrap is gone, installed provenance and signature
   match the reviewed package, and the controller verifies a sample signed
   by the admitted endpoint. Record the receipt verdict without publishing
   the envelope. Revert to a clean image before the upgrade case.
2. **Supported upgrade.** Install the signed prior package and verify it as in
   step 1. Block controller delivery and let the prior image queue evidence.
   Stop the service for a consistent checkpoint. Record the sequence
   reservation high-water mark and queued count. Use a private in-place
   comparison of the identity and admission, model files where present, and
   spool records across subsequent checkpoints. Do not export private files
   or change their ACLs just to compare them. Use
   [the spool checkpoint tooling](../validation.md#full-spool-restart-and-recovery-tst08-140)
   for the queue, and verify identity continuity with the controller admission
   and newly verified signatures. Upgrade and confirm SCM points at the
   candidate slot and Automatic startup is restored. Verify the candidate
   provenance, byte-for-byte retention of the original queue, and new
   evidence sequences above the prior reservation. Restore delivery and
   verify in-order acknowledgement of the original backlog and new samples.
   Repeat any other prior-to-candidate transitions named by the release.
3. **Keep and retained reinstall.** Block delivery again and ensure a
   nonempty queue. Use the candidate checkout's uninstall script, with the
   worker running. Confirm SCM query returns 1060, no managed endpoint worker
   or executable remains, and the keep record and prior keys, admission,
   queue and local model are retained. Repeat keep. Reinstall via the signed
   candidate, with no new bootstrap, and confirm the same signing admission
   and mesh binding, a higher sequence, and the unchanged preexisting queue.
4. **Purge and new install.** Purge while offline, repeat purge, and verify
   service and worker absence, no launchable image, removal of the state
   root and packaged model files where present. Signed reinstall must leave
   the service absent. Remove only the remaining test package files and
   empty parent directories as instructed by the runbook. Clean install with
   a fresh bootstrap and verify a different controller admission and signing
   key. For the retired case, use a separate test admission, observe the
   controller's `revoked_key` response and stopped collection before
   uninstalling with keep, then verify reinstall refuses to start and the
   controller admission remains retired. Record separately the offline
   retirement case where the worker first sees the rejection after reconnect.

A supported transition stays open until the package and machine versions
and the results above are recorded. Use the [recovery procedure](../../packaging/windows/README.md#recover-an-interrupted-upgrade)
for any pending transaction before retrying or uninstalling. A lab
interruption does not measure physical power loss or reboot behavior.

## Local execution

30 November 2026, Linux x86_64, kernel 7.3.6-1-cachyos-bore-lto, Go
1.27.4-X:nodwarf5, Python 3.14.10. No signed release package or selected
Windows device was available for the physical run.

- Seven focused Go race tests passed, covering repeat keep and purge, live
  worker and foreign-file refusal, rotation journal removal, the spool lock,
  slot-to-root model resolution, retired admission and unacknowledged delivery.
- `make check` passed with Python 3.13.14 and the pinned model test dependencies
  (106 model tests). The system Python run lacked the pinned RFC 3339 validator
  and failed four timestamp checks.
- `make cross-build` passed for Windows amd64 and Darwin arm64.
  `GOOS=windows GOARCH=amd64 go test -c ./apps/endpoint-agent` compiled the
  Windows test binary.
- PowerShell 7.4.13 parsed the four lifecycle scripts on Linux.
- No native Windows installer, SCM, DPAPI or signed release-package trial
  ran locally. No live controller retirement, new enrollment after purge,
  physical reboot or power-loss case ran.
