# Endpoint release blockers, FIX06N #66

This record covers endpoint-owned evidence from [main at `53edf8b`](https://github.com/i-got-this-faa/device-audit/commit/53edf8b3472b746f5010a74c8c13bac0e035af26).
The [CAP01 capability matrix](../requirements.md#measured-release-capability-matrix-cap01-58)
is a historical snapshot at `f217354`. The selected target remains the HP
Victus 15-fb0xxx, Windows 11 Home Single Language 25H2 x64, build 26200.9711.
One device exists. It was unavailable for this work. Hosted package runs use
Windows Server 2025 x64 and an ephemeral signer, loopback enrollment and a
fixture model.

## Recorded failures

| Case | Original observation and affected version | Disposition |
| --- | --- | --- |
| TST09 clean install and rollback | The [PKG01](https://github.com/i-got-this-faa/device-audit/actions/runs/46169143759), [NET06](https://github.com/i-got-this-faa/device-audit/actions/runs/46357512449) and [TST09](https://github.com/i-got-this-faa/device-audit/actions/runs/46173192939) package runs built successfully. `TestWindowsReleaseCleanInstall` then found `C:\ProgramData\DeviceAudit` after the expired-bootstrap case. The later [PKG05 run](https://github.com/i-got-this-faa/device-audit/actions/runs/46378238831) reproduced it on Server 2025 build 26100.33828 with source `2783b2863ab25a41171dc7863d90315e63721eee`. | See the package regression record below. Physical signed-package lifecycle is open. |
| TST09 supported upgrade | The acceptance upgrade step was skipped in the historical matrix. After #294 split the hosted jobs, the [PKG05 run](https://github.com/i-got-this-faa/device-audit/actions/runs/46378238831) installed and verified signed telemetry from prior package `792361a21bd696db605577bc1168893ba501d012` on Server 2025 build 26100.33828. The fixture then failed with access denied and its cleanup called a retention flag absent from that prior binary. | See the package regression record below. Physical upgrade and retention are open. |
| SEC12 endpoint binaries | The [main audit](https://github.com/i-got-this-faa/device-audit/actions/runs/46378357645) scanned all release inputs. Endpoint builds linked 15 Go 1.27.1 standard-library advisories and one `github.com/klauspost/compress` v1.20.0 advisory. GO-2026-6604 matched Windows only. The other 15 matched Windows amd64, Linux amd64 and Darwin arm64. | Rebuild with Go 1.27.4 and compress v1.20.2. [SEC12](release-audit-143.md#results) records the scans and each affected pin is in [triage.json](../../tools/release-audit/triage.json). |
| INT03 and TST06 prediction | [INT03](prediction-diagnostic-gate-41.md#held-out-metrics) records `baseline_average_precision`, `brier_skill`, `observed_expected_low` and `calibration_slope_low` failures for `logistic-baseline.backblaze-2013.v1` (SHA-256 `e5cbc59e4bb6cebe348e7d3edfab1bbe998720ed27c3445f1409b7ecc7c3d3c8`), policy `ml05.v1`. The local evaluator returned 1 with those same four failures on the committed report. | Open. The HDD model remains ineligible for promotion. Telemetry v2 supplies no scheduled SMART input for `hdd-smart-7d.v1`. The Victus NVMe diagnostic probe is on demand and measures different inputs. [TST06](target-qualification-61.md) also records missing installed-candidate and physical inference evidence. |
| Sampling and service first-start memory | [TEL08 sampling run 1](sampling-94.md#hp-victus-runs-17-november-2026) exceeded the 64 MiB ceiling at 85,123,072 B. The [TEL02 service record](windows-service-26.md) records a separate roughly 86 MB transient. Both are from the HP Victus, build family 26200, before this candidate. | Open. The transient is unattributed. The other successful runs cannot establish its cause or qualify the next build. |

[SEC05-F1 and SEC05-I1](security-boundaries-62.md#findings) retain their prior
dispositions. The deployed release-candidate boundary rerun remains open.

## Qualification still required

| Gate | Evidence still needed |
| --- | --- |
| [INT02](integration-gate-31.md#open-gates) and [NET06](identity-rotation-130.md) | Two physical endpoints, Windows direct and forced-DERP delivery to a deployed controller, installed LocalService delivery, WAN/NAT, real partition and rejoin, Windows DPAPI and power loss. The existing Linux and injected-peer runs provide lab and fixture evidence. |
| [INT03](prediction-diagnostic-gate-41.md) and [TST06](target-qualification-61.md) | A passing held-out candidate, supported sensor inputs, signed install, physical resource report and signed diagnostics through the deployed system. |
| [TST09](windows-lifecycle-141.md) and [PKG04](service-uninstall-137.md) | Native target clean install, supported upgrade and recovery, SCM uninstall, retained signed reinstall and purge/re-enroll, with release signer and provenance. |
| [TST05](endpoint-soak-59.md), [TST07](../validation.md#installed-endpoint-pressure-tst07-139) and [TST08](spool-recovery-140.md) | Physical Windows soak, RSS transient investigation, the combined missing-sensor, low-battery and CPU/RAM pressure run, and native full-spool crash/recovery and physical power loss. |
| [TST10](training-rollout-142.md) and [INT04](two-endpoint-learning-audit-51.md#open-evidence) | Installed Victus resource and training trials, plus a two-physical-endpoint round with signed updates, dropout, aggregation, promotion and rollback evidence. |
| [INT05](product-failure-gate-60.md) | Two real devices driven through the console, deployed Windows failure paths and resolution of conditional release scope. The fixture results stand. The release-chain run remains a separate gate outside endpoint ownership. |
| [SEC05](security-boundaries-62.md#open-evidence) | Deployed candidate rerun of the authorization and evidence-integrity checks. |

## Rebaseline

The three-developer-day contingency cannot cover the outstanding work while the
required hardware and deployed mesh are unavailable. Keep the acceptance gates
open and reschedule their evidence runs against exact signed candidate digests.
The endpoint lane needs access to the Victus and a second qualifying machine
before it can schedule the joint INT02, INT04 and INT05 trials. Reserve a clean
and restorable Windows image for lifecycle, soak, pressure and deployed security
checks, and retain the failing artifacts or redacted results.

The prediction track needs an agreed storage cohort and supported features
before training a new candidate. Coordinate any contract and fixture changes in
a separate PR before dependent code. Predeclare input, fit and calibration
choices, use training-only calibration and reserve the held-out evaluation for a
new model version. Keep the existing report and ML05 thresholds. Book the
installed resource run when a candidate is eligible. Until these dependencies
are available, the full endpoint release has no requalified date.
