# Endpoint release candidate requalification, FIX06NR #147

30 November 2026, owner jR4dh3y (Node). Tested source
[`fba1631f8ac8b79ee6a35897ec794b10cadb5063`](https://github.com/i-got-this-faa/device-audit/commit/fba1631f8ac8b79ee6a35897ec794b10cadb5063),
the main commit that merged [FIX06N #308](https://github.com/i-got-this-faa/device-audit/pull/308)
and includes [PKG05 #303](https://github.com/i-got-this-faa/device-audit/pull/303).
The [FIX06N blocker record](endpoint-release-blockers-66.md) is the baseline
for this rerun. [CAP01](../requirements.md#measured-release-capability-matrix-cap01-58)
records earlier measurements at their original revisions.

**Endpoint release remains blocked.** The HP Victus 15-fb0xxx, Windows 11
Home Single Language 25H2 x64, baseline 26200.9711, was unavailable. A second
qualifying device does not exist. A release-signed package and a deployed
controller/relay were unavailable for an installed-target trial. Every
physical and deployed cell below is untested for this candidate.

## Blocker disposition

| Blocker from FIX06N | Candidate evidence | Disposition |
| --- | --- | --- |
| TST09 expired-bootstrap cleanup and clean install | The hosted [`TestWindowsReleaseCleanInstall`](https://github.com/i-got-this-faa/device-audit/actions/runs/46388086938/job/141746483799) passed on the candidate. | Hosted cleanup regression verified. Physical signed-package lifecycle blocked. |
| TST09 supported upgrade and rollback | The [hosted upgrade rerun](https://github.com/i-got-this-faa/device-audit/actions/runs/46388086938/job/141746483866) reproduced the prior [FIX06N failure](https://github.com/i-got-this-faa/device-audit/actions/runs/46386404377). SCM could not restart the old image after the failed trial and its uninstaller refused the partially migrated layout. | Hosted rollback is still failing. Physical upgrade and retention blocked. |
| SEC12 affected endpoint binary inputs | [Dependency audit](#dependency-audit) passed locally and on main. | Closed for the 16 recorded binary findings. Deployed security still requires its own run. |
| INT03/TST06 prediction | The [ML05 evaluator](#unchanged-ml05-evaluation) reproduced all four failures. V2 telemetry still lacks scheduled SMART inputs for `hdd-smart-7d.v1`. | Model promotion and target inference blocked. |
| TEL08/TEL02 first-start memory | The prior [85,123,072 B sampling peak](sampling-94.md#hp-victus-runs-17-november-2026) and [roughly 86 MB service transient](windows-service-26.md) remain unexplained. | Blocked against the existing 64 MiB ceiling. A fresh installed-target start with process and collector-child accounting is needed. |
| NET03 long-partition recovery from the PKG05 dry-run | The [Linux rerun](#linux-reruns) reached the same failed assertion in both direct and forced-DERP modes. | Full partition recovery remains open. |
| Deployed mesh and SEC05 | The [local suites](#linux-reruns) exercise fixture authorization, integrity, delivery and recovery. | Deployed reruns blocked. [SEC05-F1 and SEC05-I1](security-boundaries-62.md#findings) retain their recorded dispositions. |

## Unchanged ML05 evaluation

The evaluator rechecked the committed held-out report for
`logistic-baseline.backblaze-2013.v1` (artifact SHA-256
`e5cbc59e4bb6cebe348e7d3edfab1bbe998720ed27c3445f1409b7ecc7c3d3c8`),
using [`ml05.v1`](../../models/evaluation/ml05-policy.json). Report SHA-256
`e01cd5c2268d860cc5c1239879d26f510233314e5eecb6609267be8c178eb9c9`,
policy SHA-256
`d278cf47f02cbf321febd43bc905ac44609cabd014a6daafaceccaffa2627ec6`.
Exit 1 means the report failed the policy. The existing ten passing checks
and other bounds are listed in [INT03](prediction-diagnostic-gate-41.md#held-out-metrics).
This replay used the serialized metrics from the frozen held-out run.

| Failed check | Compared value | Required |
| --- | ---: | ---: |
| `baseline_average_precision` (lower bound) | −0.01530363 | > 0 |
| `brier_skill` (lower bound) | −92.17581309 | > 0 |
| `observed_expected_low` (point) | 0.00517221 | ≥ 0.67 |
| `calibration_slope_low` (point) | 0.63713852 | ≥ 0.70 |

Reproduce from the pinned source with the [evaluation command](../../models/evaluation/README.md#commands)
and the checked-in report. INT03 and INT04 also read that report. A new
eligible model and complete supported sensor inputs are prerequisites for
scoring on the installed target.

## Linux reruns

One Linux amd64 development host (kernel 7.3.6), Go 1.27.4-X:nodwarf5,
Python 3.13.14 with `models/test-requirements.txt`, and disposable PostgreSQL
18.7 with matching dump/restore tools. The console ran with Playwright Core
1.64.1 and Chrome 158.0.8127.88. Contract tests used Forge and Anvil 1.7.1
and Solidity 0.8.39. The controller, services, network namespaces and local
chain ran on this host with fixture devices and test credentials.

| Command or suite | Observed result and coverage |
| --- | --- |
| `make check`, `make model-check`, `make contract-check`, `make replay-check` | Exit 0. Vet, race tests, formatting, controller fake scenarios, 106 model tests, 377 golden vectors, 91 wire cases, 35 reader versions and fixture replay. The replay path's scaffold responses are expected rejections. |
| `make cross-build` and `GOOS=windows GOARCH=amd64 go test -c ./apps/endpoint-agent` | Exit 0. Built the Windows amd64 and Darwin arm64 agents and Windows test executable. Compilation evidence. |
| Windows package and service script parsing | PowerShell 7.6.10 parsed all 10 scripts under `packaging/windows` and `tools/service`. |
| [INT02](integration-gate-31.md#failure-path-evidence), `sh tools/integration-gate.sh` | Exit 0, 13 tests, zero skips. Fixture admission, signed delivery and replay, revocation, restart, spool ordering and direct/relay paths. The physical integration gate stays open. |
| [NET05](relay-fallback-88.md), `make tailcat-lab-check tailcat-lab-proof derp-lab-proof relay-fallback-proof` | Exit 0. Same-host direct UDP proof and DERP with outbound UDP blocked in a private network namespace. Scoped relay refused unadmitted peers and the controller refused a relay-only key. |
| [NET03](recovery-54.md#documented-limits), `make recovery-proof` | Failed (make exit 2). Both modes passed their relay and controller restart steps. After each 90 s partition the test expected `evidence not sent`. It observed `retained, retry in` with `self-hosted DERP relay unavailable`, reproducing the PKG05 direct failure and recording it for forced DERP too. Long-partition restoration and full backlog drain were unreached in both modes, so there is no result against the existing 90 s full-drain limit. |
| [TST08](spool-recovery-140.md) focused race suite and `make storage-crash-check` | Exit 0. All four spool tests passed. The fixture retained two records (2,150 B) through a 22.609 s partition, stored each once after loss of the post-commit response, and drained in 10.896 s after controller and relay readiness (existing ≤90 s test limit). Four signed sequence gaps matched one injected write loss and three overflows. The separate PostgreSQL crash test verified committed state after restart. |
| [TST06](target-qualification-61.md#executed-locally), [TST07](../validation.md#local-checks), [TST05](endpoint-soak-59.md#validation-ledger), [PKG05](../operations/endpoint-troubleshooting.md#dry-run-evidence-and-remaining-device-checks) and [NET06](identity-rotation-130.md) | Exit 0. Six focused inference/diagnostic, seven recovery and one sensor isolation test passed. Included signed sampling through injected worker and sensor failures, offline diagnostics and cancellation, key/sequence refusal, journal recovery, local retention and model rollback. All 15 service scorer tests passed on synthetic inputs. |
| [Collector budget](collector-budget-85.md), `make collector-budget` | Exit 0. Six synthetic sweeps per cadence. The 15 s and 60 s runs reported peak RSS of 7,720,960 B and 7,659,520 B, with maximum query times of 0.150 ms and 0.254 ms, respectively. These measure the Linux harness. |
| [INT03](prediction-diagnostic-gate-41.md), `sh tools/prediction-diagnostic-gate.sh --require-closed` | Exit 3, 22 tests passed including the console, zero skips. The stored evaluation fails ML05 and the physical resource report is absent. |
| [TST10](training-rollout-142.md), `sh tools/training-rollout-gate.sh` | Exit 0, 12 tests passed. Fixture staging, signed update validation, aggregation, held-out promotion refusal, download and activation recovery. |
| [INT04](two-endpoint-learning-audit-51.md), `sh tools/two-endpoint-learning-audit-gate.sh --require-closed` | Exit 3, 23 tests passed including console and local Anvil, zero skips. Held-out failure and absent two-endpoint and verified physical rollout evidence keep the gate open. |
| [INT05](product-failure-gate-60.md), `sh tools/product-failure-gate.sh --require-closed` | Exit 3, 46 tests passed including Chromium, backup/restore and local Anvil receipt verification, zero skips. The held-out model, conditional scope, two-device console and release-chain gates stay open. The gate skipped deployment smoke, attempted separately below. |
| [SEC05](security-boundaries-62.md), `make security-boundary-gate` (equivalent script invocation) | Exit 0, 32 Go tests passed with zero skips, plus Forge contract authorization tests. Included local Anvil writer checks and fixture route, replay, revocation, signature and tamper assertions. |
| [Compose deployment smoke](deployment-56.md), `sh tools/deploy-smoke.sh` | Exit 1. Missing required values stopped Compose as expected. The build could not start because the Docker daemon socket was unavailable. Images, container startup and deployment probes were untested. |

The gate scripts and named tests are linked above. To reproduce the local
suite, use a disposable database in `TEST_DATABASE_URL`, set `BROWSER_PATH`
to Chromium, and put the matching PostgreSQL client tools and Forge/Anvil on
`PATH`. Use the pinned compiler in `contracts/foundry.toml`. Run the service
scorers with `PYTHONPATH=models/src:models/tests python3 -m unittest discover -s tools/service`.

Main advanced to [`ebe086a369b67acfcbe9daa10016358d70d5a77a`](https://github.com/i-got-this-faa/device-audit/commit/ebe086a369b67acfcbe9daa10016358d70d5a77a)
with the server restore fix [#309](https://github.com/i-got-this-faa/device-audit/pull/309).
The branch fast-forwarded to that commit. With the same Linux setup,
`make check` (including 106 model tests) and `make cross-build` passed again.
INT05 again passed 46 tests with zero skips and returned 3. The package and
binary-audit evidence remains pinned to the original tested revision.

## Dependency audit

[SEC12](release-audit-143.md#results) passes for the scanned binary and
dependency inputs. The 14 audit script tests passed. The local scan exited 0
with Go 1.27.4,
`github.com/klauspost/compress` v1.20.2, govulncheck v1.10.0, gitleaks v8.28.0
and pip-audit 2.9.0. All 12 checks ran. The Go advisory database timestamp
was `2026-11-24T15:56:00Z`. All 16 [previous endpoint findings](release-audit-143.md#findings-from-the-first-full-run)
were absent in the rebuilt binaries, including the Windows-only finding.
There were zero untriaged or release-blocking findings and seven triaged
secret fixture matches. This closes the recorded SEC12 binary findings for
these inputs. Installer packaging, runtime reachability and the deployed
SEC05 boundary remain outside the binary scan.

## Hosted workflows

All runs below use the tested source commit at the top of this record.
Both package lifecycle jobs used Windows Server 2025 Datacenter x64,
build 26100.33828, and PowerShell 7.6.10.

| Workflow | Evidence |
| --- | --- |
| [Windows package build](https://github.com/i-got-this-faa/device-audit/actions/runs/46388086938/job/141743374425) | The Linux build job passed the two-build byte comparison and produced test packages with an ephemeral CMS signer and fixture model. The hosted lifecycle jobs use loopback enrollment. |
| [Windows clean install](https://github.com/i-got-this-faa/device-audit/actions/runs/46388086938/job/141746483799) | Passed. Invalid provenance and expired bootstrap left no SCM service or state. A valid install under LocalService produced one verified native signed telemetry envelope. |
| [Windows upgrade and rollback](https://github.com/i-got-this-faa/device-audit/actions/runs/46388086938/job/141746483866) | Failed. The prior install produced one verified native signed telemetry envelope. The fixture provisioned the mesh address and rejected the incompatible package while preserving the prior image and sequence mark. Automatic recovery from the deliberate failed startup could not restart the prior image. Cleanup then refused the partially migrated state directory. The logs give no service exit reason. The interruption, successful cutover, authenticated backlog delivery and offline retention cases were unreached. |
| [Check scaffold](https://github.com/i-got-this-faa/device-audit/actions/runs/46387846351/job/141744574708) | The native `windows-2025` job passed vet, race and model tests, the native fixture demo, probe failure tests, a synthetic collector budget and sensor availability checks under the hosted CI account. |
| [Windows service token budget](https://github.com/i-got-this-faa/device-audit/actions/runs/46388199832/job/141744437994) | The 30-sweep, 15 s/60 s hosted LocalService and denied-account measurement step started. It was still running at handoff and contributes no pass verdict. |
| [Release audit](https://github.com/i-got-this-faa/device-audit/actions/runs/46387845835) | Passed on main. The `release-audit-report` artifact confirms all 12 checks ran, with the same Go advisory database timestamp, seven fixture findings and all 16 prior binary findings absent. |

The hosted package archives matched their provenance SHA-256 values.

| Fixture package | Build toolchain | ZIP SHA-256 |
| --- | --- | --- |
| Candidate `fba1631f8ac8b79ee6a35897ec794b10cadb5063` | Go 1.27.4 | `e64282e858391f77f302ba401e7167804ca6c960569736b36a6341a29d01388f` |
| Prior supported source `792361a21bd696db605577bc1168893ba501d012` | Go 1.27.1 | `7c7a4e5429851b89894375c591da2e174f2872dd1550c078f6c6f82ffafb6b23` |

## Physical and deployed cells still blocked

Apply the existing runbooks and limits. There are no new physical measurements
to compare against these thresholds. Record the package and executable
SHA-256, publisher pin, OS build, controller and relay revisions, model and
evaluation digests where applicable, UTC window and reviewed outcome for
each trial.

| Cell | Required evidence on the candidate |
| --- | --- |
| [TST09](windows-lifecycle-141.md), [PKG02 #64](../operations/windows-endpoint.md#pkg02-dry-run-record), [PKG04](service-uninstall-137.md), [PKG05](../operations/endpoint-troubleshooting.md) | On the Victus, release-signed package verification, clean SCM install and signed native samples, expired-bootstrap cleanup, supported upgrade, incompatible-package refusal, rollback to the running prior image after failed startup, interrupted recovery, original spool/model/identity continuity and verified ordered delivery. Run offline keep and retained reinstall, purge and new admission, and retired-admission cases. |
| [TST05](endpoint-soak-59.md), [TEL02](windows-service-26.md), [TEL08](sampling-94.md), [CAP01](../requirements.md#measured-release-capability-matrix-cap01-58) | Native LocalService source and error collection, signed delivery, nullable readings with observed reasons, and first-start RSS attribution. The 72-hour soak requires eight 60 s sources, ≤2% CPU of one core, ≤64 MiB peak working set, ≤8 MiB memory growth, ≤75 s between accepted snapshots, a bounded queue ending empty, zero unexplained gaps and the documented inference, diagnostic and training coverage. |
| [TST07](../validation.md#installed-endpoint-pressure-tst07-139) | Observe actual missing and denied sensors, low battery, and concurrent CPU/RAM pressure with signed sampling, inference and training under their existing budgets. Compare against the AC baseline and observe in-flight aborts. |
| [TST08](spool-recovery-140.md) | Installed Windows spool at capacity through repeated restart, real NTFS exhaustion, reboot and physical power loss; verify signed sequence accounting and ordered, acknowledged recovery with measured direct and relayed recovery times. |
| [INT02](integration-gate-31.md#open-gates), [NET03](recovery-54.md) and [NET06](identity-rotation-130.md) | Two enrolled physical Windows endpoints, signed LocalService delivery over direct and forced DERP to a deployed controller, durable storage and console, real WAN/NAT partition and rejoin, rotation/revocation, DPAPI and power-loss recovery. |
| [INT03 / TST06 inference](target-qualification-61.md#run-on-the-selected-hardware) | Installed, eligible signed model with complete live inputs, ≥30 scored observations ≥1 h apart, artifact ≤16 MiB, RSS ≤64 MiB, CPU ≤250 ms/prediction, p95 ≤200 ms, max accepted latency ≤1 s, 2 s timeout, ≤1 s added sweep delay, and recovery after worker limit failures while signed sampling continues. |
| [INT03 / TST06 diagnostics](target-qualification-61.md#run-on-the-selected-hardware) | Both allowlisted probes under installed LocalService, within signed deadlines/output and native job limits, with signed terminal results, exact-byte retry after a lost acceptance response, offline cancellation and reboot recovery through the deployed console/controller. |
| [TST10](training-rollout-142.md) and [INT04](two-endpoint-learning-audit-51.md#open-evidence) | Installed native training on AC (battery ≥20% if present), one logical processor, below-normal priority, ≤256 MiB, ≤600 s or remaining round time, ≥24 h between attempts; capture refusals and interruptions. Use two physical admissions in one round with signed minimized updates, dropout/aggregation, real held-out promotion, approved transfer, activation and rollback. Exercise tamper, interrupted transfer, failed activation and rejected candidate. |
| [INT05](product-failure-gate-60.md) | Drive the deployed console and failure paths with two real endpoints and resolve applicable [conditional scope](../roadmap/release-scope.md#conditional-scope-decisions). Release-chain deployment remains a separate gate outside endpoint ownership. |
| [SEC05](security-boundaries-62.md#open-evidence) | Repeat deployed authorization and evidence-integrity checks against the installed candidate and deployed roles. Mesh admission, device evidence signatures and opaque chain commitments have separate trust boundaries. Keep raw logs and device identifiers off-chain. |
