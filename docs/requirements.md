# Requirements and source reconciliation

The supplied PDF is primary for its own text and printed references. Explicit
user instructions and retained handoff decisions govern implementation scope;
source descriptions do not silently override exclusions. The verified Windows
copy is `C:/Users/radhe/Downloads/patent.pdf`; the earlier Linux source path is
recorded with its matching digest in [`source/patent-map.md`](source/patent-map.md).

The source map now reconciles claims 1-10, metric terminology, broader
embodiments and retained exclusions for SRC05
[#72](https://github.com/i-got-this-faa/device-audit/issues/72). It identifies
planned work and gaps; it establishes neither implementation nor legal
coverage. SRC02 [#14](https://github.com/i-got-this-faa/device-audit/issues/14)
records the [V1 endpoint matrix](roadmap/release-scope.md): one Windows laptop
configuration selected for qualification, other endpoint platforms excluded from
V1 support claims, and explicit blocked asset/independent-observation dispositions.
CAP02 [#138](https://github.com/i-got-this-faa/device-audit/issues/138) retains
the later reconciliation and unresolved conditional-capability gates. Selection
does not qualify the target or remove any implementation/acceptance task.

## Requirement identifiers used by the roadmap

These identifiers already appear in the project's epic and task acceptance
criteria. They identify planned product requirements, not implemented or
patent-verified capabilities. A task reference supplies an implementation and
evidence owner; it does not mean that task is complete.

| Requirement | Planned boundary | Representative stable task keys and issues |
| --- | --- | --- |
| RQ-01 | Real, read-only device telemetry, structured error evidence and explicit missing measurements | TEL01 [#21](https://github.com/i-got-this-faa/device-audit/issues/21); TEL05 [#91](https://github.com/i-got-this-faa/device-audit/issues/91); TEL06 [#92](https://github.com/i-got-this-faa/device-audit/issues/92); TEL07 [#93](https://github.com/i-got-this-faa/device-audit/issues/93) |
| RQ-02 | Enrollment, signed evidence, replay rejection, authorization and durable evidence state | SEC01 [#18](https://github.com/i-got-this-faa/device-audit/issues/18); SEC03 [#24](https://github.com/i-got-this-faa/device-audit/issues/24); SEC08 [#89](https://github.com/i-got-this-faa/device-audit/issues/89); DB02 [#83](https://github.com/i-got-this-faa/device-audit/issues/83) |
| RQ-03 | Admitted Tailcat/WireGuard transport, persistent network identity and self-hosted DERP fallback | NET01 [#20](https://github.com/i-got-this-faa/device-audit/issues/20); NET02 [#25](https://github.com/i-got-this-faa/device-audit/issues/25); NET04 [#84](https://github.com/i-got-this-faa/device-audit/issues/84) |
| RQ-04 | Versioned preprocessing, bespoke model training, evaluated predictions and evidence-backed health | CT03 [#32](https://github.com/i-got-this-faa/device-audit/issues/32); ML02 [#33](https://github.com/i-got-this-faa/device-audit/issues/33); ML06 [#103](https://github.com/i-got-this-faa/device-audit/issues/103); ML10 [#106](https://github.com/i-got-this-faa/device-audit/issues/106) |
| RQ-05 | Authenticated, bounded, read-only scheduled and health-triggered diagnostics | DIA01 [#36](https://github.com/i-got-this-faa/device-audit/issues/36); DIA02 [#37](https://github.com/i-got-this-faa/device-audit/issues/37); DIA03 [#38](https://github.com/i-got-this-faa/device-audit/issues/38); DIA04 [#108](https://github.com/i-got-this-faa/device-audit/issues/108) |
| RQ-06 | Local training, validated compatible updates, central aggregation and evaluated model promotion | FED02 [#42](https://github.com/i-got-this-faa/device-audit/issues/42); FED03 [#43](https://github.com/i-got-this-faa/device-audit/issues/43); FED10 [#115](https://github.com/i-got-this-faa/device-audit/issues/115); FED06 [#70](https://github.com/i-got-this-faa/device-audit/issues/70) |
| RQ-07 | Signed off-chain audit evidence and finality-aware opaque chain commitments | AUD01 [#45](https://github.com/i-got-this-faa/device-audit/issues/45); AUD03 [#120](https://github.com/i-got-this-faa/device-audit/issues/120); CHAIN07 [#123](https://github.com/i-got-this-faa/device-audit/issues/123); CHAIN06 [#127](https://github.com/i-got-this-faa/device-audit/issues/127); WEB10 [#129](https://github.com/i-got-this-faa/device-audit/issues/129) |
| RQ-08 | Evidence-backed lifecycle recommendations, sustainability, longevity and fleet/component trends | LIF01 [#46](https://github.com/i-got-this-faa/device-audit/issues/46); LIF02 [#121](https://github.com/i-got-this-faa/device-audit/issues/121); LIF03 [#122](https://github.com/i-got-this-faa/device-audit/issues/122); FLEET01 [#71](https://github.com/i-got-this-faa/device-audit/issues/71); FLEET02 [#128](https://github.com/i-got-this-faa/device-audit/issues/128) |
| RQ-09 | Authorized device/fleet console, inspectable provenance and bounded report exports | WEB02 [#30](https://github.com/i-got-this-faa/device-audit/issues/30); WEB05 [#53](https://github.com/i-got-this-faa/device-audit/issues/53); WEB11 [#131](https://github.com/i-got-this-faa/device-audit/issues/131) |
| RQ-10 | Real-device integration, resource/failure tests, packaging, recovery and release evidence | INT02 [#31](https://github.com/i-got-this-faa/device-audit/issues/31); INT03 [#41](validation/prediction-diagnostic-gate-41.md) (open); INT04 [#51](validation/two-endpoint-learning-audit-51.md) (physical gate open); TST06 [#61](https://github.com/i-got-this-faa/device-audit/issues/61); CAP01 [#58](https://github.com/i-got-this-faa/device-audit/issues/58); REL01 [#68](https://github.com/i-got-this-faa/device-audit/issues/68) |
| RQ-11 | Source traceability, explicit scope/platform decisions and retained exclusions | SRC05 [#72](https://github.com/i-got-this-faa/device-audit/issues/72); SRC02 [#14](https://github.com/i-got-this-faa/device-audit/issues/14); CAP02 [#138](https://github.com/i-got-this-faa/device-audit/issues/138) |

The contracts epic spans multiple requirements. RQ-02 and RQ-07 describe
different evidence boundaries: transport admission, device signatures and
chain commitments remain separate. A verified commitment establishes integrity
of the committed evidence; it does not prove the endpoint's measurements true.

## Measured release capability matrix, CAP01 #58

Evidence snapshot for main at [`f217354`](https://github.com/i-got-this-faa/device-audit/commit/f21735404cec50b42897d6e990469454653f1429), 30 November 2026.
Owner @jR4dh3y. **No endpoint target or capability below is qualified for
production release.** The [release scope](roadmap/release-scope.md#evidence-and-release-gates)
requires service-token, packaging, resource/failure and release approval
evidence. The one selected physical endpoint is the HP Victus below.

The class applies to the observation named in the row. For mixed tests,
the evidence column identifies which parts were simulated. The last column
records the boundary of the result.

| Class | What ran |
| --- | --- |
| **Target hardware** | Real OS calls on the selected HP Victus. The row identifies the interactive standard-user or LocalService run. |
| **Hosted CI OS** | Native execution on a hosted OS, such as the Windows Server 2025 runner (build 26100). |
| **Local lab** | Running components on a development host, usually loopback or network namespaces. Includes offline evaluation of a pinned real dataset and local Anvil transactions where cited. |
| **Fixture** | A test of the named behavior using synthetic inputs, injected peers, stub probes or test-only signing and evaluation data. A real database or browser may still run. |
| **Contract** | Schemas, golden vectors or interfaces. |
| **Cross-build** | Compilation for a specified OS and architecture. |
| **Unsupported** | No release claim. The evidence column records the exclusion, missing implementation, failed gate or missing qualification. |

The JSON reports from the Victus carry `host.role =
development_or_ci_not_physical_target` because the process cannot attest its
machine; the dated validation records make the attribution. Reproduction
commands per class are in [validation.md](validation.md#reproducing-the-capability-matrix-cap01-58).

### Platform

| Capability | RQ | Class | Evidence (date, environment) | Not shown |
| --- | --- | --- | --- | --- |
| Windows 11 Home SL 25H2 x64 on HP Victus 15-fb0xxx | RQ-10, RQ-11 | Target hardware | [release-scope](roadmap/release-scope.md#endpoint-platform-matrix) (baseline 26200.9711); [14 Oct](validation/windows-2026-10-14.md), [19 Oct](validation/windows-2026-10-19.md); 17 Nov runs below report `10.0.26200` | Release qualification; regression evidence for later cumulative builds |
| Second physical Windows target | RQ-10 | Unsupported | [Release scope](roadmap/release-scope.md#endpoint-platform-matrix) records one available laptop | — |
| GitHub-hosted Windows VM | — | Hosted CI OS | [sensors-92](validation/sensors-92.md#hosted-windows-ci-run) run 44079287075, `windows-2025`, 10.0.26100 | Build 26200 target; physical hardware |
| Windows amd64 and macOS arm64 builds | — | Cross-build | [NET06 #288](https://github.com/i-got-this-faa/device-audit/pull/288) ran `make cross-build` on Linux | Any runtime on those builds |
| Linux, macOS, Android, iOS, ChromeOS, BSD and all other endpoint OSes; other Windows editions, versions, architectures and hardware | RQ-11 | Unsupported | Excluded in [release-scope](roadmap/release-scope.md#endpoint-platform-matrix) | — |

### Telemetry and error evidence

| Capability | RQ | Class | Evidence (date, environment) | Not shown |
| --- | --- | --- | --- | --- |
| CPU utilization | RQ-01 | Target hardware | [telemetry-91](validation/telemetry-91.md#hp-victus-run-17-november-2026), 17 Nov, Go 1.27.4; LocalService in [windows-service-26](validation/windows-service-26.md), 18 Nov | Observed counter reset (tests only); multi-processor-group hosts (null by design) |
| Memory in use | RQ-01 | Target hardware | [telemetry-91](validation/telemetry-91.md#hp-victus-run-17-november-2026), 17 Nov; LocalService in [windows-service-26](validation/windows-service-26.md) | — |
| Fixed-volume space used | RQ-01 | Target hardware | [telemetry-91](validation/telemetry-91.md#hp-victus-run-17-november-2026), 17 Nov (90.518 % vs `Get-Volume` 90.516 %) | Disk health, SMART or I/O; observed volume denial (tests only) |
| Disk health / SMART | RQ-01, RQ-04 | Target hardware | NVMe health log read on demand by the `storage_health.v1` probe, [probe-catalog-36](validation/probe-catalog-36.md), 18 Nov | Not a scheduled telemetry source; SATA/ATA SMART; [Backblaze mapping](../models/datasets/backblaze-2013/README.md) features |
| Network receive/send rate | RQ-01 | Target hardware | [telemetry-91](validation/telemetry-91.md#hp-victus-run-17-november-2026), 17 Nov; down interface reported `interface_down` | Not on the telemetry v2 wire; interface removal and counter reset (tests only) |
| Battery health/life, scheduled disk health and SMART counters, CPU core temperature, and general vendor sensor coverage | RQ-01, RQ-04 | Unsupported | [Source coverage](validation/telemetry-91.md) and [probe limits](validation/probe-catalog-36.md) | ACPI zone readings and an on-demand NVMe health log cover specific sources only |
| Network latency | RQ-01 | Unsupported | [TEL05](validation/telemetry-91.md) measures interface byte rates only. | — |
| Battery charge | RQ-01 | Target hardware | [telemetry-91](validation/telemetry-91.md#hp-victus-run-17-november-2026), 17 Nov (100 % charge); LocalService in [windows-service-26](validation/windows-service-26.md) | Low-battery behavior; battery health/life |
| ACPI thermal zone (PDH) | RQ-01 | Target hardware | [telemetry-91](validation/telemetry-91.md#hp-victus-run-17-november-2026), 17 Nov (65.85–67.85 °C). CIM returned `permission_denied` on [19 Oct](validation/windows-2026-10-19.md). LocalService in [windows-service-26](validation/windows-service-26.md) | Observed PDH denial (tests only) |
| GPU engine utilization (PDH) | RQ-01 | Target hardware | [telemetry-91](validation/telemetry-91.md#hp-victus-run-17-november-2026), 17 Nov, three adapters; LocalService in [windows-service-26](validation/windows-service-26.md) | — |
| NVIDIA utilization and temperature (`nvidia-smi`) | RQ-01 | Target hardware | [telemetry-91](validation/telemetry-91.md#hp-victus-run-17-november-2026), 17 Nov; LocalService in [windows-service-26](validation/windows-service-26.md) | Child-process cost in the budget |
| Missing-reason isolation per source | RQ-01 | Fixture | [sensors-92](validation/sensors-92.md#tests), [telemetry-91](validation/telemetry-91.md#tests); real APIs also run in `windows-check` | An observed sensor denial on the target |
| Endpoint telemetry v2 payload (`--collect-telemetry`) | RQ-01 | Target hardware | [telemetry-91](validation/telemetry-91.md#hp-victus-run-17-november-2026), 17 Nov | Delivery; network rates and providers on the wire |
| System/Application error records with persistent read positions (`--collect-errors`) | RQ-01 | Target hardware | [error-evidence-93](validation/error-evidence-93.md#hp-victus-run-17-november-2026), 17 Nov: IDs match `Get-WinEvent`, repeat poll returns none, Security log `permission_denied` observed | LocalService read of System/Application; observed rollover, clear or oversized message (tests only); delivery |
| Scheduled sampling with declared CPU/RSS budget (`--sample`) | RQ-01, RQ-10 | Target hardware | [sampling-94](validation/sampling-94.md#hp-victus-runs-17-november-2026), 17 Nov: four 10-minute runs, three within 2 % / 64 MiB, run 1 exceeded RSS (unattributed); hosted by the LocalService service in [windows-service-26](validation/windows-service-26.md), 18 Nov, where one first start also peaked at 86 MB | Root cause of the RSS peaks; child-process cost; error collection on the scheduler |
| PowerShell source access under LocalService and a denied account | RQ-01, RQ-10 | Hosted CI OS | [collector-budget-85](validation/collector-budget-85.md) run 43859814735, `windows-2025`, PowerShell probe and harness only | A denied account on the target |
| Collector cost harness and cadence candidates | RQ-10 | Fixture | [collector-budget-85](validation/collector-budget-85.md), 16 Nov, Linux and hosted Windows | `production_budget_approved` is always false |
| Signed sampling under injected sensor and inference failures, and training refusal or cancellation | RQ-10 | Fixture | [TST07 #139 ledger](validation.md#installed-endpoint-pressure-tst07-139) and [PR #289](https://github.com/i-got-this-faa/device-audit/pull/289). Focused endpoint tests, `make check` and `make model-check` passed. Signed samples retained usable CPU/memory readings, inference failures produced explicit unknown states, and training failures left no completed update. | Windows LocalService behavior under physical pressure |
| TST07 Windows endpoint and test binary builds | RQ-10 | Cross-build | [PR #289](https://github.com/i-got-this-faa/device-audit/pull/289) records a passing `make cross-build` and Windows endpoint test binary cross-compile. | Native Windows execution |
| TST07 pressure script and isolated load worker | RQ-10 | Local lab | [PR #289](https://github.com/i-got-this-faa/device-audit/pull/289) records a passing PowerShell parse and a bounded Linux smoke run of the isolated load worker. | Windows pressure script against the installed service |
| Physical Windows LocalService sensor, low-battery and workload-overlap trials, and scored inference | RQ-10 | Unsupported | [PR #289](https://github.com/i-got-this-faa/device-audit/pull/289) records no physical measurements. The [TST07 procedure](validation.md#run-on-a-physical-windows-endpoint) describes the pending trials. | Physical sensor denial and absence under load, low-battery refusal and abort, overlapping sampling/inference/training, and scored inference with an eligible signed model and complete SMART inputs |
| Loopback fixture telemetry demo (`--fixture`) | — | Fixture | `tools/demo.py` in `check` and `windows-check`; requires `--fixture` and prints `provenance=fixture` | Any device measurement |

### Contracts and diagnostics

| Capability | RQ | Class | Evidence (date, environment) | Not shown |
| --- | --- | --- | --- | --- |
| Telemetry, prediction, lifecycle, envelope, bootstrap, inventory, federated, diagnostic and audit wire contracts | RQ-01–RQ-09 | Contract | [validation.md](validation.md#shared-contract-conformance-ct05-80) and `make contract-check` | Live collectors, authorization, training, chain behavior |
| Read-only typed diagnostic assignments and results | RQ-05 | Contract | [diagnostics-v1](../packages/contracts/diagnostics-v1.md) | Scheduler, executor, cancellation, result storage |
| Typed read-only probe catalog (`storage_health.v1`, `system_errors.v1`, `--run-probe`) | RQ-05, RQ-01 | Target hardware | [probe-catalog-36](validation/probe-catalog-36.md), 18 Nov: NVMe health log and System/Application errors as the standard user | An observed OS denial (tests only); LocalService; non-NVMe health |
| Authenticated diagnostic assignment execution (`--run-assigned-probe`) | RQ-05 | Fixture | [diagnostic-execution-38](validation/diagnostic-execution-38.md) | Native assigned execution on target hardware |
| Managed dispatch, cancellation and durable diagnostic result recovery | RQ-05 | Fixture | [DIA05](validation/diagnostic-dispatch-109.md), [DIA06](validation/diagnostic-recovery-110.md) and [INT03](validation/prediction-diagnostic-gate-41.md#signed-diagnostics-and-browser-evidence), Linux amd64, Go 1.27.1 and PostgreSQL 16 in INT03. Real controller and mesh in recovery tests, with stub probes and injected boots. | Windows LocalService execution, real reboot and power loss |
| Forecast-triggered diagnostics on real devices | RQ-05 | Unsupported | [FED06](validation/forecast-diagnostics-70.md) exercises two fixture devices with synthetic SMART/probe inputs. [INT03](validation/prediction-diagnostic-gate-41.md) records the failed model and incomplete real features. | Live forecast to signed probe and result |
| Arbitrary shell, configuration changes or automatic remediation | RQ-05 | Unsupported | Excluded in [release scope](roadmap/release-scope.md#conditional-scope-decisions) | — |

### Models

| Capability | RQ | Class | Evidence (date, environment) | Not shown |
| --- | --- | --- | --- | --- |
| Backblaze 2013 dataset, labels and partitions | RQ-04 | Local lab | [verification](../models/datasets/backblaze-2013/verification.md); `dataset-reproduction` job | Laptop or NVMe representativeness; validation split has 4 events |
| Predeclared evaluation and resource thresholds | RQ-04 | Contract | [model-thresholds-86](validation/model-thresholds-86.md), 17 Nov | Any computed metric, trained model or measured cost |
| Frozen feature version `hdd-smart-7d.v1` | RQ-04 | Fixture | [features-32](validation/features-32.md), 18 Nov; Go/Python agree on 41 shared vectors | Real telemetry or archive runs; no SMART collector, so endpoint vectors are `incomplete` |
| Offline HDD logistic baseline and held-out evaluation | RQ-04 | Local lab | [ML02](validation/baseline-33.md) reproduced `e5cbc59e…d3c8` on Linux, Python 3.12.3, with pinned Backblaze 2013 disk histories. `hdd-smart-7d.v1` uses seven days of SMART history to forecast failure within 168 hours. [ML06 results](validation/prediction-diagnostic-gate-41.md#held-out-metrics) fail four ML05 gates. | Endpoint resource budget, general component or NVMe prediction |
| Controller inference, health rules and prediction history | RQ-04 | Fixture | [ML04](validation/controller-health-35.md) and [ML11](validation/prediction-history-107.md), PostgreSQL 17 for ML04. Complete SMART inputs are fixtures. The real failed evaluation is rejected. | Qualified model and known health from live telemetry |
| Supported endpoint inference, calibrated prediction and model-backed health | RQ-04 | Unsupported | [INT03](validation/prediction-diagnostic-gate-41.md) records the failed held-out model, incomplete SMART vector in telemetry v2 and missing physical 30-worker resource report. | Passing hardware inference and real telemetry to known health |
| Approved endpoint model download and staging | RQ-06 | Fixture | [FED04 #44 validation](validation/model-staging-44.md) | Deployment on the Windows target |
| Atomic endpoint model activation and rollback | RQ-06 | Fixture | [FED11 #116 validation](validation/model-activation-116.md) | Native Windows service activation and power-loss qualification |
| Federated training, update validation, aggregation and promotion checks | RQ-06 | Fixture | [INT04](validation/two-endpoint-learning-audit-51.md), Linux amd64, Go 1.27.3, PostgreSQL 17. Signed fixture endpoints and synthetic evaluations exercise compatible updates, reproducible aggregation and promotion refusal on failed improvement. [FED12](validation/federated-minimization-117.md) checks data minimization. | Privacy guarantees, real held-out improvement and physical rollout |
| Two-physical-endpoint learning and verified rollout | RQ-06, RQ-10 | Unsupported | [INT04 #51](validation/two-endpoint-learning-audit-51.md) is recorded by [PR #277](https://github.com/i-got-this-faa/device-audit/pull/277). The issue is closed and `--require-closed` still exits 3. | Two physical endpoints training and submitting signed updates, passing candidate, rollout and linked forecasts |

### Networking, identity and evidence

| Capability | RQ | Class | Evidence (date, environment) | Not shown |
| --- | --- | --- | --- | --- |
| Tailcat direct UDP | RQ-03 | Local lab | [2026-10-16](../networking/tailcat-lab/evidence/2026-10-16.md), same host; `tailcat-lab` job | Two machines, LAN/WAN/NAT, Windows |
| Self-hosted DERP with UDP blocked | RQ-03 | Local lab | [2026-10-21-derp](../networking/tailcat-lab/evidence/2026-10-21-derp.md), network namespace | Public deployment; Windows |
| Admitted mesh adapter | RQ-03, RQ-02 | Local lab | [mesh-adapters-25](validation/mesh-adapters-25.md), 16 Nov, Linux, PostgreSQL 16.15 | NAT/WAN; deployed DERP; the target; LocalService |
| Scoped relay and UDP-blocked fallback | RQ-03 | Local lab | [relay-fallback-88](validation/relay-fallback-88.md), 17 Nov; `relay-fallback` job | Public relay host, DNS, CA; NAT/WAN; the target |
| Single-host Compose deployment of controller, PostgreSQL and relay | RQ-03, RQ-10 | Local lab | [OPS01 #56](validation/deployment-56.md), [guide](operations/deployment.md), Linux, 29 Nov | Live chain and OIDC provider, another host, key rotation, bit-identical builds |
| Consistent backup and clean-host restore of the database, keys, config and state | RQ-02, RQ-10 | Local lab | [OPS03 #134](validation/backup-restore-134.md), [guide](operations/backup-restore.md), Linux, PostgreSQL 16; `database` job | The Compose backup profile in Docker, PostgreSQL 17 locally, a second physical host, production data volumes, recovery time and point objectives, passphrase escrow, backup rotation |
| Same-host direct and forced-DERP recovery with fixture telemetry | RQ-03 | Local lab | [NET03](validation/recovery-54.md), 22 Nov, one Linux host. `TestRelayRestartAndPartitionRecovery` drives real transport, a relay restart, controller crash and 90-second partition. | Live rotation over a tunnel, two endpoints, production network conditions |
| Deployed relay, NAT/WAN, two machines | RQ-03 | Unsupported | [networking/README](../networking/README.md) | — |
| Bootstrap enrollment over TLS | RQ-02 | Local lab | [enrollment README](../infra/enrollment/README.md), PostgreSQL 17 | Real IdP and proxy; rotation, rate limits |
| Endpoint identity storage, Windows DPAPI and DACL | RQ-02 | Target hardware | [endpoint-keys-23](validation/endpoint-keys-23.md), CI account; created and reused by the LocalService service under its per-service SID in [windows-service-26](validation/windows-service-26.md), 18 Nov | Power loss |
| Signed evidence and sequence across service restart and process kill | RQ-02 | Target hardware | 15 envelopes across stop, restart and kill under LocalService in [windows-service-26](validation/windows-service-26.md) | Power loss; spool |
| Controller verification before ingestion | RQ-02 | Local lab | [evidence-verification-24](validation/evidence-verification-24.md), 17 Nov, Linux, PostgreSQL 17.11 | Rejections over a real tunnel; durable audit table |
| Replay rejection and signed acknowledgements | RQ-02 | Local lab | [replay-acknowledgements-89](validation/replay-acknowledgements-89.md), Linux, PostgreSQL 17.11 | Acknowledgement-key rotation; Windows controller; deployed database |
| Device revocation authority and audit record | RQ-02 | Local lab | [device-revocation-90](validation/device-revocation-90.md), 18 Nov, Linux, PostgreSQL 17.11 | Real IdP; rejection over a real tunnel; relay admission export; Windows controller |
| Device retirement, removal and signing-key history | RQ-02 | Local lab | [device-retirement-133](validation/device-retirement-133.md), Linux, PostgreSQL 16 | Real IdP; a real tunnel; deleting raw telemetry samples. Rotation is recorded separately in [identity-rotation-130](validation/identity-rotation-130.md) |
| Durable signed spool and retry | RQ-02 | Local lab | [spool-drain-96](validation/spool-drain-96.md), Linux, PostgreSQL 18.7 | Installed LocalService delivery, NAT/WAN and power loss |
| Independent network and signing key rotation, history and revocation | RQ-02, RQ-03 | Fixture | [NET06 ledger](validation/identity-rotation-130.md), [PR #288](https://github.com/i-got-this-faa/device-audit/pull/288), Linux and PostgreSQL 16.15 on loopback. Injected peers exercise superseded/revoked-key denial across repository reopen and an exact retry after a dropped response. Historical evidence still verifies. Child-process exit tests cover the rotation journal and sequence reservation. | Real Tailcat rejoin or partition during rotation, Windows DPAPI, power loss, real IdP, relay admission export and reinstatement |

### Controller, storage and console

| Capability | RQ | Class | Evidence (date, environment) | Not shown |
| --- | --- | --- | --- | --- |
| PostgreSQL binding and migrations | RQ-02 | Local lab | [validation.md](validation.md#postgresql-binding-and-migrations-db01-19), PostgreSQL 17.11; `database` job | TLS, least-privilege roles, retention |
| Inventory revisions | RQ-08, RQ-09 | Local lab | [validation.md](validation.md#inventory-revisions-api03-97-27-october-2026) | Physical component identity |
| Administrator OIDC sessions | RQ-09 | Fixture | [validation.md](validation.md#administrative-authentication-sec06-82), fake TLS issuer; consistent route/loader access policy in [access-policy-55](validation/access-policy-55.md) | A real identity provider |
| Console shell and device views | RQ-09 | Fixture | [validation.md](validation.md#console-shell-web01-29-27-october-2026), [console-fixtures-99](validation/console-fixtures-99.md), Chromium 155; WEB05 #53 fleet hierarchy, component trends, batch recommendations & diagnostic history in [console-fleet-hierarchy-53](validation/console-fleet-hierarchy-53.md) | Production fleet reads; Edge/Firefox; exports |
| Bounded administrator report exports | RQ-09 | Fixture | [WEB11](validation/console-exports-131.md), Go HTTP tests with in-memory lifecycle data. | Browser download, real PostgreSQL controller and production data volumes |
| Independent controller fake | RQ-02 | Fixture | [validation.md](validation.md#independent-controller-fake-tst01-17) | — |

### Chain, lifecycle and service

| Capability | RQ | Class | Evidence (date, environment) | Not shown |
| --- | --- | --- | --- | --- |
| Base chain release policy and descriptor | RQ-07 | Contract | [chain-policy-47](validation/chain-policy-47.md), [release-policy](../contracts/release-policy.md) | Any RPC call, compiled contract, deployment or transaction |
| Audit manifests and opaque commitments | RQ-07 | Contract | [audit-v1](../packages/contracts/audit-v1.md) | Accounts, resolver, retention |
| Signed off-chain audit, evidence verification and retention | RQ-07 | Fixture | [AUD01](validation/audit-manifests-45.md), [AUD03](validation/audit-verification-120.md) and [SEC10](validation/audit-retention-132.md) exercise stored evidence and signatures with test data. | Production evidence retention and chain deployment |
| Opaque audit commitment registry | RQ-07 | Local lab | [CHAIN02 #48 local registry verification](../contracts/README.md#local-verification) | Base deployment, multisig custody, finality and receipt resolution |
| Application anchoring runtime | RQ-07 | Local lab | CHAIN03 #52 durable Anchorer submission on PostgreSQL 16 and local Anvil (Foundry v1.7.1, solc 0.8.39), 29 Nov ([validation](validation/chain-anchorer-52.md)); CHAIN05 #126 durable pending/finalized/reverted receipt tracking under the CHAIN01 finality rule, PostgreSQL and local Anvil, 29 Nov ([validation](validation/chain-receipts-126.md)); CHAIN06 #127 receipt verification against a recomputed commitment, PostgreSQL and local Anvil, 29 Nov ([validation](validation/chain-receipt-verification-127.md)) | Base deployment and live fees, signer service custody, a genuinely independent node, automatic rebroadcast or replacement after a revert, a real-chain browser run of the console verdict view (WEB10 #129 is mock-verdict browser evidence) |
| Browser receipt verification panel | RQ-07, RQ-09 | Fixture | [WEB10](validation/console-chain-verification-129.md) drives Chromium with mock verdicts and checks the unconfigured controller response. | Live-chain verification in a browser |
| Base Mainnet deployment and release receipt verification | RQ-07 | Unsupported | [CHAIN01](validation/chain-policy-47.md) selects Base Mainnet (8453). [CHAIN06](validation/chain-receipt-verification-127.md) used two clients of the same Anvil node. | Deployed registry, funded writer, production signer and fee evidence, independent nodes and release finality |
| Lifecycle recommendations, sustainability, longevity, fleet trends | RQ-08 | Fixture | [lifecycle v2](#provisional-lifecycle-wire-contract-ct08-78); LIF01 #46 deterministic per-device recommendations from stored evidence ([validation](validation/lifecycle-recommendations-46.md)); LIF02 #121 methodology-versioned carbon and e-waste assessment from operator factors ([validation](validation/sustainability-121.md)); LIF03 #122 remaining-life estimate from the stored hazard trend and diagnostic outcomes, bounded by the supported horizon ([validation](validation/longevity-122.md)); FLEET01 #71 cross-device component cohort aggregation ([validation](validation/component-cohorts-71.md)); FLEET02 #128 evidence-linked batch maintenance or replacement recommendations with provisional thresholds ([validation](validation/component-batch-recommendations-128.md)) | Calibrated economics, published factor data, calibrated remaining-life model and failure labels, fleet-calibrated batch thresholds |
| External asset integration; independent network observer | RQ-11 | Unsupported | Blocked in [release-scope](roadmap/release-scope.md#conditional-scope-decisions) | — |
| Endpoint Windows service host as LocalService (start, stop, restart, SCM recovery, refusals) | RQ-10, RQ-02 | Target hardware | [windows-service-26](validation/windows-service-26.md), 18 Nov, four runs; enrollment through the real controller handlers on PostgreSQL 18.1; SCM restart after a kill and after a non-crash exit | Delivery and spool (#27); reboot and power loss; a real collector failure in the service (tests only) |
| Signed Windows package clean-install smoke | RQ-10 | Hosted CI OS | [PKG01 run](https://github.com/i-got-this-faa/device-audit/actions/runs/46169143759) and [NET06 run](https://github.com/i-got-this-faa/device-audit/actions/runs/46357512449) built the package but failed the native clean-install step on `windows-2025`. [PKG01 test design](validation/windows-package-57.md) uses ephemeral certificates, synthetic evaluation and a TLS enrollment fixture. | Passing hosted or physical clean install with the release package |
| State-preserving Windows upgrade and rollback | RQ-10 | Cross-build | [PKG03 PR #255](https://github.com/i-got-this-faa/device-audit/pull/255) records reproducible unsigned builds, Windows test-binary cross-build and PowerShell parsing. The [hosted run](https://github.com/i-got-this-faa/device-audit/actions/runs/46173192939) skipped the upgrade step after clean install failed. | Hosted upgrade pass; physical upgrade, interruption and reboot/power-loss qualification |
| Keep/purge and reinstall planning | RQ-10 | Fixture | [PKG04 ledger](validation/service-uninstall-137.md) and [PR #287](https://github.com/i-got-this-faa/device-audit/pull/287) cite Go retention tests covering repeats, offline policy, live-lock refusal and an ended-admission marker. | SCM stop/delete and process termination, signed-package reinstall and offline reinstall of a server-retired device before any rejection has been received |
| Full installed Windows endpoint release lifecycle | RQ-10 | Unsupported | [PKG01](validation/windows-package-57.md), [PKG03](https://github.com/i-got-this-faa/device-audit/pull/255), [PKG04](validation/service-uninstall-137.md) and [REL01 #68](https://github.com/i-got-this-faa/device-audit/issues/68) | Physical signed-package install, upgrade, uninstall and reinstall with a live controller and deployed mesh |

Network keys govern transport admission. Device signing keys authenticate
evidence and keep historical signatures verifiable. Chain anchoring writes
opaque, blinded commitments. Raw logs and device identifiers stay off-chain.
The audit checks establish integrity of the cited bytes. Endpoint truthfulness,
patent conformance and privacy guarantees remain outside the evidence.

## Capability and acceptance boundaries

The [source map](source/patent-map.md#claim-to-requirement-map-src05--72)
contains the exact printed references and stable task owners for each row.
Source claim numbers below identify text, not a completion or coverage claim.

| Planned capability / requirement | Printed claim(s) | Current evidence and acceptance still needed |
| --- | --- | --- |
| Real telemetry and structured errors / RQ-01 | 1, 8 | Windows collectors (TEL05 #91–TEL08 #94) were measured on the target as the interactive user; see the [matrix](#telemetry-and-error-evidence). The [LocalService run](validation/windows-service-26.md) verified locally signed samples. Installed delivery over deployed mesh remains open. Disk space, battery charge and interface throughput are distinct from disk health, battery life and network latency. Unavailable sensors remain missing with reasons. |
| Preprocessing, faults, predictions and health / RQ-04 | 1, 2, 8, 9 | Versioned wire contracts and model interfaces exist. ML09 #105 runs the endpoint's CT03 preprocessing over persisted evidence ([validation](validation/controller-features-105.md)), but telemetry v2 holds no SMART counter, so every controller vector is `incomplete`. ML10 #106 compares fault type, count and recurrence over a seven-day current and 21-day baseline window ([validation](validation/fault-history-106.md)); persisted log references carry no fault type, so every stored report is `unclassified`. ML04 #35 evaluates active controller models against pinned `ml05.v1` gates and assigns `health-rules.v1` health over one PostgreSQL snapshot ([validation](validation/controller-health-35.md)), failing closed to `unknown` (`insufficient_evidence` or `model_unavailable`) without inventing risk. ML11 #107 persists prediction and health assessments with model, CT03 feature, horizon, `device_evidence`, and ML10 baseline references in `device_predictions` and serves bounded viewer/admin queries (`GET /console/api/devices/{id}/predictions`, `/predictions/latest`, [validation](validation/prediction-history-107.md)). The [ML06 held-out evaluation](../models/evaluation/README.md#ml06-held-out-result) failed the ML05 baseline precision and calibration gates, so production model health remains unknown; the web console prediction view (`#39`) remains open. Health thresholds and warning/degraded terminology remain explicit versioned choices. |
| Health-specific local analysis / RQ-05 | 1, 8 | Typed probe runner/catalog boundaries (`packages/workflows`) enforce budgets and CT06 allowlisted arguments (`DIA01 #36`, `DIA04 #108`). `DIA05 #109` adds controller Ed25519 assignment signing, authorized admin create/cancel and viewer query routes, mesh polling/lease and result ingestion (`POST /v1/diagnostics/poll`, `/v1/diagnostics/results`), and immutable PostgreSQL terminal transitions (`012_diagnostic_assignments.sql`, [validation](validation/diagnostic-dispatch-109.md)), blocking duplicate delivery, execution starts after lease expiry, and revocation races without changing the active model. DIA06 #110 adds service-managed offline result delivery, cancellation on reconnect and interrupted-job recovery ([validation](validation/diagnostic-recovery-110.md)). `FED13 #118` adds evaluated forecast provenance and freshness for workflow consumers ([validation](validation/forecast-provenance-118.md)); `FED06 #70` launches bounded storage diagnostics from degraded, fresh, evaluated forecasts with deduplication and a forecast-to-job-to-result trace ([validation](validation/forecast-diagnostics-70.md)). WEB08 #111 lets console administrators request an allowlisted probe with fixed bounds, cancel it and follow its durable status and device-signed result from `/console/devices/{id}/diagnostics` ([validation](validation/console-diagnostics-111.md)). No shell or remediation executor is selected. |
| Local learning and central aggregation / RQ-06 | 1, 4, 8 | Training interfaces and weighted averaging do not demonstrate federation. FED07 #112 stores signed artifacts with approved-only activation ([validation](validation/model-registry-112.md)); approval did not check an evaluation until FED10 #115, which makes a promotion from a stored held-out evaluation the only way to approve and activate a model ([validation](validation/model-promotion-115.md)). FED01 #40 records rounds against a registered base with an enrolled-participant snapshot, a deadline and recorded transitions ([validation](validation/federated-rounds-40.md)). FED09 #114 validates signed `FederatedUpdateV1` submissions over mesh peer authentication (`POST /v1/federated/updates`) and `Coordinator.AcceptUpdate`, rejecting wrong-base, duplicate/conflicting, late/expired, revoked, oversized, invalid-signature, replay, and nonfinite updates while atomically advancing `device_enrollments.last_sequence` ([validation](validation/federated-updates-114.md)). FED03 #43 aggregates persisted updates into reproducible unapproved candidates under `sample-count-weighted.v1` (`federated_aggregations`, [validation](validation/federated-aggregation-43.md)) without changing the active model. FED10 #115 evaluates a candidate against the frozen ML05 gates and the active model and records one promotion or rejection (`013_model_promotion.sql`); a failed, blocked or regressing candidate leaves the active model unchanged. FED02 #42 local fitting (`--train-federated-update`) is staged on the endpoint; FED12 #117 checks staged update submissions and federated HTTP logs with fixtures ([validation](validation/federated-minimization-117.md)). WEB04 #49 shows each stored round stage separately in the console ([validation](validation/console-federated-49.md)). Full two-endpoint training/mesh upload and held-out reports computed from federated candidates remain open. |
| Forecast-driven diagnostic workflows / RQ-05/RQ-06 | 1, 8 | FED13 #118/FED06 #70 connect evaluated fresh forecast data to bounded local diagnostics with deduplication, stale-data handling and traceable results ([validation](validation/forecast-diagnostics-70.md)); the endpoint mesh and hardware path remain unverified for this issue. A timer or unrelated local job is insufficient. |
| Device audit reports and lifecycle recommendations / RQ-07/RQ-08 | 1, 5, 8 | AUD02 #45 signs canonical manifests over the stored evidence ([validation](validation/audit-manifests-45.md)) and AUD03 #120 verifies them independently with distinct edited, missing, expired and wrong-version results ([validation](validation/audit-verification-120.md)); LIF01 #46 grounds per-device recommendations in stored evidence and validated cost/age inputs ([validation](validation/lifecycle-recommendations-46.md)); WEB09 #125 inspects audit manifests live and persists validated lifecycle inputs per device without coercing null outputs to zero ([validation](validation/console-audit-lifecycle-125.md)). Claim 5 allows at least one repair instruction, upgrade recommendation or replacement suggestion. OPS04 #135 reports live readiness, bounded metrics and alerts for database, relay, chain, ingestion, rounds and anchors ([validation](validation/ops-health-135.md)); SEC10 #132 purges raw audit evidence at the end of its retention behind immutable tombstones, keeps manifests and reports purged references as expired, never verified ([validation](validation/audit-retention-132.md)); WEB10 #129 displays the verifier's receipt verdict on each manifest page with distinct pending, finalized, reverted, mismatch and missing/expired states ([validation](validation/console-chain-verification-129.md)). Written advice does not authorize executing repairs or configuration changes. |
| Carbon/e-waste estimates, sustainability score and longevity / RQ-08 | 1, 3, 6, 8, 10 | Nullable types do not establish measured estimates. LIF02 #121 defines `device-sustainability.v1` ([methodology](../packages/contracts/sustainability-v1.md)): factor kinds and units, the replacement baseline, a 0–100 carbon score and conservative interval bounds. No published factor set is recorded, so no real estimate exists. LIF03 #122 defines `device-longevity.v1` ([methodology](../packages/contracts/longevity-v1.md)): remaining life in hours and months from the stored prediction hazard trend, with nominal (uncalibrated) 0.8 bounds, only a lower bound past the supported horizon and never a failure date. The source supplies no calibrated formula. |
| Cross-device component trends and batch recommendations / RQ-08 | 7 | API03 #97 stores versioned administrator inventory assertions tied to enrolled devices, preserving unknown identities. FLEET01 #71 aggregates deduplicated component failure cohorts across durable `(component_type, component_model)` and group/segment metadata over explicit windows ([validation](validation/component-cohorts-71.md)). FLEET02 #128 provides evidence-linked, read-only operator-reviewed batch recommendations with provisional recurrence and sample-coverage thresholds ([validation](validation/component-batch-recommendations-128.md)); calibrated economics and fleet thresholds remain open. |
| Hierarchical console and on-demand exports / RQ-09 | Description [0072]-[0073], p.18 | WEB05 #53 adds enterprise, group, network-segment, and device views querying authenticated `/console/api/fleet/*` endpoints with bounded pagination, missing metadata accounting, empty groups, and deduplicated evidence linking cohorts, batch recommendations, lifecycle reports, and diagnostic history ([validation](validation/console-fleet-hierarchy-53.md)). WEB11 #131 adds bounded administrator report exports for a device lifecycle report and a fleet audit report, matching the browser view and marking expired evidence ([validation](validation/console-exports-131.md)). External asset integration (`#14`/`#138`, blocked) remains separate. |

Custom prediction models and smart-contract audit verification remain explicit
handoff decisions. Blockchain audit logs also appear in description [0078],
p.19, and FIG.2, p.31; claims 1-10 do not expressly specify blockchain or smart
contracts. No independent observer or its trust boundary is defined in the
reviewed source. RQ-03 mesh transport, device signatures and chain integrity
cannot establish endpoint truth. A general web-browsing agent and an LLM on
every device are not prerequisites.

The source's OS tuning/self-repair examples conflict with retained exclusions.
Automatic remediation, configuration management, MDM, package rollout,
unrestricted shell agents and Jev remain excluded. General agent deployment,
hierarchical controllers, gamification, vendor marketplaces, particular ML/XAI
algorithms, additional platforms and asset adapters have unresolved or unmatched
details in the [disposition register](source/patent-map.md#broader-embodiments-unmatched-passages-and-retained-exclusions).
The register assigns those choices to #14/#138 and the relevant existing task;
this reconciliation selects no new capability and removes no planned work.

## Provisional lifecycle wire contract, CT08 #78

The separately versioned lifecycle v2 contract defines batch evidence/cost/age
inputs, nullable sustainability and longevity quantities, and cohort/window
component trends. Shared Go/Python vectors validate the wire shape; Go also
checks cross-field semantics. No evaluator, calibrated model, fleet aggregator
or external asset adapter is implemented. The implementation and evidence tasks
in the source map above remain open.

## PDF verification gate

1. [x] Obtain the original `patent.pdf` and record its SHA-256 digest; see the source inventory.
2. [x] Index the printed claims, paragraphs, and available figures with PDF and printed-page references; see the source inventory.
3. [x] Map all ten indexed claims and relevant description passages to requirement IDs, stable task keys and acceptance gaps; see the source map.
4. [x] Reconcile the source against recorded handoff decisions and exclusions, retaining unmatched passages and assigning open choices to SRC02/CAP02. This records the reconciliation, not approval of those product choices. The original handoff transcript was not reread in this Windows review; its retained decisions are the repository's recorded evidence.

The source shows the patent agent's signature date as 12 June 2025. Filing and
publication dates and grant status remain unverified; do not infer them from
the transcript or Shepherd's map.
