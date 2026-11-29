# Two-endpoint learning and audit gate, INT04 #51

This record links the software evidence for federated training, authenticated
aggregation, held-out promotion, endpoint activation, forecast diagnostics,
audit manifests, and lifecycle outputs. **The two-real-endpoint gate remains
open.** The recorded tests use signed fixtures, synthetic held-out reports,
fixture telemetry, and stub local probes. They do not establish a real
two-endpoint training or rollout run.

## Acceptance status

| Acceptance item | Status | Evidence and limit |
| --- | --- | --- |
| Two real endpoints train locally and submit authenticated updates | **Not met** | `TestStageFederatedTraining`, `TestFederatedTrainingDataMinimization`, and the PostgreSQL FED09 update tests exercise signed fixture endpoints. No real two-endpoint training exchange is recorded. FED12 documents fields minimized from the update and its privacy limits in [federated-minimization-117](federated-minimization-117.md). |
| Aggregation, held-out evaluation, and failed-improvement containment | Software paths met; real candidate **not met** | FED03 tests reproducible aggregation and unchanged active slots; FED10 tests passing, failing, and blocked signed reports. The recorded ML06 candidate fails four frozen ML05 checks, and no aggregated candidate has a real held-out report ([model promotion](model-promotion-115.md)). Failed or blocked improvement cannot be promoted. |
| Verified rollout | **Not met on real endpoints** | `TestActivateStagedModel` and `TestModelActivationCrashRecovery` exercise atomic activation and rollback with synthetic signed artifacts. No physically verified deployment rollout is recorded ([model activation](model-activation-116.md)). |
| Forecast-driven local diagnostics with linked provenance | Software path met; physical run **not met** | `TestForecastDrivenDiagnosticsAreEvaluatedFreshDeduplicatedAndTraceable` records two enrolled fixture devices, model/evaluation digests, signed assignments and result references. Its SMART input and probe output are fixtures, not physical endpoint measurements ([forecast diagnostics](forecast-diagnostics-70.md)). |
| Reproducible audit/lifecycle outputs and local contract verification | Met in software tests | PostgreSQL integration tests cover signed audit manifests and lifecycle recommendations; `make contract-check` checks local Go/Python wire vectors. The results do not establish a production audit or chain deployment ([WEB09](console-audit-lifecycle-125.md)). |
| Failed improvement blocks promotion; local receipts are not release-chain evidence | Met as a software boundary | FED10 rejection tests keep the active model unchanged. CHAIN03/05/06 use local Anvil and local receipt verification. They are not release-chain evidence, and do not put raw logs or device identifiers on-chain. |

## Reproduction

Run against a disposable PostgreSQL database from the repository root:

```sh
TEST_DATABASE_URL='postgres://user@127.0.0.1:5432/device_audit_test?sslmode=disable' \
  sh tools/two-endpoint-learning-audit-gate.sh
```

The script runs the named endpoint, controller and contract tests with the race
detector, rejects skipped tests, and runs `make contract-check`. It reports the
gate as open while the recorded ML06 held-out model fails or a verified
two-real-endpoint physical rollout is absent. `--require-closed` returns status
3 while those conditions remain.

## Executed checks

29 November 2026, Linux amd64, Go 1.27.3, PostgreSQL 17, from the `issue-51`
worktree:

- `tools/two-endpoint-learning-audit-gate.sh`: 19 named top-level tests passed
  under `-race`, none skipped, and `make contract-check` passed. It reported
  the gate open because the recorded ML06 candidate fails
  `baseline_average_precision`, `brier_skill`, `observed_expected_low` and
  `calibration_slope_low`, and no two-real-endpoint bundle exists.
- `--require-closed` exited 3, as intended while the gate is open.

Not run: the browser check (`BROWSER_PATH` unset) and the local Anvil chain
integration (`anvil` unavailable). No physical endpoint or Windows run took
place.

## Open evidence

- Two physical endpoints completing local training, signed update submission,
  authenticated aggregation, held-out evaluation, and linked audit provenance.
- A held-out candidate that passes the frozen evaluation gates, followed by a
  verified rollout on those endpoints.
- Real endpoint forecasts and local diagnostic results linked to the same
  rollout; current real telemetry does not produce a complete SMART feature
  vector.
- A release-chain deployment and evidence, if later selected. Local Anvil
  receipts remain development evidence only.

No production, prediction, patent, privacy, or release-chain claim follows from
the fixture-backed tests in this record.
