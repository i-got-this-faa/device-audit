# INT03 prediction and diagnostic acceptance gate, 29 November 2026

Record for [issue #41](https://github.com/i-got-this-faa/device-audit/issues/41).

**Result: the gate is open.** The recorded ML06 held-out evaluation fails four
ML05 gates, no physical-host ML05 resource report exists, and telemetry v2
carries no SMART counter, so no real device can reach a known controller
health. The software paths behind the gate pass, including the browser suite,
and are listed below so the gate can be re-run when the missing evidence lands.

## Acceptance

| Acceptance item | Status | Basis |
| --- | --- | --- |
| Held-out metrics against ML05 thresholds | **Fails** | [Held-out metrics](#held-out-metrics). The gate stays open on this alone. |
| Endpoint/controller feature parity | Met on shared and persisted cases | [Parity](#feature-parity-and-controller-health) |
| Resource measurements against ML05 thresholds | **Not met** | Windows CI and physical fault injection only; no 30-run physical measurement with an eligible model ([ML08 #104](../../tools/inference/README.md)) |
| Real telemetry to controller health | **Not met** | Real HP Victus telemetry exists ([telemetry-91](telemetry-91.md)), but v2 has no SMART counter, so every controller vector is `incomplete` and health is `unknown` |
| Signed local diagnostics and browser evidence | Met on PostgreSQL and Chromium in Linux; **not** on the Windows target | [Diagnostics](#signed-diagnostics-and-browser-evidence) |
| Deadline, invalid-command, offline-result and unknown-health cases | Met | [Failure cases](#failure-cases) |
| A failed model evaluation leaves the gate open | Met | `tools/prediction-diagnostic-gate.sh` derives the verdict from the stored report and prints `gate: open` with the failed check IDs; `--require-closed` exits 3 |

## Held-out metrics

From the [ML06 recorded report](../../models/evaluation/README.md#ml06-held-out-result)
for `logistic-baseline.backblaze-2013.v1` (artifact
`e5cbc59e…d3c8`), gate status `fail`. The gate compares the interval bound or point
recorded in each check.

| ML05 check | Bound used | Threshold | Result |
| --- | ---: | ---: | --- |
| `baseline_average_precision` | −0.0153 | > 0 | **Fail** |
| `baseline_event_recall` | +0.0238 | ≥ −0.05 | Pass |
| `discrimination_roc_auc` | 0.8198 | ≥ 0.70 | Pass |
| `window_fpr_degraded` | 0.00733 | ≤ 0.01 | Pass |
| `window_fpr_critical` | 0.00146 | ≤ 0.002 | Pass |
| `device_false_alarm` | 0.0145 | ≤ 0.10 | Pass |
| `brier_skill` | −92.18 | > 0 | **Fail** |
| `observed_expected_low` | 0.00517 | ≥ 0.67 | **Fail** |
| `observed_expected_high` | 0.00517 | ≤ 1.5 | Pass |
| `calibration_slope_low` | 0.637 | ≥ 0.70 | **Fail** |
| `calibration_slope_high` | 0.637 | ≤ 1.3 | Pass |
| `event_recall_point` | 0.556 | ≥ 0.30 | Pass |
| `event_recall_lower` | 0.406 | ≥ 0.15 | Pass |
| `median_lead_time` | 7 days | ≥ 2 days | Pass |

Values are the `observed` fields of the report's `gate.checks`. No model
was promoted (FED10 #115), so no endpoint or controller run can produce a
model-backed health label.

## Feature parity and controller health

| Path | Tests | Shows |
| --- | --- | --- |
| Shared pipeline parity | `TestBuildDeviceFeaturesMatchesTheSharedPipelineCases` | The controller window reproduces the ten shared CT03 cases within `1e-12 + 1e-12·abs(expected)`; Go endpoint and Python training match the same cases ([preprocessing-102](preprocessing-102.md)) |
| Persisted-evidence parity | `TestBuildDeviceFeaturesMatchesTheEndpointOverPersistedEvidence` | PostgreSQL rows give the same vector as `health.Preprocess` over the same payloads |
| No partial vectors | `TestBuildDeviceFeaturesFailsWithoutAPartialVector` | Failed pages or cursors return no vector |
| Health end to end | `TestEvaluateDeviceHealthEndToEnd`, `TestVerifyEvaluationReportAndRealBaselineModel`, `TestControllerInferenceRuntimeCompatibility` | Active-model evaluation under pinned `ml05.v1`; the real baseline report verifies and is refused for approval |
| History and forecast diagnostics | `TestPredictionHistoryPersistencePaginationRestartAndStaleness`, `TestForecastDrivenDiagnosticsAreEvaluatedFreshDeduplicatedAndTraceable` | Assessments persist with provenance across restart; only evaluated storage risk launches allowlisted probes |

## Signed diagnostics and browser evidence

| Path | Tests | Shows |
| --- | --- | --- |
| Sign, dispatch, cancel, restart | `TestDiagnosticAssignmentsSignDispatchCancelStatusAndRestart` | Ed25519-signed assignments, one terminal transition, durable status after restart |
| Endpoint execution | `TestEndpointDiagnosticAssignment`, `TestExecuteDiagnosticAssignmentTransitions` | The endpoint verifies the controller signature and signs its result |
| Recovery | `TestDiagnosticOutboxProcessRecovery`, `TestDiagnosticCancelsRunningProbeOnReconnect` | Results survive an endpoint process crash; a reconnect cancels a running probe |
| Console | `TestConsoleDiagnosticsRequestCancelAndFollowDurableStatus`, `TestConsoleBrowser` | Server-rendered request/cancel through real auth and PostgreSQL; the Chromium suite drives the console pages |

## Failure cases

| Case | Tests | Shows |
| --- | --- | --- |
| Deadline | `TestEndpointDiagnosticAssignment`, `TestBudgetsBoundTheProbe`, `TestDiagnosticAssignmentsExpiredLeasesRevocationAndDatabaseGuards` | The worker gets the signed wall budget as a context deadline; budgets bound output; an expired reporting window ends `expired` with no result |
| Invalid command | `TestEndpointDiagnosticAssignment`, `TestCatalogRejectsUnknownProbesAndShellInput` | An injected `command` field, unknown probe or schema, duplicate key or oversize body is rejected as `ErrAssignmentInvalid`; shell input never reaches a probe |
| Offline result | `TestDiagnosticAssignmentsExpiredLeasesRevocationAndDatabaseGuards`, `TestDiagnosticOutboxProcessRecovery` | A signed result reported after lease and deadline, within the reporting window, is kept once and a retry does not change it |
| Unknown health | `TestEvaluateDeviceHealthModelFailuresAndBoundaries`, `TestAssessHealthRules`, `TestDevicePredictionsFailClosed`, `TestDevicePredictionsWithoutAssessmentOrConfiguration` | Missing models, failed evaluation, incomplete vectors and worker failures give `unknown`; the console never draws a null risk |

## Run

29 November 2026 from `f3fd3e7`, Linux amd64 cloud container, Go 1.27.1,
PostgreSQL 16 (disposable cluster), Chromium from Playwright 1.64.1
(`npm ci` in `apps/web-console`).

```sh
export TEST_DATABASE_URL=postgres://...disposable...
BROWSER_PATH=/path/to/chromium sh tools/prediction-diagnostic-gate.sh
```

Output: `passed: 22 top-level tests; none skipped` and
`gate: open: ML06 held-out evaluation is fail (baseline_average_precision,
brier_skill, observed_expected_low, calibration_slope_low); no physical-host
ML05 resource report (ML05_RESOURCE_REPORT unset)`. With `--require-closed`
the same run exits 3.

## Open gates

| Gate | Missing requirement |
| --- | --- |
| Held-out evaluation | A candidate that passes every ML05 check on the held-out partition, recorded once |
| Endpoint resources | The 30-worker physical HP Victus run of `Measure-InferenceBudget.ps1` with an eligible signed model, passing the ML05 resource gate |
| Real telemetry to health | A SMART collector (no issue exists) so that real samples give a complete CT03 vector |
| Windows diagnostics and console | Diagnostics and console evidence on the Windows target against a deployed controller; these runs are same-host Linux |

No production, patent, prediction or privacy claim follows.
