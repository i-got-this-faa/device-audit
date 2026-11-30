# Complete product and failure-path gate, INT05 #60

Record for [issue #60](https://github.com/i-got-this-faa/device-audit/issues/60).
**The gate is open.** The console workflows and failure paths below pass as
fixture-class tests: a real controller, PostgreSQL and a real browser, driven by
signed fixture endpoints, stub probes and local Anvil. The first acceptance item
asks for real endpoints, and only one physical Windows endpoint exists (see the
[release scope](../roadmap/release-scope.md#endpoint-platform-matrix)). Nothing
here is a release-chain run, so local receipt verification is not offered as one.

## Acceptance status

| Acceptance item | Status | Evidence and limit |
| --- | --- | --- |
| Console drives all selected workflows on real endpoints | **Not met** | The workflows run in the [workflow table](#workflows) against fixture endpoints. No console run was driven from two physical endpoints; [INT02](integration-gate-31.md#open-gates) and [INT04](two-endpoint-learning-audit-51.md#open-evidence) record the same limit. |
| Offline, revoked, expired, failed-round and missing-input paths | Met as fixture tests | [Failure paths](#failure-paths). Windows power loss, WAN/NAT and a real tunnel partition were not exercised. |
| Deployment and backup readiness | Backup and restore met; deployment smoke **not run in this record** | `TestCleanHostRestoreRebuildsVerifiedInventory` and its failure tests ran. [OPS01](deployment-56.md) records `tools/deploy-smoke.sh`; this run had no Docker daemon, so it was not repeated. No public controller or relay host exists (#73). |
| Unresolved conditional scope blocks the gate | Applied | `tools/product-failure-gate.sh` parses the blocked rows of the [conditional scope table](../roadmap/release-scope.md#conditional-scope-decisions). Prediction, external asset-system integration and independent network observation are blocked, so the gate reports open. |
| Fake chain success blocks the gate | Applied | A local Anvil receipt, a reverted, pending or wrong-chain receipt and expired or missing evidence are distinct verdicts (see [Failure paths](#failure-paths)). The gate states that no release-chain deployment is recorded and does not treat local Anvil as one. |

## Workflows

| Workflow | Tests |
| --- | --- |
| Prediction | `TestDevicePredictionsShowModelHorizonExplanationEvidence`, `TestDevicePredictionsNeverDrawNullRiskAsZero`, `TestDevicePredictionsWithoutAssessmentOrConfiguration`, `TestPredictionHistoryPersistencePaginationRestartAndStaleness` |
| Diagnostics | `TestConsoleDiagnosticsRequestCancelAndFollowDurableStatus`, `TestForecastDrivenDiagnosticsAreEvaluatedFreshDeduplicatedAndTraceable` |
| Learning | `TestFederatedRoundDuplicatesAndRestartKeepOneLifecycle`, `TestFederatedRoundContainsRejectedUpdatesAndDropout` |
| Lifecycle and cohort reports | `TestConsoleLifecycleAndAuditManifestsPostgresIntegration`, `TestComponentCohortsHTTPIntegrationDeduplicationMetadataAndRestart`, `TestLifecycleRecommendationsResolveStoredEvidence` |
| Exports | `TestConsoleExportAccessAndLimits`, `TestConsoleExportContentMatchesViewAndExcludesSecrets` |
| Release-chain verification (local) | `TestAuditReceiptVerificationRecomputesFromStoredEvidenceAndChain`, `TestAuditReceiptVerificationRouteRequiresAdminAndConfiguration`, and against local Anvil `TestReceiptVerificationRecomputesCommitmentAgainstAnvil` |
| Console in a browser | `make browser-check` (`TestConsoleBrowser`, Chromium) |

## Failure paths

| Path | Tests | Shows |
| --- | --- | --- |
| Offline | `TestSpoolDrainKeepsUnacknowledgedHead`, `TestSpoolDrainBackoffAndOrdering`, `TestLocalRetentionKeepPurgeRepeatAndOffline`, `TestOpsHealthDependencyFailuresNeverReportReadyAndRecover` | The spool keeps its head and order while the controller is unreachable. Uninstall works offline. A failed dependency never reports ready and recovers. |
| Revoked | `TestRevocationRejectsFreshAndEstablishedPeersAcrossRestart`, `TestRevocationRejectsSampleQueuedBehindIt`, `TestRevokedDeviceKeyHistoryAndRemoval` | Revoked peers are refused across restart, a queued sample is rejected and removal keeps key history. |
| Expired | `TestEnrollmentRejectsInvalidProofsAndExpiryWithoutAdmission`, `TestMiddlewareRejectsUnauthenticatedExpiredAndWrongScope`, `TestDiagnosticAssignmentsExpiredLeasesRevocationAndDatabaseGuards`, `TestDevicePredictionsMarkStaleAndExpiredWithoutCurrentRisk`, `TestConsoleExportMarksExpiredEvidence`, `TestVerifyReceiptReportsUnavailableAndExpiredEvidence`, `TestVerifyManifestReportsTombstonedEvidenceAsExpiredNeverVerified` | Expired enrollment, sessions, leases, predictions and evidence are refused or marked, never shown as current or verified. |
| Failed round | `TestFederatedUpdatesRejectsWrongBaseIneligibleRevokedBadSigExpiredAndNonfinite`, `TestFederatedAggregationFailuresLeaveActiveUnchangedAndRetrySafely`, `TestFederatedRoundDeadline`, `TestFederatedRoundRegressionCannotReachEndpointDownloads`, `TestOpsHealthCountsFailedAggregationsInTheWindow` | Bad updates and failed aggregation leave the active model unchanged, and failures are counted in operational health. |
| Missing input | `TestBuildDeviceFeaturesNeverFillsAMissingCounter`, `TestRecommendSparseEvidenceIsInsufficient`, `TestSustainabilityMissingFactorsAndMethodologyYieldInsufficientEvidence`, `TestMissingCapabilityDeniesOnlyThatSource`, `TestDevicePredictionsFailClosed`, `TestDiagnosticsPageFailureStates` | Missing counters, factors, permissions or assessments give `unknown` or `insufficient_evidence`, never an invented value. |
| Chain state | `TestOpsHealthReportsAnchorStatesAndAlertsThenRecovers` | Anchor states raise alerts and recover. |
| Backup and restore | `TestCleanHostRestoreRebuildsVerifiedInventory`, `TestRestoreFailsExplicitlyForMissingOrInconsistentComponents`, `TestBackupRefusesIncompleteHostAndLeavesNothing` | A clean host restores verified inventory. Missing or inconsistent components fail explicitly. |

## Reproduction

```sh
TEST_DATABASE_URL='postgres://user@127.0.0.1:5432/device_audit_test?sslmode=disable' \
BROWSER_PATH=/path/to/chromium RUN_DEPLOY_SMOKE=1 \
  sh tools/product-failure-gate.sh [--require-closed]
```

The script runs the 46 named tests with the race detector, requires every name
to report PASS so a rename cannot hide a gap, rejects skipped tests, and runs
`make contract-check`. The browser check, local Anvil check (`anvil` on PATH)
and deployment smoke run only when available, and the script lists any it did
not run. The verdict is recomputed from the release scope table and the ML06
report. `--require-closed` returns 3 while the gate is open.

## Executed checks

30 November 2026, Linux amd64, Go 1.27.1, PostgreSQL 16, Chromium from the
Playwright image, Foundry 1.7.1 with solc 0.8.39:

- `tools/product-failure-gate.sh --require-closed`: 46 top-level tests passed
  under `-race` (including `make browser-check` and the local Anvil receipt
  verification), none skipped, `make contract-check` passed. It reported the
  gate open, and `--require-closed` exited 3.
- `make check` (includes `make model-check`) and `make cross-build` passed.
- Not run: `tools/deploy-smoke.sh` (no Docker daemon) and `make restore-proof` as a
  separate target (the restore tests ran in the script). No physical endpoint was used.

## Open evidence

- Two physical endpoints enrolled against a deployed controller and driven
  through each console workflow, with direct and forced-DERP runs.
- A passing held-out model, so prediction can leave its blocked scope row.
- Resolution of the external asset-system integration and independent network
  observation blocks, or a written rebaseline.
- A release-chain deployment with signer and finality evidence. Local Anvil
  receipts are development evidence.
- Windows power loss, WAN/NAT and a deployed-host smoke run.

No production, patent, prediction or privacy claim follows from this record.
