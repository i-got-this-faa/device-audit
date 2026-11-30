#!/bin/sh
# INT05 #60: rerun the product-workflow and failure-path evidence and recompute
# the gate verdict. The tests use a real controller, PostgreSQL and signed
# fixture endpoints. They do not close any real-endpoint or release-chain item.
#
#   TEST_DATABASE_URL  disposable PostgreSQL database (required)
#   BROWSER_PATH       Chromium executable; without it the browser check is not run
#   anvil on PATH      local chain verification; without it that check is not run
#   RUN_DEPLOY_SMOKE=1 run tools/deploy-smoke.sh (needs docker compose)
#   --require-closed   exit 3 while the gate is open
set -eu
: "${TEST_DATABASE_URL:?TEST_DATABASE_URL must name a disposable PostgreSQL database}"
GO=${GO:-go}
PYTHON=${PYTHON:-python3}
repo=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo"
require_closed=0
[ "${1:-}" = "--require-closed" ] && require_closed=1
out=$(mktemp)
trap 'rm -f "$out"' EXIT
not_run=""

# run PKG ENVVAR=... -- NAME... : run the named tests and require each to pass.
run() {
	pkg=$1
	shift
	envs=""
	while [ "$1" != "--" ]; do envs="$envs $1"; shift; done
	shift
	pattern="^($(echo "$*" | tr ' ' '|'))\$"
	# shellcheck disable=SC2086
	env $envs "$GO" test -race -count=1 -v -run "$pattern" "$pkg" >>"$out" 2>&1 || {
		cat "$out" >&2
		echo "FAIL: $pkg" >&2
		exit 1
	}
	for name in "$@"; do
		grep -q -e "^--- PASS: $name " "$out" || {
			cat "$out" >&2
			echo "FAIL: $pkg $name did not run and pass (renamed or removed?)" >&2
			exit 1
		}
	done
}

# Selected workflows: prediction, diagnostics, learning, lifecycle, cohorts, exports, chain verification.
run ./apps/web-console -- TestDevicePredictionsShowModelHorizonExplanationEvidence TestDevicePredictionsNeverDrawNullRiskAsZero TestDevicePredictionsWithoutAssessmentOrConfiguration
run ./internal/controller -- TestPredictionHistoryPersistencePaginationRestartAndStaleness TestConsoleDiagnosticsRequestCancelAndFollowDurableStatus TestForecastDrivenDiagnosticsAreEvaluatedFreshDeduplicatedAndTraceable TestFederatedRoundDuplicatesAndRestartKeepOneLifecycle TestFederatedRoundContainsRejectedUpdatesAndDropout TestConsoleLifecycleAndAuditManifestsPostgresIntegration TestComponentCohortsHTTPIntegrationDeduplicationMetadataAndRestart TestLifecycleRecommendationsResolveStoredEvidence TestAuditReceiptVerificationRecomputesFromStoredEvidenceAndChain TestAuditReceiptVerificationRouteRequiresAdminAndConfiguration
run ./internal/controller/auth -- TestConsoleExportAccessAndLimits TestConsoleExportContentMatchesViewAndExcludesSecrets

# Failure paths: offline, revoked, expired, failed round, missing input.
run ./apps/endpoint-agent -- TestSpoolDrainKeepsUnacknowledgedHead TestSpoolDrainBackoffAndOrdering TestLocalRetentionKeepPurgeRepeatAndOffline
run ./internal/controller -- TestRevocationRejectsFreshAndEstablishedPeersAcrossRestart TestRevocationRejectsSampleQueuedBehindIt TestRevokedDeviceKeyHistoryAndRemoval TestEnrollmentRejectsInvalidProofsAndExpiryWithoutAdmission TestDiagnosticAssignmentsExpiredLeasesRevocationAndDatabaseGuards TestFederatedUpdatesRejectsWrongBaseIneligibleRevokedBadSigExpiredAndNonfinite TestFederatedAggregationFailuresLeaveActiveUnchangedAndRetrySafely TestFederatedRoundDeadline TestFederatedRoundRegressionCannotReachEndpointDownloads TestOpsHealthCountsFailedAggregationsInTheWindow TestOpsHealthDependencyFailuresNeverReportReadyAndRecover TestOpsHealthReportsAnchorStatesAndAlertsThenRecovers TestBuildDeviceFeaturesNeverFillsAMissingCounter
run ./internal/controller/auth -- TestConsoleExportMarksExpiredEvidence TestMiddlewareRejectsUnauthenticatedExpiredAndWrongScope
run ./apps/web-console -- TestDevicePredictionsMarkStaleAndExpiredWithoutCurrentRisk TestDevicePredictionsFailClosed TestDiagnosticsPageFailureStates
run ./packages/audit -- TestVerifyReceiptReportsUnavailableAndExpiredEvidence TestVerifyManifestReportsTombstonedEvidenceAsExpiredNeverVerified
run ./packages/lifecycle -- TestRecommendSparseEvidenceIsInsufficient TestSustainabilityMissingFactorsAndMethodologyYieldInsufficientEvidence
run ./packages/telemetry -- TestMissingCapabilityDeniesOnlyThatSource

# Backup and clean-host restore; missing client tools fail instead of skipping.
run ./infra/backup DEVICE_AUDIT_RESTORE_PROOF=1 -- TestCleanHostRestoreRebuildsVerifiedInventory TestRestoreFailsExplicitlyForMissingOrInconsistentComponents TestBackupRefusesIncompleteHostAndLeavesNothing

if [ -n "${BROWSER_PATH:-}" ]; then
	make browser-check GO="$GO" BROWSER_PATH="$BROWSER_PATH" >>"$out" 2>&1 || {
		cat "$out" >&2
		echo "FAIL: make browser-check" >&2
		exit 1
	}
else
	not_run="$not_run browser(BROWSER_PATH unset)"
fi
if command -v anvil >/dev/null 2>&1; then
	"$GO" test -race -tags=chain_integration -count=1 -v -run '^TestReceiptVerificationRecomputesCommitmentAgainstAnvil$' ./contracts/integration >>"$out" 2>&1 || {
		cat "$out" >&2
		echo "FAIL: local Anvil receipt verification" >&2
		exit 1
	}
	grep -q -e '^--- PASS: TestReceiptVerificationRecomputesCommitmentAgainstAnvil ' "$out" || { echo "FAIL: Anvil test did not pass" >&2; exit 1; }
else
	not_run="$not_run anvil-chain(anvil unavailable)"
fi
if [ "${RUN_DEPLOY_SMOKE:-0}" = 1 ]; then
	sh tools/deploy-smoke.sh >>"$out" 2>&1 || {
		cat "$out" >&2
		echo "FAIL: tools/deploy-smoke.sh" >&2
		exit 1
	}
else
	not_run="$not_run deploy-smoke(RUN_DEPLOY_SMOKE unset)"
fi
make contract-check GO="$GO" PYTHON="$PYTHON" >>"$out" 2>&1 || {
	cat "$out" >&2
	echo "FAIL: make contract-check" >&2
	exit 1
}

if grep -q -e '--- SKIP' "$out"; then
	grep -e '--- SKIP' "$out" >&2
	echo "FAIL: a gate test was skipped" >&2
	exit 1
fi
echo "passed: $(grep -c -e '^--- PASS' "$out") top-level tests; none skipped"
[ -z "$not_run" ] || echo "not run:$not_run"

# Verdict, recomputed from the recorded scope and evaluation, never from the run above.
blocked=$(awk -F'|' '/^\| / && $3 ~ /Blocked/ {gsub(/^ +| +$/, "", $2); printf "%s%s", sep, $2; sep="; "}' docs/roadmap/release-scope.md)
report=${ML06_REPORT:-models/evaluation/results/logistic-baseline.backblaze-2013.v1.json}
ml06=$("$PYTHON" - "$report" <<'PY'
import json, sys
with open(sys.argv[1]) as f:
    gate = json.load(f)["gate"]
print(gate.get("status"))
PY
)
reasons=""
[ -z "$blocked" ] || reasons="$reasons; conditional scope still blocked ($blocked)"
[ "$ml06" = pass ] || reasons="$reasons; held-out model gate is $ml06"
[ -z "$not_run" ] || reasons="$reasons; checks not run in this run:$not_run"
reasons="$reasons; no physical two-endpoint workflow run or release-chain deployment is recorded (local Anvil receipts are not release-chain evidence)"
echo "gate: open${reasons}"
[ "$require_closed" -eq 0 ] || exit 3
