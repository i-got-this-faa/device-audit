#!/bin/sh
# INT04 #51: rerun the local federated-learning, rollout, diagnostics, audit,
# lifecycle and contract evidence. These fixture-backed tests do not close the
# two-real-endpoint or release-chain gates.
set -eu
: "${TEST_DATABASE_URL:?TEST_DATABASE_URL must name a disposable PostgreSQL database}"
GO=${GO:-go}
PYTHON=${PYTHON:-python3}
require_closed=0
[ "${1:-}" = "--require-closed" ] && require_closed=1
out=$(mktemp)
trap 'rm -f "$out"' EXIT

run() {
	pkg=$1
	pattern=$2
	shift 2
	env "$@" "$GO" test -race -count=1 -v -run "$pattern" "$pkg" >>"$out" 2>&1 || {
		cat "$out" >&2
		echo "FAIL: $pkg $pattern" >&2
		exit 1
	}
}

run ./apps/endpoint-agent '^(TestStageFederatedTraining|TestFederatedTrainingDataMinimization|TestActivateStagedModel|TestModelActivationCrashRecovery|TestServiceSamplingContinuesThroughActivationRejection|TestServicePipelineRecoversAndRestarts)$'
run ./internal/controller '^(TestFederatedUpdatesValidRestartAndSequenceProtection|TestFederatedAggregationReproducibleLogisticCandidateAndRetry|TestFederatedAggregationFailuresLeaveActiveUnchangedAndRetrySafely|TestFederatedRoundRegressionCannotReachEndpointDownloads|TestModelPromotionGatesCandidateOnHeldOutEvaluation|TestForecastDrivenDiagnosticsAreEvaluatedFreshDeduplicatedAndTraceable|TestLifecycleRecommendationsResolveStoredEvidence|TestConsoleLifecycleAndAuditManifestsPostgresIntegration|TestAuditManifestsAreCanonicalSignedAndBoundToStoredEvidence|TestAuditManifestVerificationRecomputesEverythingAndDistinguishesFailures)$'
run ./packages/contracts '^(TestFederatedV1Vectors|TestAuditV1Vectors|TestLifecycleV2JSONVectors)$'
if [ -n "${BROWSER_PATH:-}" ]; then
	BROWSER_PATH="$BROWSER_PATH" make browser-check GO="$GO" >>"$out" 2>&1 || {
		cat "$out" >&2
		echo "FAIL: make browser-check" >&2
		exit 1
	}
else
	echo "browser integration not run: BROWSER_PATH is unset"
fi
if command -v anvil >/dev/null 2>&1; then
	"$GO" test -race -tags=chain_integration -count=1 -v -run '^(TestDurableAnchorerSubmitsThroughRPCAndSigner|TestReceiptTrackerFollowsAnvilFromPendingToFinalizedAndReorg|TestReceiptVerificationRecomputesCommitmentAgainstAnvil)$' ./contracts/integration >>"$out" 2>&1 || {
		cat "$out" >&2
		echo "FAIL: local Anvil integration" >&2
		exit 1
	}
else
	echo "chain integration not run: anvil is unavailable"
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
echo "passed: $(grep -c -e '^--- PASS' "$out") top-level tests; local contract conformance passed; none skipped"

report=${ML06_REPORT:-models/evaluation/results/logistic-baseline.backblaze-2013.v1.json}
reason=$("$PYTHON" - "$report" <<'EOF'
import json, sys
with open(sys.argv[1]) as f:
    gate = json.load(f)["gate"]
if gate.get("status") == "pass":
    print("no two-real-endpoint evidence bundle or verified physical rollout is recorded; this gate requires one before it can close")
else:
    failed = [item["id"] for item in gate.get("checks", []) if item.get("status") != "pass"]
    print("held-out candidate remains %s (%s); no two-real-endpoint evidence bundle or verified physical rollout is recorded" % (gate.get("status"), ", ".join(failed) or "no passing checks"))
EOF
)
echo "gate: open: $reason"
[ "$require_closed" -eq 0 ] || exit 3
