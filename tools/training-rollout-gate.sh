#!/bin/sh
# TST10 software checks. Physical qualification is recorded separately.
set -eu
: "${TEST_DATABASE_URL:?TEST_DATABASE_URL must name a disposable PostgreSQL database}"
GO=${GO:-go}
cd "$(dirname "$0")/.."
output=$(mktemp)
trap 'rm -f "$output"' EXIT

run() {
    package=$1
    shift
    pattern=$(printf '%s|' "$@")
    if ! "$GO" test -race -count=1 -v -run "^(${pattern%|})$" "$package" >"$output" 2>&1; then
        cat "$output" >&2
        exit 1
    fi
    cat "$output"
    if grep -Eq '^[[:space:]]*--- SKIP:' "$output"; then
        echo "Training rollout checks skipped in $package" >&2
        exit 1
    fi
    for test in "$@"; do
        if ! grep -Eq "^--- PASS: $test " "$output"; then
            echo "Missing passing result for $test" >&2
            exit 1
        fi
    done
}

run ./apps/endpoint-agent \
    TestStageFederatedTraining \
    TestFederatedTrainingDataMinimization \
    TestDownloadAndStageApprovedModel \
    TestActivateStagedModel \
    TestModelActivationCrashRecovery \
    TestServiceSamplingContinuesThroughActivationRejection

run ./internal/controller \
    TestFederatedUpdatesValidRestartAndSequenceProtection \
    TestFederatedUpdatesRejectsWrongBaseIneligibleRevokedBadSigExpiredAndNonfinite \
    TestFederatedAggregationReproducibleLogisticCandidateAndRetry \
    TestModelPromotionGatesCandidateOnHeldOutEvaluation \
    TestMeshApprovedModelDownloadPostgres \
    TestFederatedRoundRegressionCannotReachEndpointDownloads

echo 'Software checks passed. Review physical target and two-endpoint evidence separately.'
