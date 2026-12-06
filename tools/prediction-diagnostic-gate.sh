#!/bin/sh
# INT03 #41: prediction and diagnostic acceptance gate. Runs the named tests in
# docs/validation/prediction-diagnostic-gate-41.md against a disposable
# PostgreSQL and recomputes the gate verdict from recorded evidence.
#
# A skipped test fails the run, so a missing database or browser cannot read
# as a pass. The verdict is "closed" only when the recorded ML06 held-out
# report passes, a physical ML05 resource report passes, and the browser suite
# ran. Otherwise the gate stays open and the reasons are printed. With
# --require-closed an open gate exits 3. This script records no real-device
# result by itself.
set -eu
: "${TEST_DATABASE_URL:?TEST_DATABASE_URL must name a disposable PostgreSQL database}"
GO=${GO:-go}
PYTHON=${PYTHON:-python3}
REPORT=${ML06_REPORT:-models/evaluation/results/logistic-baseline.backblaze-2013.v1.json}
RESOURCE_REPORT=${ML05_RESOURCE_REPORT:-}
require_closed=0
[ "${1:-}" = "--require-closed" ] && require_closed=1
out=$(mktemp)
trap 'rm -f "$out"' EXIT

run() {
	pkg=$1
	pattern=$2
	"$GO" test -race -count=1 -v -run "$pattern" "$pkg" >>"$out" 2>&1 || {
		cat "$out" >&2
		echo "FAIL: $pkg $pattern" >&2
		exit 1
	}
}

# Feature parity, controller health and unknown health.
run ./internal/controller '^(TestBuildDeviceFeaturesMatchesTheEndpointOverPersistedEvidence|TestBuildDeviceFeaturesMatchesTheSharedPipelineCases|TestBuildDeviceFeaturesFailsWithoutAPartialVector|TestEvaluateDeviceHealthEndToEnd|TestEvaluateDeviceHealthModelFailuresAndBoundaries|TestPredictionHistoryPersistencePaginationRestartAndStaleness|TestForecastDrivenDiagnosticsAreEvaluatedFreshDeduplicatedAndTraceable)$'
run ./packages/health '^(TestAssessHealthRules|TestVerifyEvaluationReportAndRealBaselineModel|TestControllerInferenceRuntimeCompatibility)$'
run ./apps/web-console '^(TestDevicePredictionsFailClosed|TestDevicePredictionsWithoutAssessmentOrConfiguration)$'
# Signed diagnostics: deadline, invalid command, offline result, recovery.
run ./internal/controller '^(TestDiagnosticAssignmentsSignDispatchCancelStatusAndRestart|TestDiagnosticAssignmentsExpiredLeasesRevocationAndDatabaseGuards|TestConsoleDiagnosticsRequestCancelAndFollowDurableStatus)$'
run ./packages/workflows '^(TestExecuteDiagnosticAssignmentTransitions|TestCatalogRejectsUnknownProbesAndShellInput|TestBudgetsBoundTheProbe)$'
run ./apps/endpoint-agent '^(TestEndpointDiagnosticAssignment|TestDiagnosticOutboxProcessRecovery|TestDiagnosticCancelsRunningProbeOnReconnect)$'

browser=not_run
if [ -n "${BROWSER_PATH:-}" ]; then
	make browser-check GO="$GO" BROWSER_PATH="$BROWSER_PATH" >>"$out" 2>&1 || {
		cat "$out" >&2
		echo "FAIL: make browser-check" >&2
		exit 1
	}
	browser=ran
fi

if grep -q -e '--- SKIP' "$out"; then
	grep -e '--- SKIP' "$out" >&2
	echo "FAIL: a gate test was skipped" >&2
	exit 1
fi
echo "passed: $(grep -c -e '^--- PASS' "$out") top-level tests; none skipped"

verdict=$("$PYTHON" - "$REPORT" "$RESOURCE_REPORT" "$browser" <<'EOF'
import json, sys
report, resource, browser = sys.argv[1], sys.argv[2], sys.argv[3]
reasons = []
with open(report) as f:
    gate = json.load(f)["gate"]
status = gate.get("status")
if status != "pass":
    failed = [c["id"] for c in gate.get("checks", []) if c.get("status") != "pass"]
    reasons.append("ML06 held-out evaluation is %s (%s)" % (status, ", ".join(failed) or "no passing checks"))
if not resource:
    reasons.append("no physical-host ML05 resource report (ML05_RESOURCE_REPORT unset)")
else:
    with open(resource) as f:
        data = json.load(f)
    rgate = data.get("gate", data)
    if rgate.get("status") != "pass":
        reasons.append("ML05 resource report is %s" % rgate.get("status"))
if browser != "ran":
    reasons.append("browser suite not run (BROWSER_PATH unset)")
print("closed" if not reasons else "open: " + "; ".join(reasons))
EOF
)
echo "gate: $verdict"
case "$verdict" in
closed) exit 0 ;;
*) [ "$require_closed" -eq 1 ] && exit 3 || exit 0 ;;
esac
