#!/bin/sh
# E2E01 #316: run the whole-system harness in tools/e2e against a disposable
# PostgreSQL. A skipped or missing test fails the run, so a missing database or
# gate cannot read as a pass. Logs of every process go to E2E_ARTIFACT_DIR.
set -eu
: "${TEST_DATABASE_URL:?TEST_DATABASE_URL must name a disposable PostgreSQL server}"
GO=${GO:-go}
out=$(mktemp)
trap 'rm -f "$out"' EXIT
E2E_ARTIFACT_DIR=${E2E_ARTIFACT_DIR:-$(pwd)/artifacts/e2e}
export E2E_ARTIFACT_DIR DEVICE_AUDIT_E2E=1 TEST_DATABASE_URL
if ! "$GO" test -race -count=1 -v -timeout=20m ./tools/e2e >"$out" 2>&1; then
	cat "$out" >&2
	echo "FAIL: end-to-end harness" >&2
	exit 1
fi
cat "$out"
if grep -q -e '--- SKIP' "$out"; then
	echo "FAIL: a journey was skipped" >&2
	exit 1
fi
for journey in "1 startup and health" "2 operator sign-in and roles" "3 enrollment" "4 evidence over the mesh and console reads" "5 revocation" "6 controller and relay restarts" "6b operator rotates device keys (SEC12 #313)" "6c replace a deployment after a controller key is exposed (SEC12 #313)" "7 backup and restore" "8 teardown"; do
	grep -q -e "== journey $journey\$" "$out" || { echo "FAIL: journey '$journey' did not run" >&2; exit 1; }
done
grep -q -e '^--- PASS: TestSystem' "$out" || { echo "FAIL: TestSystem did not pass" >&2; exit 1; }
echo "passed: all 10 journeys ran; none skipped"
