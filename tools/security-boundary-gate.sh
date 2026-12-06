#!/bin/sh
# SEC05 #62: rerun the release authorization and evidence-integrity probes.
# Each named test must report PASS, so a rename or a skip cannot hide a gap.
#
#   TEST_DATABASE_URL  disposable PostgreSQL database (required)
#   forge on PATH      contract authorization tests (FOUNDRY_SOLC / FOUNDRY_OFFLINE are honoured)
#   anvil on PATH      writer-authorization checks against a local chain
#
# Probes that need a missing tool are listed as not run, never counted as passed.
set -eu
: "${TEST_DATABASE_URL:?TEST_DATABASE_URL must name a disposable PostgreSQL database}"
GO=${GO:-go}
repo=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo"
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

# Admin, selected-tenant and device boundaries.
run ./internal/controller -- TestSecurityReviewRouteInventory TestSecurityReviewConsoleRoutesRefuseUnqualifiedCallers TestSecurityReviewMeshRoutesRefuseUnadmittedPeers TestRouteAccessPolicyAndIsolationMatrix TestMeshHTTPAdmissionAndBoundary TestRevocationRejectsFreshAndEstablishedPeersAcrossRestart

run ./apps/controller -- TestAdminHTTPSExcludesDeviceApplicationPaths TestControllerListensBeyondLoopbackOnlyForDeployedTLSMesh

# Token expiry: sessions, step-up window, login transactions, enrollment, leases, federated updates.
run ./internal/controller -- TestSecurityReviewStepUpWindowAndSessionClockBoundaries TestEnrollmentRejectsInvalidProofsAndExpiryWithoutAdmission TestRepositoryChallengeBindingAndExpiry TestDiagnosticAssignmentsExpiredLeasesRevocationAndDatabaseGuards TestFederatedUpdatesRejectsWrongBaseIneligibleRevokedBadSigExpiredAndNonfinite
run ./internal/controller/auth -- TestMiddlewareRejectsUnauthenticatedExpiredAndWrongScope TestSessionExpiryAndRoleRevocation TestLoginTransactionExpiryAndStateMismatch

# GitHub sign-in rejection and replay, one-use enrollment, and duplicate delivery.
run ./internal/controller/auth -- TestGitHubNonMemberIsDeniedAndLosesExistingSessions TestGitHubSignInWithout2FAIsDeniedWhenMFAIsRequired TestGitHubCallbackRejectsReplay
run ./internal/controller -- TestRepositoryConcurrentEnrollmentConsumesChallengeOnce TestMeshConcurrentDuplicatesAcceptOnce TestMeshSequencePolicySurvivesControllerRestart TestMeshInjectedCommitFailureIsNeverAcknowledged

# Independent key rotation.
run ./internal/controller -- TestIdentityRotationIndependentHistoryAndRevocation
run ./apps/endpoint-agent -- TestRotationKeepsIdentitiesIndependent TestRotationCrashDoesNotLoseIdentityOrReuseSequence

# Artifact and evidence tampering: models, stored evidence, manifests, receipts, backups.
run ./internal/controller -- TestModelRegistryRejectsUnauthorizedAndTamperedArtifacts TestAuditManifestVerificationRecomputesEverythingAndDistinguishesFailures TestAuditManifestRoutesAuthorizeAndKeepTheNonceOutOfThePublicCommitment
run ./packages/audit -- TestVerifyReceiptReportsWrongDigest TestVerifyReceiptReportsWrongChain
run ./infra/backup -- TestSealRejectsTamperTruncationAndSubstitution

# Contract authorization.
if command -v forge >/dev/null 2>&1; then
	(cd contracts && forge test) >>"$out" 2>&1 || {
		cat "$out" >&2
		echo "FAIL: forge test" >&2
		exit 1
	}
	for name in testFuzzUnauthorizedCallersCannotAnchorOrChangeRoles testReauthorizedWriterCannotOverwriteAnExistingAnchor testOnlyExplicitlyAuthorizedWritersCanAnchor testAdministrationTransferAndRoleSeparation; do
		grep -q -e "^\[PASS\] $name(" "$out" || { cat "$out" >&2; echo "FAIL: contract test $name did not run and pass" >&2; exit 1; }
	done
else
	not_run="$not_run forge-contract-tests(forge unavailable)"
fi
if command -v anvil >/dev/null 2>&1; then
	"$GO" test -race -tags=chain_integration -count=1 -v -run '^(TestReplayAndWriterChanges|TestDomainIsolation)$' ./contracts/integration >>"$out" 2>&1 || {
		cat "$out" >&2
		echo "FAIL: local Anvil writer checks" >&2
		exit 1
	}
	for name in TestReplayAndWriterChanges TestDomainIsolation; do
		grep -q -e "^--- PASS: $name " "$out" || { echo "FAIL: $name did not pass" >&2; exit 1; }
	done
else
	not_run="$not_run anvil-writer-checks(anvil unavailable)"
fi

if grep -q -e '--- SKIP' -e '^\[SKIP' "$out"; then
	grep -e '--- SKIP' -e '^\[SKIP' "$out" >&2
	echo "FAIL: a gate test was skipped" >&2
	exit 1
fi
echo "passed: $(grep -c -e '^--- PASS' "$out") top-level tests; none skipped"
[ -z "$not_run" ] || echo "not run:$not_run"
