# Release authorization boundaries and evidence integrity review, SEC05 #62

Record for [issue #62](https://github.com/i-got-this-faa/device-audit/issues/62).
This is a fixture-class review of the current `main` source: a real controller,
PostgreSQL, signed fixture endpoints and, where noted, local Foundry and Anvil.
It is not an external penetration test and it is not a probe of a deployed
release candidate, because no public controller or relay host exists (#73) and
only one physical Windows endpoint exists. The release-candidate re-run is open
evidence below.

**One release blocker was found and fixed in this change.** Everything else the
issue names held. No production, patent, prediction or privacy claim follows
from this record.

## Acceptance status

| Acceptance item | Status | Evidence and limit |
| --- | --- | --- |
| Probe admin, selected-tenant and device boundaries, token expiry, replay, independent key rotation, artifact tampering and contract authorization against release candidates | **Met against the current source; not run against a deployed release candidate** | [Probe matrix](#probe-matrix). Every probe ran as a named test with the race detector. |
| Record each finding with severity, reproducible request and expected boundary | Met | [Findings](#findings) |
| Every release blocker links to FIX06S or FIX06N and stays open until regression evidence exists | Met | No FIX06S or FIX06N issue existed, so [#298](https://github.com/i-got-this-faa/device-audit/issues/298) was filed for SEC05-F1. Its regression evidence is in this change, so it closes when this merges. |

## Findings

| ID | Severity | Disposition | Expected boundary | Reproducible request | Status |
| --- | --- | --- | --- | --- | --- |
| SEC05-F1 ([#298](https://github.com/i-got-this-faa/device-audit/issues/298)) | Medium, release blocker | Fixed in this change | Every state-changing console route needs an administrator who authenticated within five minutes ([SEC04 policy](access-policy-55.md)). That record states that lifecycle recommendations, cohorts and batch recommendations "require `RequireFreshAdmin`". | With a signed-in administrator whose `authenticated_at` is six minutes old, `POST /console/api/devices/{id}/lifecycle-recommendations`, `/sustainability-assessments`, `/longevity-estimates`, `POST /console/api/fleet/component-cohorts` and `/component-batch-recommendations` with a valid CSRF token and Origin returned `400 invalid_request` from the handler. The expected answer is `403 fresh_authentication_required`. The HTML form for the same action already refused the stale session. | Fixed. The five routes use `RequireFreshAdmin`. Regression: `TestSecurityReviewConsoleRoutesRefuseUnqualifiedCallers` fails on the previous code for all five routes and passes now. `TestSecurityReviewRouteInventory` fails if any state-changing console route drops below fresh-administrator. |
| SEC05-I1 | Informational | Accepted, by design | Network-rotation completion must accept the exact committed request from a superseded tunnel key so a lost response can finish ([NET06](identity-rotation-130.md)). | `POST /v1/identity/network-rotation` from an unadmitted peer with a malformed body returns `400 invalid_payload` after a bounded (16 KiB) decode, where every other device route returns `403` before reading the body. An unadmitted peer cannot change state: the repository authenticates the peer against the stored request. | Documented. `TestSecurityReviewMeshRoutesRefuseUnadmittedPeers` pins the 400-or-403 answer for that one route. |
| SEC05-I2 | Informational | Accepted, by design | The loopback fixture routes `POST /v1/telemetry` and `GET /v1/devices/{id}` are unauthenticated and must never be served on the administrator listener or the device listener. | In `--transport mesh` the administrator listener wraps the handler in `adminOnly`, which returns `404` for `/v1/telemetry`, `/v1/evidence` and `/v1/devices/*`. In loopback transport the listener binds a local address only. The device listener serves none of them. | Already enforced and tested (`TestAdminHTTPSExcludesDeviceApplicationPaths` and `TestControllerListensBeyondLoopbackOnlyForDeployedTLSMesh` in `apps/controller`, `tools/deploy-smoke.sh`). `TestSecurityReviewMeshRoutesRefuseUnadmittedPeers` adds the device-listener side. |

No other defect was found by the probes below. Absence of findings is a result of
these specific probes, not a claim that the system has no other weaknesses.

## Probe matrix

New tests are in `internal/controller/security_review_test.go` and
`contracts/test/AuditCommitmentRegistry.t.sol`. The rest are existing tests that
the gate reruns so a rename or skip is visible.

| Area | Probe | Tests |
| --- | --- | --- |
| Route authorization inventory | Every registered route is in a reviewed class table. A new route, a removed route, a route wrapped weaker than its class, or a state-changing route below fresh administrator fails. | `TestSecurityReviewRouteInventory` (new) |
| Admin boundary | Each console and admin route is sent anonymous, viewer, stale administrator and, for state-changing routes, fresh administrator without a CSRF token and with a foreign Origin. All must be refused (401/403) before the handler, with no tenant identifier in the refusal. A route that is not wired fails. | `TestSecurityReviewConsoleRoutesRefuseUnqualifiedCallers` (new) |
| Selected-tenant and device boundary | Wrong `deployment_id`, cross-device indirect references and viewer reads of administrator content across history, inventory, diagnostics, lifecycle, models, evidence, manifests and anchors. | `TestRouteAccessPolicyAndIsolationMatrix`, `TestMeshHTTPAdmissionAndBoundary` |
| Device listener | Every device route with no peer identity and with an unadmitted peer returns 403 and disconnects the peer. Console, admin, enrollment and fixture paths are absent from the device listener. Revoked peers are refused across restart. | `TestSecurityReviewMeshRoutesRefuseUnadmittedPeers` (new), `TestRevocationRejectsFreshAndEstablishedPeersAcrossRestart` |
| Token expiry | Step-up window at 0, exactly five minutes (accepted), five minutes and one second (refused) and a future `authenticated_at` (refused). Idle and absolute session expiry. Login transaction expiry and state mismatch. Enrollment, lease and federated update expiry. | `TestSecurityReviewStepUpWindowAndSessionClockBoundaries` (new), `TestMiddlewareRejectsUnauthenticatedExpiredAndWrongScope`, `TestSessionExpiryAndRoleRevocation`, `TestLoginTransactionExpiryAndStateMismatch`, `TestEnrollmentRejectsInvalidProofsAndExpiryWithoutAdmission`, `TestRepositoryChallengeBindingAndExpiry`, `TestDiagnosticAssignmentsExpiredLeasesRevocationAndDatabaseGuards`, `TestFederatedUpdatesRejectsWrongBaseIneligibleRevokedBadSigExpiredAndNonfinite` |
| Sign-in rejection and replay | GitHub team membership and 2FA enforcement, login callback replay, one-use enrollment challenge under concurrency, duplicate evidence accepted once, sequence policy across restart, and an uncertain commit never acknowledged. | `TestGitHubNonMemberIsDeniedAndLosesExistingSessions`, `TestGitHubSignInWithout2FAIsDeniedWhenMFAIsRequired`, `TestGitHubCallbackRejectsReplay`, `TestRepositoryConcurrentEnrollmentConsumesChallengeOnce`, `TestMeshConcurrentDuplicatesAcceptOnce`, `TestMeshSequencePolicySurvivesControllerRestart`, `TestMeshInjectedCommitFailureIsNeverAcknowledged` |
| Independent key rotation | Signing and network keys rotate independently, old evidence still verifies, the superseded key cannot send, and an interrupted rotation neither mints an identity nor reuses a sequence. | `TestIdentityRotationIndependentHistoryAndRevocation`, `TestRotationKeepsIdentitiesIndependent`, `TestRotationCrashDoesNotLoseIdentityOrReuseSequence` |
| Artifact and evidence tampering | Tampered model artifacts, forged stored evidence that still passes the store's own digest, manifest and commitment edits, receipt digest and chain mismatches, and sealed backup tamper, truncation and substitution. | `TestModelRegistryRejectsUnauthorizedAndTamperedArtifacts`, `TestAuditManifestVerificationRecomputesEverythingAndDistinguishesFailures`, `TestAuditManifestRoutesAuthorizeAndKeepTheNonceOutOfThePublicCommitment`, `TestVerifyReceiptReportsWrongDigest`, `TestVerifyReceiptReportsWrongChain`, `TestSealRejectsTamperTruncationAndSubstitution` |
| Contract authorization | Only an administrator-authorized writer can anchor. The administrator, a nominee and outsiders cannot. A re-authorized writer cannot overwrite an anchor. Role changes are administrator-only. Fuzzed callers, versions, ids and digests (256 runs) change nothing. Writer changes and domain isolation against local Anvil. | `testFuzzUnauthorizedCallersCannotAnchorOrChangeRoles` (new), `testReauthorizedWriterCannotOverwriteAnExistingAnchor` (new), `testOnlyExplicitlyAuthorizedWritersCanAnchor`, `testAdministrationTransferAndRoleSeparation`, `TestReplayAndWriterChanges`, `TestDomainIsolation` |

## Reproduction

```sh
TEST_DATABASE_URL='postgres://user@127.0.0.1:5432/device_audit_test?sslmode=disable' \
  sh tools/security-boundary-gate.sh
# or: make security-boundary-gate TEST_DATABASE_URL=...
```

The script requires every named test to report PASS, rejects skipped tests, runs
`forge test` in `contracts/` when `forge` is on `PATH` (honouring `FOUNDRY_SOLC`
and `FOUNDRY_OFFLINE`), and runs the Anvil writer checks when `anvil` is on
`PATH`. Anything it could not run is printed as `not run`, never counted as
passed.

## Executed checks

30 November 2026, Linux amd64, Go 1.27.1, PostgreSQL 16, Foundry 1.7.1 with
solc 0.8.39:

- `make security-boundary-gate`: 32 top-level tests passed under `-race`, none
  skipped, with `forge test` (8 contract tests, the fuzz test at 256 runs) and the
  Anvil writer checks run.
- Before the fix, `TestSecurityReviewConsoleRoutesRefuseUnqualifiedCallers`
  failed for the five SEC05-F1 routes (`400 invalid_request` for a stale
  administrator, want 403).
- `make check` (includes `make model-check`) and `make cross-build` passed.
- Not run: `make browser-check` and `tools/deploy-smoke.sh` (no Docker daemon);
  neither covers a changed route.

## Open evidence

- A re-run of the gate and an external review against a deployed release
  candidate. No public controller or relay host exists (#73).
- Real-endpoint probes: only one physical Windows endpoint exists, so
  cross-device and replay probes use signed fixture endpoints.
- No fuzzing of the mesh JSON decoders, no TLS or network-layer probing, and no
  review of the identity provider are part of this record.
- Nothing here is a release-chain run. Local Anvil is development evidence.
