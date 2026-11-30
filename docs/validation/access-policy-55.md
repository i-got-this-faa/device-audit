# Consistent access policy across jobs, reports, artifacts and evidence, SEC04 #55

Applies consistent administrator, fresh-administrator, viewer, tenant deployment, and device-scope authorization and isolation checks across controller HTTP routes, console routes, data loaders, and indirect-reference verifiers.

## Enforced policy boundaries

- Shared query and response hygiene (`internal/controller/access_policy.go`, `internal/controller/http.go`): `parseScopedQuery` rejects unknown query parameters (`400`) and mismatched `deployment_id` tenant scopes (`403`) uniformly across read and write endpoints; `setNoStoreHeaders` and `writeJSON` emit `Cache-Control: no-store` and `X-Content-Type-Options: nosniff` on both JSON and error responses.
- Diagnostic jobs (`internal/controller/diagnostic_service.go`, `internal/controller/forecast_diagnostics.go`, `internal/controller/diagnostic_assignments.go`): `GET /console/api/diagnostics/assignments/{id}` and `POST /console/api/diagnostics/assignments/{id}/cancel` enforce optional `device_id` scope binding (`403` on cross-device reference without leaking target ownership), and `ForecastDiagnosticTrace` verifies `DeploymentID` and `DeviceID` on indirect assignment resolution.
- Lifecycle and cohort reports (`internal/controller/lifecycle_recommendations.go`, `internal/controller/sustainability.go`, `internal/controller/longevity.go`, `internal/controller/component_cohorts.go`, `internal/controller/lifecycle_console.go`, `internal/controller/auth/auth.go`):
  - `POST /console/devices/{device}/lifecycle` requires fresh administrator step-up authentication (`RequireFreshAdmin`), aligning the HTML workflow with the JSON APIs.
  - `POST /console/api/fleet/component-cohorts` and `POST /console/api/fleet/component-batch-recommendations` require `RequireFreshAdmin`, enforce `deployment_id` (`403` on mismatch), validate JSON content type and size limits (`413`), and apply `no-store` headers.
  - `RecommendLifecycle` verifies enrolled target device existence (`404`) even when evidence bindings are nil and rejects cross-device evidence IDs without exposing foreign device identifiers or evidence kinds. `verifyDeviceEvidenceBinding` likewise returns a device-scoped refusal without leaking foreign `device_id` or `kind`.
- Model artifacts and references (`internal/controller/model_registry.go`, `internal/controller/model_promotion.go`, `internal/controller/model_download.go`): `/console/api/models/{version}*` and `/console/api/model-references` enforce `parseScopedQuery`, `RoleViewer` is blocked from raw `/artifact` weights (`403`), and mesh artifact downloads remain restricted to promoted approved hashes.
- Audit evidence, manifests, and chain anchors (`internal/controller/audit_evidence.go`, `internal/controller/audit_manifests.go`, `internal/controller/audit_anchors.go`, `packages/audit/verify.go`, `packages/audit/receipt_verify.go`):
  - Metadata, commitment, manifest, evidence content, and anchor routes enforce `parseScopedQuery` and optional `device_id` scope checks (`403` on mismatch).
  - `manifestBasis` binds `device_predictions` and `diagnostic_assignments` lookups with `AND device_id=$3`.
  - `audit.VerifyManifest` enforces `ExpectedDeploymentID`, `Binding.DeviceID`, and envelope/diagnostic deployment matching; `audit.VerifyReceipt` checks `AdapterID`, `Writer`, and `RequestID` consistency against the persisted transaction and request.

## Denied-access & indirect-reference matrix

| Surface | Policy checked | Verification |
| --- | --- | --- |
| History, predictions, forecast (`/console/api/devices/{id}/history`, `/predictions`, `/predictions/latest`, `/forecast`) | Anonymous `401`, mismatched `deployment_id` `403`, unknown query `400`, `no-store` headers | `TestRouteAccessPolicyAndIsolationMatrix` |
| Inventory & revocation (`/console/api/devices`, `/inventory`, `/revocation`) | Viewer write `403`, stale admin `403`, mismatched `deployment_id` `403`, no foreign body leak | `TestRouteAccessPolicyAndIsolationMatrix`, `TestInventoryHTTPAuthorizationAndQueries` |
| Diagnostic jobs & forecast trace (`/console/api/diagnostics/assignments*`, `/console/api/devices/{id}/diagnostics*`, `/console/devices/{id}/diagnostics/*/cancel`) | Viewer create/cancel `403`, stale admin `403`, wrong `deployment_id` `403`, cross-device indirect `assignment_id` `403`/`404` | `TestRouteAccessPolicyAndIsolationMatrix` |
| Lifecycle, cohorts & batch recommendations (`/console/api/devices/{id}/lifecycle-recommendations`, `/sustainability-assessments`, `/longevity-estimates`, `/console/api/fleet/component-*`, `/console/devices/{id}/lifecycle`) | Viewer `403`, stale admin `403`, wrong `deployment_id` `403`, unknown device `404`, non-leaking cross-device evidence indirect reference | `TestRouteAccessPolicyAndIsolationMatrix`, `TestComponentCohortsHTTPIntegrationDeduplicationMetadataAndRestart`, `TestConsoleLifecycleAndAuditManifestsPostgresIntegration` |
| Model registry & mesh downloads (`/console/api/models*`, `/console/api/model-references`, `/v1/models/*`) | Wrong `deployment_id` `403`, viewer `/artifact` `403`, unapproved candidate `404` by indirect SHA-256 on mesh | `TestRouteAccessPolicyAndIsolationMatrix`, `TestModelRegistryRejectsUnauthorizedAndTamperedArtifacts` |
| Audit evidence, manifests, anchors & receipts (`/console/api/audit-evidence*`, `/console/api/audit-manifests*`, `VerifyManifest`, `VerifyReceipt`) | Viewer content/manifest/anchor `403`, wrong `deployment_id` `403`, cross-device indirect `evidence_id` `403`/`device_mismatch`, receipt field mismatch rejection | `TestRouteAccessPolicyAndIsolationMatrix`, `TestVerifyManifestReportsDistinctOutcomesAndIntegrityOnly`, `TestVerifyReceiptReportsWrongChain` |

## Correction

The lifecycle recommendation, sustainability, longevity, cohort and batch recommendation JSON routes were registered with an administrator check only until the [SEC05 review](security-boundaries-62.md) (finding SEC05-F1). They now use `RequireFreshAdmin`, as this record always stated.

## Limitations

- Authorization policies here operate on the synthetic OIDC session and role model defined in `SEC06 #82`; integration with a production IdP and fine-grained per-device RBAC claims (beyond deployment and role scoping) remain future work.
