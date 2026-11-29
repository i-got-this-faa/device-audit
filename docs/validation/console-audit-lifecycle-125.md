# Console Audit Report & Lifecycle Workspace Validation (#125)

This note records the server-rendered template, database persistence, role-based
access control, and Playwright Chromium verification for issue `#125` (`WEB09`:
*Inspect audit reports and edit validated lifecycle inputs*).

## Implemented Boundary

- Persistence & schema (`019_lifecycle_inputs.sql`): stores validated per-device
  `cost_age` inputs (`currency`, `age_months`, `repair_cost`, `upgrade_cost`,
  `replacement_cost`), sustainability scenario inputs (`scenario_action`,
  `device_class`, `part_category`, `grid_region`, `horizon_months`,
  `current_energy_kwh_per_year`, `replacement_energy_kwh_per_year`), stored audit
  evidence IDs, and `longevity_window_days` in `device_lifecycle_inputs`.
- Controller adapter (`internal/controller/lifecycle_console.go`): implements
  `webconsole.LifecycleConsole` via `(*PostgresRepository).ConsoleLifecycle(auditPub, factors)`,
  executing live `RecommendLifecycle`, `AssessSustainability`, `EstimateLongevity`,
  and `VerifyAuditManifest` checks without caching stale verification verdicts
  or synthesizing missing sustainability factors.
- Console routes (`apps/web-console/lifecycle.go`, `internal/controller/auth/auth.go`):
  - `GET/POST /console/devices/{device}/lifecycle`: administrator-only CSRF/Origin
    protected workspace with `303 See Other` PRG redirects preserving saved inputs
    across refreshes and controller restarts, itemized `400` validation preserving
    submitted text without mutating durable state, explicit `insufficient_evidence`,
    `Not assessed`, `horizon_limited`, conservative interval bounds, and `80% nominal
    coverage` semantics without coercing null outputs to zero.
  - `GET /console/audit-manifests` and `GET /console/audit-manifests/{manifest}`:
    administrator-only inspection of signed audit manifests, basis metadata
    (model version/digest, methodology version, SHA-256), anchor status,
    `integrity_only` + `endpoint_truthfulness = not_established` boundaries, and
    actionable `digest_mismatch`/`invalid_signature` verification failures.
  - Non-admin viewer requests to `/console/devices/{device}/lifecycle`,
    `/console/audit-manifests`, `/console/audit-manifests/{manifest}`, and POST
    mutations receive `403 Forbidden` with explicit access-denied HTML views.

## Executed Checks

All checks were run in the `issue-125` worktree with real PostgreSQL and Chromium:

- `go test -v ./apps/web-console`
- `go test -race -v -run "TestConsoleLifecycle|TestSaveLifecycleClear" ./internal/controller`
- `go test -race -v -run "TestConsoleLifecycle|TestPostgresStoreLifecycle" ./internal/controller/auth`
- `make browser-check` (`TestConsoleBrowser` + `apps/web-console/tests/browser.mjs` in Chromium)
- `make lint`, `go test -race ./...`, `make fake-check`, `CGO_ENABLED=0 make cross-build`, `make database-check`, and `make contract-check`
