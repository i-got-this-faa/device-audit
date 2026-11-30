# API reference and requirement-to-evidence traceability, DOC07 #146

Record for [issue #146](https://github.com/i-got-this-faa/device-audit/issues/146).
The reference is [`docs/operations/api-reference.md`](../operations/api-reference.md).
The traceability table is in [requirements](../requirements.md#requirement-to-evidence-traceability-doc07-146).
The README gained a "Status and limits" section. No handler behavior changed.

## Plan and acceptance mapping

| Step | Acceptance item | Done by |
| --- | --- | --- |
| 1. List every route registered by production code, with listener, role, body limits and status codes read from each handler | API examples cover authenticated request/response schemas, pagination, error states and version compatibility | Route tables in the reference |
| 2. Write the shared rules once: listeners, authentication kinds, CSRF/Origin and fresh-administrator rules, plain-text and JSON error shapes, deployment scope, pagination, version compatibility | Same | The Authentication, Conventions and Version compatibility sections |
| 3. Add examples for the fixture API, health, session, role bindings, device pages with pagination and every error state of those routes, and revocation | Same | `api-request` and `api-example` blocks |
| 4. Make the reference fail the build when it drifts: scan registered routes both ways, require listener, auth and evidence cells, and execute each example against the real handlers | ...and are checked against released handlers | `internal/controller/api_reference_test.go` |
| 5. Run every route in-process and hold each row's `executed:` status list to exactly what ran; keep `listed` only for what did not run | Same | `api_reference_sweep_test.go`, evidence column |
| 6. Add one traceability row for each of RQ-01 to RQ-11 with task issues, evidence records and what the evidence does not show, and fail the build on a missing row or dead link | Each RQ links to task and evidence | `docs/requirements.md`, `docs/traceability_test.go` |
| 7. Add a README section that separates fixtures, unsupported platforms and model, privacy and chain limits, and states that nothing implements a patent or gives legal coverage; test the required topics and a denylist of affirmative claims | README distinguishes fixtures, unsupported platforms and model/privacy/chain limits and makes no implemented-patent or legal-coverage claim | `README.md`, `docs/traceability_test.go` |
| 8. Record the run, the limits and the untested paths | Definition of done | This file |

Dependencies #65, #58 and #72 are closed, so no blocker issue was needed.

## What was run (30 Nov 2026)

Linux container, Go 1.27.4, PostgreSQL 16 on loopback.

| Check | Result |
| --- | --- |
| `go test ./internal/controller -run TestAPIReference` with `TEST_DATABASE_URL` | pass: 2 route tests, 21 body-compared examples, and a sweep that ran 90 of 91 routes |
| Same without a database | the database examples and the sweep skip; the route tests and the 6 no-database examples pass |
| `go test ./docs` | passes |
| Mutations: remove a route row; edit an example body; rename an `RQ` row | each fails the matching test |

## What the sweep proves and does not

- Proves: for 90 routes, the exact set of statuses each answered in this run
  (`401`, `403` and `302` refusals from the real middleware, `400`/`404`
  error paths, and a seeded `200` for most reads), that each is documented in
  the row, and that no `listed` row ran.
- Does not prove: any body except the named examples; the success path of the
  POST routes the sweep drove only to `400` (lifecycle, sustainability,
  longevity, cohorts, evidence, manifests, models, retirement, removal,
  inventory, references, enrollment); any accepted mesh envelope, update,
  diagnostic result or rotation; `GET /auth/login`, which needs a reachable
  identity provider.
- Mesh routes ran through the real mesh mux with a recorded peer key, as the
  existing mesh tests do, not over Tailcat.
- Sessions are created directly in the test database, not through OIDC.
- TLS enforcement on enrollment, admission-limiter overload bodies, export
  downloads in a browser and the byte limits named in prose were not run.
- The reference describes main on this date. It is not a statement about a
  release candidate or deployed controller.
