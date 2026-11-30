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
| 5. Mark every route `executed` or `listed` so the reference does not imply more than was run | Same | Evidence column and "Not checked" list |
| 6. Add one traceability row for each of RQ-01 to RQ-11 with task issues, evidence records and what the evidence does not show, and fail the build on a missing row or dead link | Each RQ links to task and evidence | `docs/requirements.md`, `docs/traceability_test.go` |
| 7. Add a README section that separates fixtures, unsupported platforms and model, privacy and chain limits, and states that nothing implements a patent or gives legal coverage; test the required topics and a denylist of affirmative claims | README distinguishes fixtures, unsupported platforms and model/privacy/chain limits and makes no implemented-patent or legal-coverage claim | `README.md`, `docs/traceability_test.go` |
| 8. Record the run, the limits and the untested paths | Definition of done | This file |

Dependencies #65, #58 and #72 are closed, so no blocker issue was needed.

## What was run (30 Nov 2026)

Linux container, Go 1.27.4, PostgreSQL 16 on loopback.

| Check | Result |
| --- | --- |
| `go test ./internal/controller -run TestAPIReference` with `TEST_DATABASE_URL` | both route tests and all 21 examples pass |
| Same without a database | the database examples skip; the route and no-database examples pass |
| `go test ./docs` | passes |
| Mutation: remove a route row | `TestAPIReferenceListsEveryRegisteredRoute` fails and names the route |
| Mutation: change `"latest": null` in an example | the console examples fail with a diff |
| Mutation: rename an `RQ` row | `TestEveryRequirementLinksTaskAndEvidence` fails |

## Not run or not shown

- 8 of 91 routes are `executed`; the rest are `listed`. Their statuses and
  messages were read from the code and nothing fails if they change, only if
  the route disappears.
- No mesh route was called. They need a tunnel, an admitted peer and signing
  keys; see the mesh and enrollment tests for those behaviors.
- Sessions in the examples are created directly in the test database. The
  OIDC redirect and a real identity provider were not exercised.
- TLS enforcement on enrollment, admission-limiter overload bodies, export
  downloads in a browser and every byte limit named in prose were not run.
- The reference describes main on this date. It is not a statement about a
  release candidate or deployed controller.
