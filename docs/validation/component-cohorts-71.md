# Component Failure Cohort Aggregation Validation (#71)

This note records the contract, unit, and PostgreSQL integration verification
for issue `#71` (`FLEET01`: *Aggregate deduplicated component failure cohorts
across devices*).

## Implemented Boundary

- Contract: [component-cohorts-v1](../../packages/contracts/component-cohorts-v1.md)
  (`device-audit.component-cohorts-request.v1` and
  `device-audit.component-cohorts.v1`) with strict unknown-field rejection,
  bounded non-overlapping baseline/current windows, nullable rate preservation,
  and projection to `lifecycle-v2` `ComponentTrendV2` entries via
  `LifecycleV2ComponentTrends()`.
- Pure evaluator: `lifecycle.AggregateComponentCohorts` in
  `packages/lifecycle/cohorts.go` groups failures strictly by durable
  `(component_type, component_model)` (and optional `group_id` or
  `network_segment_id`) observed at or before window end, deduplicates repeated
  reports by `(window, device_id, component_id, evidence_sha256)` while
  preserving cross-duplicate `ManifestID`/`AssignmentID`/`PredictionID`
  provenance, separates `shared_failure` (`>= 2` distinct devices) from
  `isolated_incident` (`1` device) and `no_failures`, excludes failed
  diagnostic probes (`state != succeeded`), and surfaces missing inventory,
  missing group/segment IDs, missing component `model` values, and ambiguous
  multi-component matches in `denominators` without inventing fleet trends.
- Controller & HTTP API: `(*PostgresRepository).AggregateComponentCohorts` and
  `POST /console/api/fleet/component-cohorts` (admin-only, CSRF/Origin-checked,
  read-only aggregation) in `internal/controller/component_cohorts.go`, wired on
  `DeviceStateService` in `internal/controller/device_state.go`.

## Executed Checks

All checks were run in the `issue-71` worktree against PostgreSQL with `-race`:

- `go test -v ./packages/contracts`
- `go test -v ./packages/lifecycle`
- `go test -race -v -run TestComponentCohorts ./internal/controller`
- `make check`, `make cross-build`, and `make database-check`
