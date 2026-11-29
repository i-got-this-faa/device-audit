# Component Cohorts v1 Contract (`component-cohorts-v1`)

`component-cohorts-v1` defines the additive wire contract for issue `#71`
(`FLEET01`): cross-device component failure cohort aggregation with explicit
time windows, durable inventory metadata (`inventory-v1`), deduplicated
evidence provenance, and inspectable denominators.

## Boundary and Guarantees

- `device-audit.component-cohorts-request.v1` specifies half-open evaluation
  windows (`[window_start, window_end)` and optional prior non-overlapping
  `[baseline_window_start, baseline_window_end)`), grouping dimension
  (`component`, `group_and_component`, or `segment_and_component`), and optional
  scope filters (`group_id`, `network_segment_id`, `component_type`,
  `device_ids`, `min_cohort_devices`).
- `device-audit.component-cohorts.v1` outputs deterministic cohorts keyed by
  durable `(component_type, component_model)` (plus `group_id` or
  `network_segment_id` when requested).
- Cohort failure counts deduplicate repeated reports on `(device_id,
  component_id, evidence_sha256)` while keeping raw counts, deduplicated
  counts, and removed-duplicate counts inspectable in `denominators` and per
  cohort.
- A fleet trend classification (`shared_failure`) requires at least `2` distinct
  affected devices in the current evaluation window; a failure affecting only
  one device is reported explicitly as `isolated_incident`.
- Missing inventory revisions, omitted component `model` fields, omitted group
  or network segment identifiers, ambiguous multi-component matches, and failed
  diagnostic probes (`state = failed`) are never converted into synthetic
  failures or merged into unrelated cohorts. They are tallied separately in
  `denominators` and excluded from numerators.
- Nullable counts (`baseline_*`) and rates (`*_failure_rate_percent`,
  `change_percentage_points`) remain `null` whenever no baseline window was
  requested or a cohort's status is `insufficient_evidence`; missing metrics
  are never coerced to `0`.
- `LifecycleV2ComponentTrends()` projects qualifying complete cohorts into
  `lifecycle-v2` `ComponentTrendV2` entries only when both current and
  baseline windows satisfy cohort denominators and counts, preventing partial
  windows or single-device samples from inventing fleet trends.
