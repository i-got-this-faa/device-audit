# Signal coverage v1

`device-audit.signal-coverage.v1` is an optional structured object attached to
device state (`DeviceStateV1.signal_coverage`) and persisted health/prediction
assessment records (`PredictionHistoryRecordV1.signal_coverage`). It reports
which assessment signal groups were actually evaluated versus expected, and an
explicit reason for every missing group.

Go types: `packages/contracts/signal_coverage_v1.go`.
JSON Schema: `packages/contracts/signal-coverage-v1.schema.json`.
Shared vectors: `packages/contracts/fixtures/signal-coverage/v1-vectors.json`.

`PredictionV2` (`device-audit.prediction.v2`) is intentionally untouched by
signal coverage: probabilistic model forecasts continue to fail closed to
`unknown` with null probability and horizon rather than zero-filling missing
features or missing baseline windows.

## Shape

```json
{
  "schema_version": "device-audit.signal-coverage.v1",
  "evaluated_groups": ["hardware_wear", "operational_pressure"],
  "expected_groups": ["hardware_wear", "operational_pressure", "fault_history", "model_forecast"],
  "missing_groups": [
    {
      "group": "fault_history",
      "reason": "baseline_building",
      "detail": "current 1/7d, baseline 0/21d"
    },
    {
      "group": "model_forecast",
      "reason": "feature_vector_incomplete"
    }
  ]
}
```

## Signal groups

- `hardware_wear`: graded battery or storage wear/failure counters under
  `condition-rules.v1`.
- `operational_pressure`: graded sustained CPU, memory, thermal, GPU, or
  volume-capacity pressure under `condition-rules.v1`.
- `fault_history`: classified 7-day vs 21-day fault recurrence windows.
- `model_forecast`: evaluated probabilistic failure model over a complete CT03
  feature window.

## Missing reasons

- `not_reported`: the sample or source omitted the required block.
- `sensor_unavailable`: sensors were attempted or present without any graded
  reading.
- `baseline_building`: the 7-day current or 21-day baseline fault window is not
  yet sufficiently sampled.
- `insufficient_samples`: observations exist but have not reached the sustained
  window sample minimum.
- `model_unavailable`: no approved, verified model was available for scoring.
- `feature_vector_incomplete`: feature history has not met model completeness
  requirements (no zero-filling).
- `stale_evidence`: the latest telemetry exceeded the freshness threshold or was
  ahead of the evaluation clock.
- `not_applicable`: the group does not apply to this hardware class.

## Invariants

- `expected_groups` is a non-empty array of unique signal group identifiers.
- `evaluated_groups` and `missing_groups` are non-null arrays (never `null`).
- Go's `SignalCoverageV1.Validate` enforces that `evaluated_groups` and
  `missing_groups` form an exact partition of `expected_groups`: no group may
  appear in both, no group may be repeated, and every expected group must be
  either evaluated or listed in `missing_groups` with a valid reason.
- `detail`, when present, is a non-blank single-line note up to 160 Unicode
  code points without control characters.
