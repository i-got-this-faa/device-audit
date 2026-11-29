# Component Batch Recommendations v1 Contract (`component-batch-recommendations.v1`)

`component-batch-recommendations.v1` defines the read-only FLEET02 #128 output
for operator-reviewed batch maintenance and replacement recommendations. It
consumes a server-derived `component-cohorts.v1` report and records the exact
windows, thresholds, rates, recurrence days, sample coverage, evidence
citations, and uncertainty used for each cohort.

## Policy

- A shared current failure affecting at least the cohort policy's minimum of
  two devices can recommend operator-reviewed maintenance when the current
  cohort meets its minimum denominator and every inventoried cohort device has
  samples on at least two thirds of the UTC calendar days touched by the current
  window.
- Replacement additionally requires a prior baseline, at least two distinct
  evidence days in both windows, at least two affected devices in both windows,
  a current failure rate that has not decreased, and sufficient per-device
  sample coverage in both windows.
- Isolated incidents, under-sized cohorts, and under-sampled windows return
  `insufficient_evidence`. A cohort with no current failures returns `no_action`
  only when its current sample coverage is sufficient to interpret that absence.
- Rates are descriptive and policy thresholds are provisional, not calibrated
  to a fleet. Every recommendation requires operator review.
- The endpoint is read-only. It never dispatches diagnostics, executes repairs,
  or deploys packages.
- Output evidence references contain opaque evidence IDs, SHA-256 digests,
  timestamps and available manifest, assignment, or prediction provenance.
  Device identifiers and raw evidence content are not copied into this
  contract. Nullable baseline values remain null when no baseline is supplied.

The two-thirds sample-day threshold follows the provisional fault-history
coverage rule recorded for ML10 #106. Neither this rule nor the recurrence
threshold is fleet-calibrated.
