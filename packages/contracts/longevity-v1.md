# Longevity estimate v1, LIF03 #122

This document records methodology `device-longevity.v1`. It estimates one
device's remaining life from the trend of its stored health predictions and
its diagnostic outcomes. Remaining life is a duration in hours (and months)
from the newest prediction used, never a calendar failure date. Past the
horizon that the evidence supports, only a lower bound is given.

Go types are in `longevity_v1.go`, the evaluator is
`packages/lifecycle/longevity.go` and the route is in
`internal/controller/longevity.go`.

This is not a calibrated remaining-life model. It extrapolates the active
prediction model's own failure probabilities under stated assumptions, and its
bounds have nominal, not measured, coverage.

## Request

```
POST /console/api/devices/{id}/longevity-estimates   (administrator)
```

`device-audit.longevity-estimate-request.v1` has exactly `schema_version`,
`methodology_version`, `device_id`, `window_start` and `window_end` (RFC 3339).
The window is `window_start <= as_of < window_end`, at most 180 days; stored
times have microsecond precision and the echoed window is truncated to it. The
device must be enrolled (otherwise 404), and the path device must equal
`device_id`. A malformed, reversed or oversized window, an unknown field or a
query string is refused with 400 `invalid_request`. Nothing is stored.

## Evidence

- **Usage trend.** The device's stored prediction history records in the
  window, read through the same integrity checks as
  [prediction history](prediction-history-v1.md) (a broken evidence or model
  reference gives 500). The health model turns the device's signed usage and
  SMART telemetry into a failure probability `p` over `horizon_hours`, so usage
  enters only through those predictions. At most 4096 records are read.
- **Diagnostic trend.** The device's diagnostic assignments that reached a
  terminal state (`terminal_at`) in the window, counted as `succeeded` and
  `other_terminal`. As in lifecycle-policy.v1, a succeeded result shows only
  that a bounded probe ran and returned signed evidence; its content is not
  read.

A record counts as a point when its health is `healthy`, `degraded` or
`critical` with a probability, a horizon and model provenance. `unknown`
records are counted but not used.

## Calculation

Each point i gives a constant hazard over its horizon,
`λᵢ = −ln(1 − pᵢ) / horizon_hoursᵢ` (per hour). With `tᵢ` the hours from the
newest point (so `tᵢ <= 0`), an ordinary least-squares line `λ(t) = a + b·t`
is fitted. `s` is the residual standard deviation (n − 2 degrees of freedom)
and `se_a`, `se_b` the standard errors of `a` and `b`.

Remaining life `T_q` at failure quantile `q` solves the cumulative hazard
`a·T + b·T²/2 = −ln(1 − q)`, with the hazard floored at zero, so
`T_q = 2c / (a + √(a² + 2bc))` with `c = −ln(1 − q)`. When the cumulative
hazard never reaches `c` (zero or falling hazard), `T_q` is unbounded.

| Output | q | Intercept | Slope |
| --- | --- | --- | --- |
| lower bound | 0.1 | max(0, a + 2·se_a) | b + 2·se_b |
| point (median) | 0.5 | max(0, a) | b |
| upper bound | 0.9 | max(0, a − 2·se_a) | b − 2·se_b |

The bounds therefore have a nominal coverage of 0.8 under the model's own
assumptions (constant hazard within each horizon, a linear hazard trend, two
standard errors on each parameter). This coverage is not empirically
calibrated, and `nominal_coverage` says only that.

**Supported horizon.** `supported_horizon_hours` = trend span (first to newest
point) + the newest prediction's `horizon_hours`. Extrapolating a trend further
than it was observed, plus what the model itself forecasts, is not supported.

- `complete`: the upper bound is within the supported horizon. Low, point and
  high are all reported.
- `horizon_limited`: the upper bound is beyond it. Only
  `low = min(lower bound, supported horizon)` is reported; point and high are
  null. It reads as "at least this long", never as a date.

Months are hours / 730.5 (365.25 days × 24 / 12). A hand calculation and the
evaluator must agree within `|actual − expected| <= 1e-9 × max(1, |expected|)`.

## Insufficient evidence

Any of these reasons gives `status: insufficient_evidence`. The remaining life,
supported horizon and coverage are then null, and `reasons` is sorted:

- `methodology_incompatible`: the request names another methodology
- `history_exceeds_bound`: more than 4096 records in the window
- `latest_prediction_not_current`: the newest record in the window is unknown or expired at evaluation time
- `trend_points_insufficient`: fewer than 3 points
- `trend_span_insufficient`: points span less than 72 hours
- `trend_gap_exceeds_bound`: a gap between consecutive points is more than half the span
- `model_changed_in_window`: points come from more than one model (version and SHA-256); predictions from different models are not one trend
- `probability_saturated`: a point has `p = 1`, an unbounded hazard
- `trend_inconsistent`: the residual standard deviation exceeds the mean hazard, so the history contradicts any single trend
- `diagnostic_corroboration_missing`: the newest point is not `healthy`, or the hazard rises by more than two standard errors, and no diagnostic succeeded in the window

The trend summary (points, span, model, fit and standard errors) is reported
whenever it was computed, so the reason can be checked.

## Lifecycle v2 projection

`LongevityEstimateV1.LifecycleV2()` maps a `complete` estimate onto lifecycle
v2 `LongevityV2` months, with `confidence_probability` set to the nominal
coverage 0.8. Lifecycle v2 cannot express a lower bound alone, so
`horizon_limited` and `insufficient_evidence` both map to
`insufficient_evidence` with null quantities. Lifecycle recommendations
(LIF01 #46) do not call this yet and still report `longevity_not_assessed`.
