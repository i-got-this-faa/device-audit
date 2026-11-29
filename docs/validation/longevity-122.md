# LIF03 longevity estimate, 29 November 2026

Record for [issue #122](https://github.com/i-got-this-faa/device-audit/issues/122).
The methodology is recorded in
[longevity-v1.md](../../packages/contracts/longevity-v1.md).

**Result:** the controller estimates remaining life under `device-longevity.v1`
from a device's stored prediction hazard trend and diagnostic outcomes, in
hours and months from the newest prediction used, with lower, point and upper
bounds. Hand-calculated reference cases reproduce the outputs within the
declared tolerance (1e-9 relative). Sparse, stale, saturated, mixed-model and
contradictory histories give `insufficient_evidence` with null outputs. Past
the supported horizon (trend span plus the newest prediction's horizon) only a
lower bound is reported, and no output is a calendar failure date. **The model
is not calibrated**: its 0.8 coverage is nominal, and no estimate has been
checked against observed device failures.

## Acceptance

| Item | Evidence |
| --- | --- |
| Expected remaining life with the recorded methodology, trends, explicit time units and uncertainty | `longevity-v1.md`; `TestLongevityConstantHazardReference` (constant 0.01/h hazard: T_q = −ln(1 − q)/0.01), `TestLongevityRisingHazardReference` (linear hazard a = 0.03, b = 0.01/48: T_q = (−a + √(a² + 2bc))/b). Units are `hour`, months = hours / 730.5, hazards `per_hour`. The lifecycle v2 projection is checked |
| Reproducibility | `TestLongevityReproducible`: 40 points shuffled 20 times give the identical estimate. `TestLongevityEstimateReadsStoredTrendAndDiagnostics` gets the same estimate from a restarted repository |
| Sparse and contradictory histories give `insufficient_evidence` | `TestLongevitySparseAndContradictoryHistories`: empty, two points, only unknown, span under 72 h, a gap over half the span, newest unknown, newest expired, two models, p = 1, a residual spread above the mean hazard, critical without a diagnostic, methodology v2, more than 4096 records. Every output and the projection is null. An unknown record in the middle is counted and skipped |
| No precise failure date beyond the model horizon | `TestLongevityHorizonLimited`: a low hazard reports only a lower bound within the supported horizon; zero hazard reports the horizon itself as the lower bound. `TestLongevityEstimateValidateRejectsTampering`: an upper bound beyond the supported horizon, a point with `horizon_limited`, unordered bounds, months not following from hours, a coverage claim other than the nominal 0.8 and outputs beside reasons are all rejected |
| Refusals | `TestLongevityRefusals`: wrong schema, empty device, reversed, zero or over-180-day window, malformed methodology, missing evaluation time, a record outside the window |
| Controller route (PostgreSQL) | `TestLongevityEstimateReadsStoredTrendAndDiagnostics`: four stored predictions from a promoted model over 72 h, newest degraded. Without a diagnostic: `diagnostic_corroboration_missing`. After a real device-signed diagnostic result: counted as succeeded, estimate `horizon_limited` within 72 + 168 h; a window ending before the result does not count it. After the newest prediction expires: `latest_prediction_not_current`. Unknown device 404, empty history `trend_points_insufficient`; anonymous 401, viewer 403, path/body mismatch, query, missing fields and an oversized window 400 |

Run on 29 November 2026, Linux amd64, Go 1.27.1, PostgreSQL 16:
`make check` and `make cross-build`.

## Not done

- No calibrated remaining-life model and no failure labels exist. The bounds
  extrapolate the active health model's probabilities under a linear-hazard
  assumption; their coverage has not been measured.
- With the 168-hour health model and a 31-day trend, the supported horizon is
  about five weeks, so most healthy devices get only a lower bound. That is the
  intended behaviour, not a defect.
- Usage enters only through the health model's telemetry features. There is no
  separate usage-intensity factor.
- Diagnostic content is not interpreted; a succeeded diagnostic only
  corroborates that a bounded probe ran.
- Lifecycle recommendations (LIF01 #46) still report `longevity_not_assessed`.
- There is no console page for estimates and no fleet aggregation (FLEET01 #71).
- The contract ships in this PR rather than a separate contract PR. It is
  additive: new types and a new route, no change to existing wire shapes.
- Prediction history is read in 31-day chunks, each in its own read snapshot.
  Records are append-only, so this cannot mix states, but a record written
  during the read may or may not be included.
