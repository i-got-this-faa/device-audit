# Fleet replacement budget calculator (#378)

The read-only Go calculator in `packages/lifecycle` compares whole-fleet
replacement with a plan based on existing device lifecycle actions.
It does not run any action, forecast failure, collect retail offers or
perform currency conversion. The console connection is described below.

- All device amounts must be normalized to the chosen currency's minor
  units before entering the calculator; a quote can provide a low/high range.
- The percentage uses the full selected cohort. Unknown recommendations
  are reported separately rather than counted as retain or replace.
- Whole-device replacements do not also incur part costs. Repair and upgrade
  plans cost the listed components; keep means no planned capital outlay
  during the comparison cycle, not zero lifetime cost.
- An incomplete scenario reports a known subtotal and the unpriced device
  IDs, not an apparent total. Avoided gross outlay is only calculated when
  both scenarios are complete. It does not account for resale, disposal
  or an accounting loss.
- Shared replacement quotes cancel when comparing the two scenarios.
  Different repair and replacement quotes are otherwise allowed to vary
  across their stated range.

Run `go test ./packages/lifecycle -run ReplacementBudget` for the focused
coverage. The fixture covers partial quotes, different decisions,
deduplication, currency mismatches, zero costs and overflow.

The administrator console at `/console/replacement-budget` reads the
selected devices' saved lifecycle inputs and reruns the existing deterministic
recommendation. It excludes revoked devices and devices reporting fixture data.
Use up to 100 active device IDs on larger deployments; the planner does not
silently truncate. Configure replacement assumptions for the cycle, or keep
the saved per-device costs when they use the selected currency. If both
disposal and resale estimates are supplied, the report also estimates net
outlay. Device-level recommendations link back to Lifecycle. The CSV
documents the estimate in minor currency units.

This does not automatically use unverified shopping listings or convert
currencies. Use vetted supplier quotes in the Lifecycle cost fields.
