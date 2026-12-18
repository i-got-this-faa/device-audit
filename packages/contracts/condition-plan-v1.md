# Condition plan v1 (`device-audit.condition-plan.v1`)

The condition plan gives a device action and per-part actions for each
unrevoked device. It uses measured condition and device age only, so it works
before a prediction model is approved and before diagnostics run. The policy
is `condition-policy.v1`. Its thresholds are provisional review choices, not
calibrated economics. Every action needs an administrator's review. Go types
are in `condition_plan_v1.go`; the policy is `packages/lifecycle/condition_plan.go`.

```
GET /console/api/condition-plan[?group_id=<group>][&manufacturer=<name>]   (viewer)
```

Each filter appears at most once and must not be empty. `group_id` uses the
inventory group ID pattern. `manufacturer` matches the inventory value exactly.
The answer lists every group and manufacturer in the scanned fleet, so a
console can offer them as filters. The controller scans at most 20 pages of
100 devices. `partial` is `true` when the fleet is larger.

## Evidence

- Condition comes from the device's latest retained sample. A sample without a
  condition block gives `insufficient_evidence` with `condition_not_reported`.
  A fixture sample gives `insufficient_evidence` with `fixture_telemetry`.
  Fixture data is never evidence.
- Part findings are condition-rules.v1 hardware-wear findings for batteries,
  storage and memory. A critical finding gives part action `replace`. A
  degraded finding gives `monitor`.
- The latest sample's thermal throttle gives part `cpu` action `repair` (the
  cooling) at 25% or more. It gives `monitor` at 1% or more.
- Age counts months from 1 July of the inventory acquisition year. If that is
  absent, it counts from the manufacture year. `age_source` names the year
  used. `age_months` is `null` when neither year is recorded.
- `component_id` uses inventory catalogue IDs (`storage:disk-0`, `battery:0`,
  `memory`, `cpu`).

## Device action

| Condition | `action` |
| --- | --- |
| No usable condition | `insufficient_evidence` |
| A part to replace and age at least 60 months | `replace` |
| A part to replace | `upgrade` (replace the part) |
| Cooling to repair | `repair` |
| Otherwise | `retain` |

## Priority and order

- `urgent`: a part crossed a critical threshold (`replace` or `repair`).
- `watch`: a part to monitor, or age at least 60 months.
- `none`: otherwise.

`score` (0 to 100) ranks devices within a priority. Each part to replace or
repair adds 30 points. Each part to monitor adds 10. Each six months of age
adds 1 point, at most 20. Devices are ordered by priority, then by score
(highest first), then by device ID.

`reasons` uses these codes: `condition_not_reported`, `fixture_telemetry`,
`part_critical`, `cooling_critical`, `part_degraded`, `age_limit_reached`,
`age_unknown`.
