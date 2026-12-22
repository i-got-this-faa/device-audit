# Condition plan v1 (`device-audit.condition-plan.v1`)

The condition plan gives a device action and per-part actions for each
unrevoked device. It uses measured condition and device age only, so it works
before a prediction model is approved and before diagnostics run. The policy
is `condition-policy.v1`. Its thresholds are provisional review choices, not
calibrated economics. Every action needs an administrator's review. Go types
are in `condition_plan_v1.go`; the policy is `packages/lifecycle/condition_plan.go`.

```
GET /console/api/condition-plan[?group_id=<group>][&manufacturer=<name>][&horizon=YYYY-MM-DD][&currency=INR|USD|GBP|EUR]   (viewer; currency: admin)
```

A priced plan, one with `currency`, includes saved lifecycle costs, so it
needs an administrator, like the Lifecycle view; a viewer gets `403`.

Each parameter appears at most once and must not be empty. `horizon` is the
UTC date that wear is projected to. It must fall between today and five years
ahead. The default is 31 March at the end of the next Indian financial year
(1 April to 31 March). For example, in December 2026 the default is
2028-03-31, the end of FY 2027–28. The answer echoes it as `horizon`. `group_id` uses the
inventory group ID pattern. `manufacturer` matches the inventory value exactly.
The answer lists every group and manufacturer in the scanned fleet, so a
console can offer them as filters. The controller scans at most 20 pages of
100 devices. `partial` is `true` when the fleet is larger.
`inventory_unreadable` counts scanned devices whose stored inventory could not
be read. Their group, vendor and age are unknown, so a plan filtered by group
or manufacturer, and its budget, may leave them out. Each device entry carries
`device_name` when the device has a memorable name in `device_names` (omitted
when unnamed); display metadata only, never part of signed payloads.

## Evidence

- Condition comes from the device's latest retained sample. A sample without a
  condition block, or with one that measures no wear or throttle value and has
  no wear trend, gives `insufficient_evidence` with `condition_not_reported`.
  A fixture sample gives `insufficient_evidence` with `fixture_telemetry`.
  Fixture data is never evidence, and daily wear trends use only endpoint
  samples.
- Part findings are condition-rules.v1 hardware-wear findings for batteries,
  storage and memory. A critical finding gives part action `replace`. A
  degraded finding gives `monitor`.
- The latest sample's thermal throttle gives part `cpu` action `repair` (the
  cooling) at 25% or more. It gives `monitor` at 1% or more.
- Wear trends come from the daily wear gauges of the fleet reliability rollup.
  `battery_health` is the lowest battery's full-charge share of its design
  capacity. `storage_endurance_used` is the highest NVMe rated endurance used.
  The rollup covers closed UTC days. The plan reads the last 180 days. A gauge
  needs at least two readings 14 days apart. A least-squares line through the
  readings gives `per_month` (signed, in percentage points) and `at_horizon`,
  the value at the end of the horizon day (never below 0). `crosses_on` is the
  UTC date that the line reaches `threshold` (60% battery health, 100% drive
  endurance). It is set only when the gauge is not yet past the threshold and
  the date falls on or before the horizon. `component_id` names the part with
  the worst current reading. `wear_history` is `false` when the controller has
  no rollup store. In that case no projection is attempted.
- When a trend crosses by the horizon and the part has no critical finding, the
  part gets action `replace` with `status: "projected"`. This replaces a
  `monitor` entry for the same reading.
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
| A projected part and age at least 60 months at the horizon | `replace` |
| A projected part | `upgrade` |
| Otherwise | `retain` |

## Priority and order

- `urgent`: a part crossed a critical threshold (`replace` or `repair`).
- `planned`: a part's wear trend crosses its threshold by the horizon.
- `watch`: a part to monitor, or age at least 60 months.
- `none`: otherwise.

`score` (0 to 100) ranks devices within a priority. Each part to replace or
repair adds 30 points. Each projected part adds 20. Each part to monitor adds
10. Each six months of age
adds 1 point, at most 20. Devices are ordered by priority, then by score
(highest first), then by device ID.

`reasons` uses these codes: `condition_not_reported`, `fixture_telemetry`,
`part_critical`, `cooling_critical`, `wear_projected`, `part_degraded`, `age_limit_reached`,
`age_unknown`.

## Budget

When the request names a `currency`, each listed device gets a `cost` and the
plan gets a `budget`. Without a currency, neither field is present. The
controller prices only from data it already stores. It never calls a price
provider. Amounts are integer minor units (paise, cents) of the currency.

A `replace` device gets one `device` line, the saved replacement cost, which
covers all of its work. Every other device gets a line for each piece of
planned work, whatever its action, so a repair does not hide a part
replacement and an upgrade does not hide a repair:

| Planned work | Cost line |
| --- | --- |
| Each part to replace (critical or projected) | The part's kind (`battery`, `storage`, `memory`): the stored market price of the component's public part number |
| Part replacements with one unpriced, saved upgrade cost present | `upgrade`: the saved upgrade cost, instead of the part lines |
| Cooling repair | `cpu`: the saved repair cost |
| No part to replace or repair (`retain`, `insufficient_evidence`) | none |

- Saved costs are the device's lifecycle inputs, used only when they were saved
  in the requested currency. They include whatever labour and tax the operator
  chose.
- A stored market price is the low-to-high bracket from Part prices for the
  component's manufacturer and part number in the currency's market. It is used
  only when it is in that currency, has a range, is not stale, and was checked
  within the last 30 days. It covers the retail part only: no labour, tax or
  shipping.
- A line without a price has `low_minor` and `high_minor` set to `null` and an
  `unpriced` reason: `no_saved_cost`, `no_part_number`, `no_part_price`,
  `outdated_part_price` or `part_prices_off`.
- A device's `cost` sums its priced lines. `complete` is `false` when any line
  is unpriced, so the sum is then a known subtotal.

`budget` totals the listed devices, after the group and manufacturer filters:

- `total` and the slices `by_priority`, `by_group`, `by_manufacturer` and
  `by_kind` each give `devices` (with at least one cost line), `low_minor`,
  `high_minor` and `unpriced_lines`. A device counts once in each slice it has
  lines in. An empty `key` in `by_group` or `by_manufacturer` means the
  inventory does not name one. Priorities are in priority order; other slices
  are largest first.
- `unassessed` counts listed devices with `insufficient_evidence`. They are
  not budgeted.
- `part_prices` is `false` when Part prices are off.
- `oldest_price_check` is the oldest stored market price used, or `null`.

Reviewed installed-cost quotes are entered on the replacement budget page and
are not stored, so this budget does not use them.
