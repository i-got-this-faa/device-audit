# Fleet reliability v1

The request defines a half-open window of 1 to 3,660 whole UTC days. Set
`baseline_window` to null to compare against other devices in the current
filtered fleet. An explicit baseline uses the same filters
in an earlier, non-overlapping window. Filters are ANDed. Component filters
must match together on one component. An exact year is mutually exclusive
with year bounds. Group and network segment identifiers use exact matches.

The report contains filtered fleet totals and cohorts sorted by maker, model
and year. Fields outside a cohort's grouping carry an empty model or year zero.
Totals count distinct devices across the window and device-days across layers.
`missing_metadata_devices` counts distinct filtered devices with at least one
day missing the requested grouping fields. Component grouping also counts
devices with unclassified components among the selected components. A device
can have both classified and unclassified days, or appear in several cohorts,
so the fleet total counts distinct devices across cohorts.

Each evidence layer uses the days on which that layer was evaluated. The
`any_issue` metric uses the union of evaluated days and validated device telemetry days, and counts
the union of issue days across layers. A telemetry day alone establishes
observation coverage without establishing that any particular layer was
evaluated. A component cohort uses only component-attributed evaluations,
combined once per layer and day per device even if multiple components match.
A device cohort uses device evaluations. An issue device-day records at least
one qualifying finding, even when findings repeat. Affected-device share is
the fraction of observed devices with at least one qualifying issue. Without
coverage, estimates and their intervals are null. With coverage, an issue
count of zero has a positive upper confidence bound.

Rate intervals are equal-tailed 95% Garwood Poisson limits per 1,000 observed
device-days, with Byar's approximation above 32 issue-days. Share intervals
are 95% Wilson score limits. Both are descriptive and can understate
uncertainty with repeated or correlated device-days. Layer mix and ascertainment
can differ across fleets. Rates do not adjust for equipment assignment or usage.

Ranking requires both a minimum number of **observed** distinct devices and
observed device-days in the any-issue metric. Rankings use the exact any-issue
rate and break ties by ascending cohort key in both directions. Monthly trends
use independently gated calendar-month buckets clipped to the request window,
including empty buckets. Top failure categories count issue device-days per
layer and category, limited to five. A day can contribute to several categories.

## Hardware breakdown and wear projections

`fleet_breakdown` (for the filtered fleet) and each cohort's `breakdown` have
`hardware` and `wear`. A `hardware` entry counts the device-days on which any
layer reported an issue in one category, the distinct devices affected, and
its `causes`. A cause is the condition-rules.v1 signal that raised a wear or
load issue (for example `battery_health`, `percentage_used`, `memory_pressure`)
or the layer for the other layers (`model_failure_forecasts` gives
`model_forecast`, recurrent faults `recurrent_fault`, diagnostics
`diagnostic_failure`). One device-day can carry several causes, so cause counts
can sum to more than the category count. Entries are ordered by most issue
days, then name.

`wear` projects two gauges from each device's daily readings in the current
window: `battery_health` (lowest full-charge share of design capacity) and
`storage_endurance_used` (highest NVMe rated endurance used). The replacement
thresholds are the condition-rules.v1 critical bounds, 60% and 100%. A device
is measured when it has two readings at least 14 days apart. Its rate is the
least-squares slope of its readings, and its time to the threshold assumes
that rate continues. A device already past the threshold counts as 0 months.
A device that is not wearing, or would take longer than the 60-month horizon,
counts as beyond the horizon. Medians are over all measured devices with
beyond-horizon devices sorted last, so `median_months_to_threshold` is null
when at least half of them are beyond it. A gauge needs `min_cohort_devices`
measured devices for `complete`; otherwise every median is null. These are
straight-line extrapolations, not calibrated failure dates. Component cohorts
carry no wear readings, because readings are device-level.

Fleet and peer comparisons also require both samples to pass the same gates.
Current references exclude all devices enrolled in the focal cohort during the
window. Historical fleet references can include their earlier days. Peers pool
current device-days from the same known hardware class and manufacture year
strata, restricting both samples to strata with observed days on each side.
A ratio of at least 2 or at most 0.5 plus non-overlapping rate intervals flags
an elevated or reduced rate respectively. A zero reference rate leaves the
ratio null. With a zero reference rate, separated intervals can still flag
an elevated cohort rate. Otherwise the direction is undetermined. Treat these flags as exploratory
because they lack a multiple-comparison adjustment.

The computation expects enrollment days and point-in-time inventory already
resolved for a trusted deployment. It consumes explicitly evaluated layers
and corroborated, classified findings. Callers resolve coverage and inventory
attribution before aggregation. The report carries no device or component IDs.
