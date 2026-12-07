# NVMe Health Log Study (`nvme-health-7d.v1`), #355

## Purpose and honest dataset gate

This study defines the partition protocol, label semantics, and predeclared
evaluation policy (`models/evaluation/ml05-nvme-policy.json`, `ml05-nvme.v1`)
for predictive NVMe failure modeling over the frozen 21-feature
`nvme-health-7d.v1` contract (#353).

**Data-collection gate (no fabricated labels):** As of 7 December 2026, no
public, redistributable dataset provides longitudinal daily observations of
all 10 NVMe SMART / Health Information log page `02h` counters
(`percentage_used`, `available_spare_percent`, `media_errors`,
`unsafe_shutdowns`, `power_on_hours`, `temperature_c`,
`critical_warning_flags`, `warning_temperature_minutes`,
`critical_temperature_minutes`, `error_log_entries`) together with verified
7-day replacement/failure labels:

| Public candidate reviewed | Coverage gap | Why not used as a drop-in substitute |
| --- | --- | --- |
| Backblaze SSD Drive Stats | SATA SSD SMART attributes (`smart_*`) | Lacks NVMe log page `02h` fields (`critical_warning_flags`, thermal minutes, `error_log_entries`); SATA SSD wear/controller semantics differ from NVMe. |
| Alibaba SSD Dataset (FAST '20) | Datacenter SATA/NVMe vendor-specific SMART IDs | Vendor-specific datacenter attributes rather than standardized NVMe `02h` thermal timers and error-log counts; datacenter workloads do not qualify consumer laptops. |

Because fabricating synthetic failure labels to pass ML05 is strictly forbidden,
`partitions.json` records `status: "awaiting_labeled_dataset"` with zero
labeled events. `evaluation.evaluate_report` fails closed with `status: "blocked"`
(`labels_unavailable` and `insufficient:*`) until a real labeled NVMe dataset
(or consented fleet failure log) satisfies `minimum_evidence` under
`ml05-nvme.v1`.

## Label definition and partitioning rules

When a labeled NVMe study archive is pinned:

1. **Label:** `failure = 1` iff a verified physical drive failure or
   fault-driven replacement occurs in `(anchor, anchor + 7 days]` (168-hour
   horizon). Planned refresh or retirement is not a failure label.
2. **History:** Exactly 7 complete UTC calendar days (`[anchor - 6 days, anchor]`)
   preprocessed solely through `device_audit_models.features.compute` for
   `nvme-health-7d.v1`. Incomplete vectors are excluded and never zero-filled.
3. **Device-clustered chronological splits:** Devices are hashed with
   `device-audit.ml01.nvme-health.v1` into disjoint cohorts (`train` 0..6999,
   `validation` 7000..8499, `test` 8500..9999) with purged 7-day boundary gaps
   so no drive ever appears across splits and no future failure leaks across
   anchor boundaries.
4. **Representativeness limits:** Any datacenter or single-vendor NVMe cohort
   cannot claim general consumer-laptop qualification on its own; physical
   endpoint resource measurements on the target hardware class remain a
   separate gate (`check_resources`).
