# Component condition v1

`device-audit.condition.v1` is an optional `condition` object inside
telemetry v2. It carries the condition counters an endpoint read from its own
batteries and storage devices. A sample without `condition` reports nothing
about component condition; readers must not treat its absence as healthy.

```json
"condition": {
  "schema_version": "device-audit.condition.v1",
  "batteries": [{"id": "battery-0", "design_capacity_mwh": {...}, "full_charge_capacity_mwh": {...}, "cycle_count": {...}}],
  "storage": [{"id": "disk-0", "media_type": "ssd", "bus_type": "nvme", "percentage_used": {...}, ...}]
}
```

Every counter is a telemetry v2 metric object, `{"value", "unit", "missing_reason"}`,
with a fixed unit. A counter the endpoint could not read is `null` with one of
the v2 missing reasons. An omitted counter was not attempted. `null` in place
of a metric object is rejected.

| Field | Unit | Source | Range |
| --- | --- | --- | --- |
| `design_capacity_mwh` | `milliwatt_hours` | battery design capacity | 0 to 10^7 |
| `full_charge_capacity_mwh` | `milliwatt_hours` | battery full-charge capacity | 0 to 10^7 |
| `cycle_count` | `count` | battery cycle count | integer |
| `failure_predicted` | `flag` | drive's own prediction: `IOCTL_STORAGE_PREDICT_FAILURE` on Windows (SATA/ATA and other buses), SMART RETURN STATUS on Linux (SATA) | 0 or 1 |
| `critical_warning_flags` | `bitmask` | NVMe SMART / Health log page `02h` byte 0 bitmask | integer 0 to 255 |
| `power_on_hours` | `hours` | ATA SMART 9 raw, NVMe Power On Hours | integer |
| `reallocated_sectors` | `count` | ATA SMART 5 raw | integer |
| `pending_sectors` | `count` | ATA SMART 197 raw | integer |
| `uncorrectable_sectors` | `count` | ATA SMART 198 raw | integer |
| `percentage_used` | `percent` | NVMe Percentage Used | 0 to 255 |
| `available_spare_percent` | `percent` | NVMe Available Spare | 0 to 100 |
| `available_spare_threshold_percent` | `percent` | NVMe Available Spare Threshold | 0 to 100 |
| `media_errors` | `count` | NVMe Media and Data Integrity Errors | integer |
| `error_log_entries` | `count` | NVMe Number of Error Information Log Entries | integer |
| `unsafe_shutdowns` | `count` | NVMe Unsafe Shutdowns, ATA SMART 192 raw | integer |
| `temperature_c` | `celsius` | drive composite temperature | -40 to 150 |
| `warning_temperature_minutes` | `minutes` | NVMe Warning Composite Temperature Time | integer 0 to 2^32 - 1 |
| `critical_temperature_minutes` | `minutes` | NVMe Critical Composite Temperature Time | integer 0 to 2^32 - 1 |

`failure_predicted` and ATA SMART sector counters (`reallocated_sectors`,
`pending_sectors`, `uncorrectable_sectors`) are forbidden on `bus_type: "nvme"`.
NVMe drives report `critical_warning_flags` (bit 0 spare below threshold, bit 1
temperature warning, bit 2 reliability degraded, bit 3 media read-only, bit 4
volatile backup failed) and the NVMe log page `02h` counters instead.
NVMe-only counters (`critical_warning_flags`, `percentage_used`,
`available_spare_percent`, `available_spare_threshold_percent`, `media_errors`,
`error_log_entries`, `warning_temperature_minutes`,
`critical_temperature_minutes`) are forbidden on non-NVMe buses.

`media_type` is `ssd`, `hdd` or `unknown`. `bus_type` is `nvme`, `sata`,
`sas`, `usb`, `other` or `unknown`. IDs are source-local: Windows sends opaque
indexes such as `disk-0`, and Linux sends inventory IDs such as `storage:nvme0`. Serial numbers, model strings and firmware revisions are not part of
the block; there is no field for them. Component models travel in the
telemetry v2 `inventory`. Its base components use the same `disk-N` and
`battery-N` IDs as this block; part-catalogue components use `storage:disk-N`
and `battery:N` (`ConditionComponentID` maps one to the other).

## Memory errors

The optional `memory` object counts the memory errors the operating system
recorded in the `window_hours` before collection:

```json
"memory": {"window_hours": 720, "corrected_errors": {"value": 3, "unit": "count"}, "uncorrected_errors": {"value": 0, "unit": "count"}}
```

| Field | Unit | Source | Range |
| --- | --- | --- | --- |
| `window_hours` | hours (plain integer) | trailing count window | 1 to 2160 |
| `corrected_errors` | `count` | Windows System log, `Microsoft-Windows-WHEA-Logger` event 47 (corrected memory error) | integer 0 to 10^9 |
| `uncorrected_errors` | `count` | Windows System log, `Microsoft-Windows-WHEA-Logger` event 46 (fatal memory error) | integer 0 to 10^9 |

At least one counter is present. A log that rolled over inside the window makes
a count a lower bound. Absent `memory` means not reported, never error-free.
condition-rules.v1 grades `corrected_memory_errors` degraded and
`uncorrected_memory_errors` critical when the count is above zero.

Battery health is not sent. Readers derive it as full-charge capacity divided
by design capacity, so it cannot disagree with the capacities it comes from.

Go validation is `ConditionV1.Validate`; the JSON Schema is the `condition`
definition in `telemetry-v2.schema.json`. Both read the shared vectors in
`fixtures/telemetry/v2-vectors.json`.
