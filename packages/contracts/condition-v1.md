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
| `failure_predicted` | `flag` | drive's own failure prediction | 0 or 1 |
| `power_on_hours` | `hours` | ATA SMART 9 raw, NVMe Power On Hours | integer |
| `reallocated_sectors` | `count` | ATA SMART 5 raw | integer |
| `pending_sectors` | `count` | ATA SMART 197 raw | integer |
| `uncorrectable_sectors` | `count` | ATA SMART 198 raw | integer |
| `percentage_used` | `percent` | NVMe Percentage Used | 0 to 255 |
| `available_spare_percent` | `percent` | NVMe Available Spare | 0 to 100 |
| `available_spare_threshold_percent` | `percent` | NVMe Available Spare Threshold | 0 to 100 |
| `media_errors` | `count` | NVMe Media and Data Integrity Errors | integer |
| `unsafe_shutdowns` | `count` | NVMe Unsafe Shutdowns, ATA SMART 192 raw | integer |
| `temperature_c` | `celsius` | drive composite temperature | -40 to 150 |

`media_type` is `ssd`, `hdd` or `unknown`. `bus_type` is `nvme`, `sata`,
`sas`, `usb`, `other` or `unknown`. IDs are source-local opaque indexes such as
`disk-0`. Serial numbers, model strings and firmware revisions are not part of
the block; there is no field for them.

Battery health is not sent. Readers derive it as full-charge capacity divided
by design capacity, so it cannot disagree with the capacities it comes from.

Go validation is `ConditionV1.Validate`; the JSON Schema is the `condition`
definition in `telemetry-v2.schema.json`. Both read the shared vectors in
`fixtures/telemetry/v2-vectors.json`.

Telemetry v2 readers before this block reject a sample that carries it. Ship
the controller before endpoints that send `condition`.
