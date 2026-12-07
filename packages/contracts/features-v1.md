# Frozen feature versions (`hdd-smart-7d.v1`, `nvme-health-7d.v1`), CT03 #32 & #353

Training (#102), endpoint preprocessing (#102, #353), controller preprocessing
(#105, #353), model manifests (#101) and federated rounds (`feature_version`,
#77) must name one of the frozen feature versions below and must not substitute
another ordering or transform. A change to any rule needs a new feature
version, new fixtures and a new review.

Two reference implementations exist: Go in [`features_v1.go`](features_v1.go)
and Python in [`models/src/device_audit_models/features.py`](../../models/src/device_audit_models/features.py).
They were written separately and agree on every shared vector within the
recorded tolerance (`1e-12`). Consumers call one of them; they do not
reimplement it.

## `nvme-health-7d.v1` (#353)

`nvme-health-7d.v1` freezes the 7-UTC-day preprocessing window for NVMe drives
reporting log page `02h` health telemetry (`condition.v1` storage blocks with
`bus_type == "nvme"`). Every counter uses the same UTC day window, latest
non-null daily reading selection, strict missing-value semantics
(`no_observation` / `incomplete_history`, never zero-filled), and `log1p` /
`signed_log1p` transforms as `hdd-smart-7d.v1`. `temperature_c` additionally
emits `.max = log1p(max(daily_0..daily_6))` so mid-week thermal spikes are
captured without changing daily-latest semantics.

| Index | Name | Unit |
| ---: | --- | --- |
| 0 | `percentage_used.last` | `log1p_percent` |
| 1 | `percentage_used.delta` | `signed_log1p_percent` |
| 2 | `available_spare_percent.last` | `log1p_percent` |
| 3 | `available_spare_percent.delta` | `signed_log1p_percent` |
| 4 | `media_errors.last` | `log1p_count` |
| 5 | `media_errors.delta` | `signed_log1p_count` |
| 6 | `unsafe_shutdowns.last` | `log1p_count` |
| 7 | `unsafe_shutdowns.delta` | `signed_log1p_count` |
| 8 | `power_on_hours.last` | `log1p_hours` |
| 9 | `power_on_hours.delta` | `signed_log1p_hours` |
| 10 | `temperature_c.last` | `log1p_celsius` |
| 11 | `temperature_c.delta` | `signed_log1p_celsius` |
| 12 | `temperature_c.max` | `log1p_celsius` |
| 13 | `critical_warning_flags.last` | `log1p_bitmask` |
| 14 | `critical_warning_flags.delta` | `signed_log1p_bitmask` |
| 15 | `warning_temperature_minutes.last` | `log1p_minutes` |
| 16 | `warning_temperature_minutes.delta` | `signed_log1p_minutes` |
| 17 | `critical_temperature_minutes.last` | `log1p_minutes` |
| 18 | `critical_temperature_minutes.delta` | `signed_log1p_minutes` |
| 19 | `error_log_entries.last` | `log1p_count` |
| 20 | `error_log_entries.delta` | `signed_log1p_count` |

SATA SSDs do not report NVMe log page `02h` counters and are not routed into
either `hdd-smart-7d.v1` or `nvme-health-7d.v1`; they remain covered by
deterministic `condition-rules.v1` hardware wear checks until a dedicated
labeled SATA SSD feature contract is defined.

## `hdd-smart-7d.v1` (#32)

## Why these inputs

The feature set follows the only labeled study, ML01's
[Backblaze 2013 HDD decision](../../models/datasets/backblaze-2013/README.md),
and ML05's [pinned evaluation policy](../../models/evaluation/README.md).

| ML01 column | Selected | Reason |
| --- | --- | --- |
| `smart_5_raw` | yes | 0 null of 5,091,501 source rows; half of ML05's `smart_rule` baseline |
| `smart_9_raw` | yes | 0 null; power-on hours |
| `smart_187_raw` | **no** | 5,091,501 null of 5,091,501 rows. A model cannot learn from it |
| `smart_197_raw` | yes | 0 null; the other half of `smart_rule` |
| `smart_198_raw` | **no** | 5,091,501 null of 5,091,501 rows |

Serial, model, capacity, date and `failure` stay out, as ML01 requires.
Telemetry v2 metrics (CPU/GPU utilization, memory, disk-used, battery,
temperature, latency) and structured error events are **not** features of this
version. The selected study has no labels for them, so no model can be fitted
or evaluated on them against ML05. A future feature version that adds them needs
a labeled source first.

## Collector mapping

| Producer | `smart_5_raw` | `smart_9_raw` | `smart_197_raw` |
| --- | --- | --- | --- |
| Training, Backblaze 2013 | CSV column | CSV column | CSV column |
| Endpoint, `packages/telemetry` | no collector | no collector | no collector |
| Controller, persisted evidence | not in telemetry v2 | not in telemetry v2 | not in telemetry v2 |

No endpoint collector reads SMART attributes. Host uptime and
`disk_used_percent` are not substitutes (ML01). The endpoint and controller
therefore produce a window with no samples, and the vector is `incomplete`
with every value `no_observation`. Under ML05's health mapping that is an
`unknown` prediction with `insufficient_evidence`. **This feature version
cannot produce a known prediction on any endpoint until a SMART collector
exists.** That collector, its Windows permission model and its NVMe mapping
are not planned by any issue yet.

Training maps one Backblaze row for serial `s` on date `d` to one sample with
`observed_at = dT00:00:00Z` and the three selected columns. An anchor date `t`
uses `as_of = tT23:59:59Z`. The vector is then `complete` exactly when ML01
counts the anchor as having complete history, because the three selected
columns have no source nulls.

## Input: `device-audit.feature-window.v1`

```json
{
  "schema_version": "device-audit.feature-window.v1",
  "feature_version": "hdd-smart-7d.v1",
  "as_of": "2013-11-07T23:59:59Z",
  "samples": [
    {"observed_at": "2013-11-01T00:00:00Z", "smart_5_raw": 0, "smart_9_raw": 11000, "smart_197_raw": 0}
  ]
}
```

- Timestamps are UTC, whole seconds, `YYYY-MM-DDTHH:MM:SSZ`, years 0002–9999.
- Every sample has all three counter keys. `null` means not observed. It is
  never read as zero.
- A counter is an integer from 0 to 2^53 − 1. Negative, fractional and
  integral-float (`1.0`) tokens are rejected. JSON Schema alone accepts `1.0`.
- At most 10,080 samples (one per minute for seven days). Two samples with
  the same `observed_at` are rejected. Input order does not matter.
- A different `feature_version` is rejected as `unsupported_feature_version`.
  Readers must not fall back to another version.

## Preprocessing rules

1. **Window.** The window is the seven UTC calendar days ending on the UTC day
   of `as_of`, from 00:00:00 on the first day through `as_of` inclusive.
2. **Future and old evidence.** Samples after `as_of` or before the first day
   are ignored. A late-arriving or out-of-order sample can therefore never put
   future evidence into a window.
3. **Daily value (noise filter).** For each counter and day, the value is the
   reading with the latest `observed_at` that is not null. Earlier readings that
   day and later null readings do not change it. This reduces sub-daily
   samples to the daily resolution of the training labels. No smoothing,
   clipping, outlier removal or fitted filter is applied: any data-derived
   threshold would need a fitted parameter that training and inference could
   disagree on.
4. **Missing values.** A counter with a value on all seven days is known. A
   counter with no value on any day is `no_observation`. Any other count is
   `incomplete_history`. Both of that counter's features carry the same
   reason. Nothing is imputed, forward-filled or zero-filled. ML01 trained and
   evaluated only complete windows, so a partial window would be outside the
   evidence the model was judged on.
5. **Features.** With `first` the value on day 1 and `final` the value on day 7:
   - `<counter>.last = log1p(final)`
   - `<counter>.delta = sign(final − first) · log1p(|final − first|)`

   A decrease is kept as a negative change. SMART 197 (pending sectors) can
   fall when sectors are remapped, and a counter reset is real evidence of a
   changed drive state; v1 has no reset rule.
6. **Normalization.** `log1p` is fixed and has no fitted parameters, so the
   same transform runs in training and inference with no scaler state and no
   leakage from held-out data. Any learned scaling belongs inside the model
   artifact (#101), not in this contract.
7. **Status.** `complete` when every value is known; otherwise `incomplete`.
   Only a `complete` vector may reach a model. An `incomplete` vector yields an
   `unknown` prediction.

## Output: `device-audit.feature-vector.v1`

The features appear in this frozen order:

| Index | Name | Unit |
| ---: | --- | --- |
| 0 | `smart_5_raw.last` | `log1p_count` |
| 1 | `smart_5_raw.delta` | `signed_log1p_count` |
| 2 | `smart_9_raw.last` | `log1p_hours` |
| 3 | `smart_9_raw.delta` | `signed_log1p_hours` |
| 4 | `smart_197_raw.last` | `log1p_count` |
| 5 | `smart_197_raw.delta` | `signed_log1p_count` |

Each entry is `{name, value, unit}`. A null value also carries
`missing_reason`; a known value must not. The vector also records
`as_of`, `window_start`, `window_end` (dates) and `status`. A reader rejects a
vector whose version, order, units, window dates, status or missing reasons do
not match these rules, including a `.last` and `.delta` pair that disagree.

## Tolerance

Two implementations agree when, for every value,
`|a − b| ≤ 1e-12 + 1e-12 · |b|`, and every other field is identical. The values
are bounded by `log1p(2^53) ≈ 36.7`. Counter differences are exact integers in
both languages, so only the `log1p` implementations can differ.

## Shared vectors

[`fixtures/features/v1-vectors.json`](fixtures/features/v1-vectors.json) has
30 cases: 10 valid windows with expected vectors, 9 rejected windows, 2 valid
vectors and 9 rejected vectors. The expected values come from hand-written
first/final day values in [`generate.py`](fixtures/features/generate.py), not
from either implementation:

```sh
python3 packages/contracts/fixtures/features/generate.py
python3 tools/generate_contract_wire_vectors.py
make contract-check check
```

The cases cover intra-day selection in shuffled order, samples after `as_of`
and before the window, one missing day, no samples, all-null samples, falling
SMART 197, a power-on-hours reset, the largest exact counter and each input
and vector rejection, including `unsupported_feature_version`. The other
owner reviews these vectors before #101, #102 or #105 merges.

## Pipelines, ML07 #102

Two pipelines build the input window from real data and call the references; they
restate no rule.

- **Training**, [`training_features.py`](../../models/src/device_audit_models/training_features.py):
  `training_vectors` walks the ML01 example stream and gives each example its
  vector. `window` maps one daily row to one sample at 00:00:00Z. `model_input`
  returns the six values only for a `complete` vector.
- **Endpoint**, [`packages/health`](../health/preprocess.go): `Preprocess` takes
  timestamped `SMARTReading`s and the `as_of` time. It keeps each counter's
  latest reading per UTC day before it builds the window, because the contract
  caps a window at 10,080 samples and a 15 s sampler yields 40,320 a week. The
  result equals rule 3 over all readings. `ModelInput` gates the vector.
  `endpoint-agent --features --as-of <time>` runs it over `--sample` output.

[`fixtures/features/pipeline-cases.json`](fixtures/features/pipeline-cases.json)
holds nine cases of daily rows with hand-written expected vectors, and both
pipelines must match them within the tolerance. They cover a complete week, the
excluded SMART columns, rows after the anchor and before the window, a missing
day row, a null sensor column, a null first day, a power-on-hours reset, a
remapped SMART 197 and no rows. Regenerate with
`python3 packages/contracts/fixtures/features/generate_pipeline.py`.

- **Controller**, [`internal/controller/features.go`](../../internal/controller/features.go):
  `BuildDeviceFeatures` reads the device's persisted samples with
  `collected_at` from the first window day through `as_of` and runs the same
  `health.Preprocess` as the endpoint. It restates no rule. Sequence order and
  arrival order do not matter, and a sample collected after `as_of` is never
  requested. The result carries the vector, whose `feature_version`,
  `window_start`, `window_end` and `as_of` name the window, plus the deployment,
  device, count of samples read and highest sequence read. No endpoint serves it.

The endpoint reads no SMART counter, so `ReadingFromTelemetry` returns all-nil
readings and the endpoint vector is `incomplete` with `no_observation`. The
Backblaze archive is not downloaded for tests: the training stream is run on
artificial frames in the archive's column layout.

## Not claimed

These rules do not make a model, a SMART collector or an endpoint prediction.
The Backblaze source is a 2013 datacenter HDD population; it says nothing about
laptop drives, NVMe devices or any other component. The pipelines are
preprocessing evidence on synthetic and fixture inputs. #105 still has to run the
controller path, and no real SMART counter has passed through either pipeline.
