# Lifecycle recommendations v1, LIF01 #46

`LifecycleRecommendationRequestV1` (`device-audit.lifecycle-recommendation-request.v1`)
asks the controller for one device's recommendation under
`lifecycle-policy.v1`. `LifecycleRecommendationV1`
(`device-audit.lifecycle-recommendation.v1`) is the answer. It embeds a
[lifecycle v2](README.md#provisional-lifecycle-and-component-trends-v2)
`BatchRecommendationV2` for a batch of exactly one device, plus the rationale
and the digests of every evidence record it used. Go types are in
`lifecycle_recommendation_v1.go`; the evaluator is `packages/lifecycle`.

## Request

```
POST /console/api/devices/{id}/lifecycle-recommendations   (administrator)
```

Every field is required. `telemetry_evidence_id` and `prediction_evidence_id`
may be `null`; `diagnostic_evidence_ids` is an array of at most 8. IDs name
records already in the [audit evidence store](audit-evidence-v1.md); the caller
never supplies evidence bytes. `inputs` is lifecycle v2 `CostAgeInputsV2`:
per-device costs in major units of a three-letter currency and age in months,
each independently nullable. The path device must equal `device_id`.

Refusals (no recommendation is produced):

| Code | Status | Cause |
| --- | --- | --- |
| `invalid_request` | 400 | Shape, version, policy, duplicate or malformed IDs, path/body device mismatch |
| `invalid_cost_age_inputs` | 400 | A negative or non-finite cost or age, or a malformed currency |
| `evidence_not_found` | 404 | A cited record does not exist |
| `evidence_wrong_scope` | 403 | A cited record belongs to another device |
| `evidence_expired` | 410 | A cited record's retention ended |
| `evidence_kind_mismatch` | 409 | A record cited in the wrong slot (for example telemetry as the prediction) |
| `evidence_unavailable`, `evidence_invalid` | 500 | Stored bytes failed their digest check or do not parse as their schema |

Invalid inputs are refused, never treated as missing. Missing inputs are `null`
and produce `insufficient_evidence`.

## Policy `lifecycle-policy.v1`

The evaluator is a pure function of the request, the resolved evidence and the
evaluation time. These blocking reasons force `insufficient_evidence`:

- `telemetry_evidence_missing`, `prediction_evidence_missing`
- `telemetry_schema_incompatible`: the envelope payload is not telemetry v2
- `prediction_stale`: evaluation time is at or after the prediction's `expires_at`
- `prediction_health_unknown`
- `prediction_not_bound_to_telemetry`: the prediction's evidence digest is not the cited envelope's payload digest
- `cost_age_inputs_missing`: any of age, repair, upgrade or replacement cost is null
- `diagnostic_corroboration_missing`: the device is at risk and no cited diagnostic result `succeeded`

Without a blocking reason, with `p` the prediction's health probability:

1. `p < 0.2`: `retain` (`low_failure_risk`). Diagnostics are not required.
2. Otherwise `elevated_failure_risk`, and at least one `succeeded` diagnostic result is required (`diagnostic_completed`). Then, in order:
   - age at least 60 months: `replace` (`service_age_exceeded`)
   - repair cost at least half the replacement cost: `replace` (`repair_uneconomic`)
   - the highest-probability forecast (ties by name) is memory, storage or battery and the upgrade costs no more than the repair: `upgrade` (`upgrade_addresses_forecast_component`)
   - otherwise `repair` (`repair_economic`)

Diagnostic results in any other terminal state are cited as
`diagnostic_inconclusive` and never count as corroboration. A succeeded result
shows only that the bounded probe ran and returned signed evidence; its content
is not interpreted. The thresholds are provisional review choices, not
calibrated economics.

Sustainability and longevity are never estimated here. No calibrated
remaining-life model exists, and the request carries none of the scenario
inputs that [sustainability v1](sustainability-v1.md) needs (device class,
grid region, horizon, energy). Both therefore carry `insufficient_evidence`
with null quantities, and the rationale always lists
`sustainability_not_assessed` and `longevity_not_assessed`. Sustainability is
assessed separately through `/sustainability-assessments`, and longevity through
`/longevity-estimates` ([longevity v1](longevity-v1.md)).

## Output validation

`LifecycleRecommendationV1.Validate` checks the embedded lifecycle v2 rules,
that `insufficient_evidence` appears exactly when a blocking reason does, that
every rationale cites only listed evidence (sorted IDs), and that the
recommendation's telemetry and prediction digests equal the cited records'
audit evidence SHA-256. A digest may be withheld when a record is cited but
incompatible; it is never invented. Nothing is stored or anchored, and no
device identifier or log leaves the controller.
