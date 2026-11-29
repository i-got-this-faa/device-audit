# Lifecycle recommendations, LIF01 #46

Issue `#46` generates deterministic repair, upgrade, replace or retain
recommendations from validated cost/age inputs and stored telemetry,
prediction and diagnostic evidence. Contract:
[lifecycle-recommendations-v1](../../packages/contracts/lifecycle-recommendations-v1.md).

## Evidence

| Case | Evidence |
| --- | --- |
| Each action with rationale | `TestRecommendCompleteCasesChooseEachActionWithRationale` produces upgrade, repair (two ways), replace (cost and age) and retain. Each binds the stored telemetry and prediction digests, cites the prediction, and every action other than retain cites a completed diagnostic. |
| Determinism | `TestRecommendIsDeterministic`: repeated runs are identical, forecast order does not change the action, and ties break by category name. |
| Sparse evidence | `TestRecommendSparseEvidenceIsInsufficient`: missing telemetry or prediction, stale prediction, unknown health, prediction bound to other telemetry, telemetry v1, missing age or cost, and an at-risk device with no or only failed diagnostics all give `insufficient_evidence`, even though the inputs would otherwise replace (72 months). |
| Invalid inputs refused | `TestRecommendRefusesInvalidInputs`: negative, infinite and NaN values, bad currency, wrong policy, duplicate IDs, too many diagnostics and a missing clock produce no recommendation. |
| Output contract | `TestRecommendationContractRejectsInconsistentOutput` rejects an action beside a blocking reason, `insufficient_evidence` without one, uncited evidence, unknown codes, digest mismatch, missing rationale, multi-device batches, null required costs and an invented sustainability score. `TestRecommendationRequestDecodingIsStrict` rejects unknown, missing and wrongly null fields. |
| Real stored evidence | `TestLifecycleRecommendationsResolveStoredEvidence` (PostgreSQL) stores a real signed telemetry envelope, a promoted-model prediction (degraded, risk 0.80) and a forecast-launched device-signed diagnostic result, then recommends `replace` citing their stored digests. It also covers missing costs, no prediction, a prediction from older telemetry, no corroborating diagnostic, a negative cost, a wrong slot kind, another device's evidence, unknown evidence, ended retention and a prediction that expired after it was stored. |
| Authorization and side effects | The route returns 401 without a session and 403 for a viewer, refuses a path/body device mismatch, queries, unknown fields and negative costs (400), returns 403 for another device's evidence, and writes no rows. |

## Limits

- Thresholds are provisional and uncalibrated; no cost-optimization or real repair-quote source exists.
- A succeeded diagnostic shows that the bounded probe ran and returned signed evidence. Its findings are not interpreted, so it corroborates attention to the device, not a specific fault.
- Sustainability and longevity are always `insufficient_evidence` (#121, #122). Fleet batching and component trends (#71, #128) are not implemented; each response is a batch of one device.
- Recommendations are computed on request, not stored, signed or anchored.
- No browser console flow uses the route yet.
