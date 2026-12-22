# Versioned application contracts

`types.go` owns the initial `device-audit.v1` types. `telemetry.schema.json`
describes the telemetry JSON accepted by the development controller. Shared
vectors in `fixtures/telemetry/vectors.json` are checked by Go's strict JSON
decoder plus `Telemetry.Validate()`, and by Python's Draft 2020-12 validator
with date-time format checking (`make telemetry-check`). Other types reserve
implementation boundaries and are not exposed by HTTP endpoints yet.

Percent metrics use 0Ã¢â‚¬â€œ100; latency uses milliseconds; temperature uses Celsius.
Unavailable sensors are omitted/null rather than fabricated as zero. At least
one known metric is required. `source` is a producer label, not attestation.
Device IDs are opaque application IDs, not network credentials.

The vectors cover telemetry wire shape and scalar validation only. JSON Schema
validates date-time syntax but does not exclude every timestamp that Go parses
as its zero instant; Go's `Telemetry.Validate()` rejects that instant, with a
Go-only regression test for equivalent spellings. These checks do not cover
signatures, replay protection, inventory, transport identity, or production
sensor collection. The fixture source label is provenance metadata, not
attestation. The supplied PDF's provenance is indexed in
[`docs/source/patent-map.md`](../../docs/source/patent-map.md); claim-to-scope
reconciliation remains #72. This conformance work makes no patent claim.

The demo digest is SHA-256 of `json.Marshal(Telemetry)` after validation. It is
specific to this Go representation. Define a cross-language canonical encoding,
domain separator, policy/schema/model version binding, signature and replay
protocol before using a digest in security decisions or smart contracts.

## Shared conformance command, #80

`make contract-check` runs the [versioned conformance catalogue](conformance-v1.md)
through Go, JSON Schema and the existing Python test readers. It checks 318 golden
vectors and 75 raw-wire cases across 27 reader versions, including nullable
measurements, canonical bytes, incompatible schemas and pure replay/expiry
classifications. A passing report records input hashes and tool versions under
`artifacts/contracts/`; CI retains it. Schema validity, signature authentication,
semantic checks and durable runtime behavior remain separate.

## Provisional telemetry and inventory v2

`TelemetryV2` and `telemetry-v2.schema.json` define a separate proposed wire
namespace, `device-audit.telemetry.v2`; v1 remains unchanged. The original
patent PDF is indexed, while claim-to-scope reconciliation (#72) and release
platform/hardware scope (#14) remain unresolved. These fields are a platform-neutral contract proposal,
not a claim of patent compliance or production collection.

Each selected metric carries `{value, unit}`. A null value requires one of
`sensor_unavailable`, `not_applicable`, `permission_denied`, or
`collection_error`; known values cannot carry a missing reason. CPU/GPU
utilization and memory/disk/battery usage use `percent` (0Ã¢â‚¬â€œ100), temperature
uses `celsius`, and latency uses `milliseconds` (nonnegative). At least one
metric must be known. Inventory metadata uses opaque application IDs and
supports optional group/network-segment IDs and at most 64 components. A
telemetry record may contain at most 8 log references; each reference carries
an opaque reference ID, SHA-256 digest, byte size capped at 10 MiB, and time
window. Raw logs are never carried inline. These bounds and missing reasons are
provisional contract decisions and do not define collection policy.

The shared v2 vectors are checked by Go strict decoding plus
`TelemetryV2.Validate()` and Python's Draft 2020-12 validator. Go also enforces
that log-reference and error-summary windows end at or after they start; the
selected JSON Schema draft has no portable date-time ordering keyword, so these
semantic checks have Go-only regressions. Fixture and endpoint are provenance
labels only. Inventory/device
IDs are application identifiers; this schema says
nothing about network authentication, device signatures, or chain identity,
and no device identifier or raw log belongs on-chain.

`metrics` also supports an optional dedicated nullable `gpu_temperature_c`
(`celsius`), kept separate from ACPI `temperature_c`, and three optional
nullable metrics added for endpoint-reported subsystem health:

| Field | Unit | Meaning |
| --- | --- | --- |
| `thermal_throttle_percent` | `percent` (0–100) | 100 minus the lowest ACPI thermal-zone passive cooling limit: the share of processor performance withheld to cool down. 0 means no zone is limiting. |
| `network_received_bytes_per_second` | `bytes_per_second` (≥ 0) | received byte rate summed over the up, hardware, non-filter interfaces |
| `network_sent_bytes_per_second` | `bytes_per_second` (≥ 0) | sent byte rate summed the same way |

The endpoint fills the telemetry `inventory` with its own hardware: catalog
maker, model, year and class, plus components `cpu-N`, `memory-N`, `gpu-N`,
`network-N`, `disk-N` and `battery-N` with free-form `model` text. `disk-N` and
`battery-N` reuse the condition block IDs. Samples between inventory reads
carry the empty inventory, which says nothing about the hardware.

A sample may also carry the optional [component condition v1](condition-v1.md)
block (`condition`): battery capacities and cycle count, per-drive SMART
and NVMe health counters (including NVMe `critical_warning_flags`,
thermal-abuse timers and `error_log_entries`) and OS-reported memory error
counts (`memory`).

At the telemetry top level, a sample may carry optional bounded
`error_summaries` (at most 32 digest-only Windows `System`/`Application`
Critical/Error groups carrying `log`, optional publisher-checked `provider`,
required `provider_sha256`, `event_id`, `level`, `record_count`, time window,
`digest_sha256` and optional `message_sha256` — no raw log text). Absence of
`condition` or `error_summaries` means not reported, never healthy or
error-free.

Each entry in `inventory.components` may carry an optional additive
`part_number` (canonical uppercase MPN allowing `.`, `/` and `-`, validated by
a dedicated MPN validator that rejects serial, UUID, MAC, long-hex, hardware
ID and punctuation-separated bypasses). Endpoints may populate `part_number`
only from catalog fields (SMBIOS type 17 `PartNumber` for RAM and storage
`ProductId`/model for disks) and never from generic device names, PCI
vendor/device IDs, battery device names or EDID.

Because strict v1/v2 JSON decoders reject unknown fields, additive controller
capabilities are advertised out-of-band in the comma-separated HTTP response
header `X-Device-Audit-Capabilities` on enrollment discovery
(`GET /v1/enrollment/discovery`), admission (`POST /v1/enrollment`), and
accepted evidence responses (`POST /v1/evidence`). Strict JSON decoders on
older endpoints ignore unknown HTTP headers, preserving controller-first
rollout compatibility. Currently defined capability tokens:

- `component_part_number`: the controller's telemetry v2 and inventory decoders
  accept `ComponentV2.part_number`. Upgraded endpoints emit collected
  components with `part_number` only after observing this token; otherwise they
  emit `inventory.components: []` as before.
- `installer_token_request_v2`: the controller accepts signed
  `device-audit.installer-token-request.v2` exchanges and idempotent receipt
  recovery on `POST /v1/enrollment/installer-tokens`. Upgraded endpoints
  require this token on discovery before sending an installer key.

An endpoint sends its build version in the request header
`X-Device-Audit-Agent-Version` on `POST /v1/evidence` (up to 64 characters,
see `internal/version`). It is unsigned operational metadata. A controller
ignores a missing or invalid value, and never rejects evidence because of it.

## Federated rounds, updates and promotion v1, #77

[The federated specification](federated-v1.md) defines authorized round records,
participant/key eligibility, bounded signed binary64 model updates, compatibility
and explicit promotion/rejection records. Go/Python fixtures check signatures,
binary finiteness/digests, schema and canonical bytes. Durable admission,
aggregation, evaluation and promotion remain unimplemented; no raw local
observations are required and no privacy guarantee is supplied.

## Provisional prediction v2

`PredictionV2` and `prediction-v2.schema.json` define a separately versioned
proposal; the existing v1 types and fixture demo remain available. Known health
states (`healthy`, `degraded`, `critical`) carry probability in the explicit
`probability` unit and a positive horizon in hours, and require a model artifact
reference and telemetry evidence reference. Unknown health carries null risk
and horizon with an explicit reason, and has no fault forecasts. Every payload
requires evidence bound to `device-audit.telemetry.v2`; model reference is
nullable for unknown output, including required null when the reason is
`model_unavailable`.

At most eight fault forecasts can use the provisional categories
`cpu`, `gpu`, `memory`, `storage`, `battery`, `thermal`, and `network`. Each
forecast carries an independent probability and positive horizon. No thresholds,
calibration, relation between health and fault probabilities, or sum-to-one
rule is defined. `IsStale(now)` returns true at and after `expires_at`; callers
supply the clock. Go validation also rejects zero timestamps and expiry that is
not after generation, semantic checks not expressible portably in this JSON
Schema. Shared vectors are checked by Go strict decoding/validation and Python
Draft 2020-12 validation. The shape and categories remain provisional pending
#14/#72 and endpoint model qualification. #22 selected a historical HDD dataset study, not an endpoint predictor; this
contract does not imply a trained or production prediction capability.

[Prediction history v1](prediction-history-v1.md) defines
`PredictionHistoryV1`, `LatestPredictionV1`, and `PredictionHistoryRecordV1`
for bounded, attributable controller prediction queries (`ML11 #107`), preserving
model, CT03 feature, horizon, telemetry-evidence, and ML10 fault-baseline
provenance alongside nullable risk/horizon states.

[Forecast provenance v1](forecast-provenance-v1.md) defines `DeviceForecastV1` and `ForecastSourceV1` (`FED13 #118`): evaluated forecast provenance, freshness and explicit unavailable/stale states for workflow consumers.

[Forecast-driven diagnostics v1](forecast-diagnostics-v1.md) defines the decisions and trace that launch bounded diagnostics from evaluated, fresh forecasts (`FED06 #70`).
[Lifecycle recommendations v1](lifecycle-recommendations-v1.md) wraps one lifecycle v2 recommendation with its deterministic rationale and the stored evidence digests it cites (`LIF01 #46`).

[Condition plan v1](condition-plan-v1.md) gives each unrevoked device a provisional action and part actions from measured wear, cooling, age and daily wear trends projected to a financial-year horizon, without an approved prediction model; fixture samples and missing condition give `insufficient_evidence`. With a currency it prices each action from saved lifecycle costs and stored part prices and totals the budget by priority, group, vendor and component.

[Peripheral recommendations v1](peripheral-recommendations-v1.md) defines the survey submission versions, the administrator review request and the per-device monitor, keyboard and mouse view built from self-reports and reviews; an unreported peripheral is `unknown`, never healthy (`#379`).

[Performance feedback v1](performance-feedback-v1.md) defines the questions an administrator asks about computer performance and the rating a user returns.

[Sustainability assessment v1](sustainability-v1.md) records methodology `device-sustainability.v1`: carbon and e-waste against replacement, with operator factors, explicit units, conservative bounds and `insufficient_evidence` for any missing factor or input (`LIF02 #121`).

[Longevity estimate v1](longevity-v1.md) records methodology `device-longevity.v1`: remaining life in hours and months from the stored prediction hazard trend and diagnostic outcomes, with nominal bounds, a supported horizon and `insufficient_evidence` for sparse or contradictory histories (`LIF03 #122`).

[Audit manifest signing v1](audit-manifests-v1.md) defines how the controller signs canonical manifests over stored evidence (`AUD02 #45`), and how a stored manifest is verified without trusting stored results (`AUD03 #120`).

[Audit evidence store v1](audit-evidence-v1.md) defines the bounded, immutable off-chain store of signed telemetry, prediction and diagnostic evidence (`AUD01 #119`).

## Off-chain audit manifests and opaque commitments v1, #79

[The audit specification](audit-v1.md) defines signed canonical manifests,
blinded public commitments and independent evidence/finality states. Public
fields exclude device identifiers and logs. Go verifies signatures, exact bytes,
expiry and receipt correlation; Python independently checks canonical hashes and
schemas. No chain, resolver or durable receipt/retention service is implemented.

## Provisional lifecycle and component trends v2

Issue #78 adds `LifecycleV2`, `lifecycle-v2.schema.json`, and shared vectors in
`fixtures/lifecycle/v2-vectors.json`. This is an off-chain report contract;
the lifecycle evaluator, longevity model, evidence resolver, and fleet
aggregation service remain unimplemented. All fixture values are synthetic,
including recommendations. Existing contracts and interfaces are unchanged.

Provenance binds an opaque cohort ID and size, baseline/current observation
windows, and a nullable SHA-256 evidence-manifest digest. Windows are
start-inclusive/end-exclusive, positive in duration, ordered, non-overlapping,
and end by report generation. The off-chain manifest must record cohort
membership/selection, input sources, aggregation rules, cost quote dates,
prediction/model references, carbon factors, and scenario assumptions. Digests
declare references; validation does not fetch them or prove their truth.

Up to 64 recommendations identify batches by unique opaque batch ID and affected
device count within the cohort. Batches must have common cost/age and scenario
assumptions; heterogeneous batches must be split. Costs are per device in major
units of the declared three-uppercase-letter currency code; age is months since
entry into service. Validation checks currency code shape, not a currency registry
or conversion rate. Repair, upgrade, replacement costs and age are independently
nullable. `repair`, `upgrade`, `replace`, and `retain` require all those inputs,
cohort evidence, and telemetry/prediction digests bound to their v2 schema versions.
`insufficient_evidence` permits partial inputs and forces all analysis outputs to
that state. A future evaluator must resolve and validate evidence, including
prediction availability, before recommending an action. This validator does not
choose actions or implement cost optimization.

Sustainability supports only the provisional `carbon-reduction.v1` methodology,
including for insufficient-evidence payloads. Its baseline is replacement of the
batch, compared with the recommended scenario over the same positive
`assessment_horizon_months`. Carbon and e-waste inputs are totals for the affected
batch over that horizon, in kilograms CO2 equivalent and kilograms respectively.
The manifest records lifecycle boundaries and factors used for both scenarios.
Complete output requires all quantities and positive baseline carbon, plus the
recommendation prerequisites. The arithmetic is:

- `carbon_avoided_kg_co2e = baseline_carbon_kg_co2e - scenario_carbon_kg_co2e`
- `e_waste_avoided_kg = baseline_e_waste_kg - scenario_e_waste_kg`
- `score_percent = max(0, carbon_avoided_kg_co2e / baseline_carbon_kg_co2e * 100)`

The score measures carbon reduction only; it is not a validated overall
environmental rating. Negative avoided quantities preserve scenario increases.
A zero-carbon baseline cannot produce a complete score. This methodology is a
contract proposal, not an approved lifecycle assessment standard.

Longevity carries remaining, lower-bound, and upper-bound months plus an explicit
confidence probability in `(0, 1]`. Complete estimates require the recommendation
prerequisites and an ordered interval containing the estimate. The manifest must
identify the estimator, its uncertainty method, and the population to which the
interval applies. No interval calibration or remaining-life estimator is supplied.

Up to eight component trends compare observed fault rates for the same cohort and
component category across the provenance windows. Sample counts are eligible
component observations, not cohort device counts; repeat observations follow the
manifest's sampling/deduplication rule. Rates use percent and the signed change
uses percentage points, current minus baseline. Complete trends require evidence,
a nonempty cohort, and positive sample counts in both windows. Aggregation and
sampling are future work.

All fields are required. Unknown quantities use explicit null, never invented
zero. Sustainability, longevity, and trends use `complete` or
`insufficient_evidence`; the latter requires every output quantity to be null.
Known recommendations may still carry insufficient sustainability or longevity.
Go strict decoding/`Validate()` and Python Draft 2020-12 validation share the wire
fixtures. Go additionally checks window ordering, batch/cohort count relationships
and unique batch IDs, uncertainty ordering, and derived arithmetic with
relative/absolute tolerance `1e-9`; JSON Schema cannot portably express those
cross-field rules. Python schema validation alone is not semantic report validation.

The full report and manifest remain off-chain. Raw logs and device identifiers
are excluded from this report; cohort and batch IDs are application metadata, not
chain payloads or network credentials. Future chain adapters need a separate
commitment format. Nothing here authenticates a network peer, verifies a device
signature, implements anchoring, or establishes patent compliance. SRC05 #72 records the supplied PDF reconciliation; that source mapping does
not establish implementation or patent coverage.

## Provisional signed envelopes v1, #75

[The specification](envelopes-v1.md) defines `device-audit.enrollment.v1`,
`device-audit.evidence.v1` and `device-audit.acknowledgement.v1`, with corresponding
JSON Schemas and Go types in `envelopes_v1.go`. It specifies Ed25519, SHA-256 key
fingerprints, length-prefixed domain-separated signing bytes, exact telemetry
payload byte digests, bounded UTC timestamps, durable per-device sequences and
controller-signed acceptance/rejection correlation. Application signing identities
remain separate from bootstrap, TLS, mesh credentials and chain signing.

`Validate()` checks structure and semantic invariants; `SigningBytes()` checks
the signed fields and supports unsigned construction and rejection correlation
even for a mismatched key fingerprint or invalid evidence body. Senders must
validate the completed envelope. `VerifySignature(trustedKey)` validates it and
checks the key fingerprint and real Ed25519 signature.
`FreshnessRejection(now, durableMark)` is
a pure policy check with an explicit clock and no state mutation.
`TimestampRejection(now)` is its expiry and future-skew part alone, for a
consumer that must apply the timestamp policy before it reads the durable mark. None of these
functions enrolls, authorizes, persists, handles revocation or admits a peer.
Consumers must atomically compare-and-commit state before accepting a request.
Binding conflicts and challenge admission remain outside the freshness helper;
acknowledgements carry their provisional rejection classifications explicitly.

Go and the Python test reader consume `fixtures/envelopes/v1-vectors.json`.
Go verifies signatures. Python uses the existing test-only schema dependency
and stdlib hashing/framing to independently check semantic validity, canonical
bytes, fingerprints, acknowledgement correlation and freshness. Python does not
authenticate signatures. JSON Schema alone cannot enforce digest/key matches,
payload decoding/validation, time ordering/lifetimes, field equality or durable
replay state. Duplicate JSON keys and integer token syntax need strict readers.

Regenerate the public RFC 8032 test-key vectors from the repository root:

```sh
go run packages/contracts/fixtures/envelopes/generate.go
make check cross-build
```

These choices remain provisional and require another owner's sequence/restart
review before consumers. Controller/fake-server work in #17 is unchanged. The #80
[shared conformance command](conformance-v1.md) now includes these vectors. Production key storage, bootstrap/challenge
issuance, durable persistence, recovery/rotation and restart/restore integration
remain dependencies, not capabilities supplied by these contract tests.

## Diagnostic assignments and terminal results v1, #76

[The diagnostic specification](diagnostics-v1.md) defines allowlisted read-only
probes, typed arguments, controller-signed single-device assignments, wall/output
budgets and device-signed terminal evidence references. Go strict decoding,
semantic/correlation validation and signature tests share vectors with Python
schema and canonical-byte checks. Duplicate, cancellation and reboot examples
specify future durable consumer behavior. No scheduler, executor, cancellation
transport or terminal state store is implemented.

## Bootstrap admission v1, #18

[Bootstrap admission](bootstrap-v1.md) adds expiring operator credentials, a
network-key possession challenge and an Ed25519-signed admission wrapper while
retaining signing enrollment v1. The shared fixtures cover strict decoding,
canonical signing bytes, signature tampering and X25519 encoding boundaries.
These contracts alone do not implement token issuance or endpoint admission.

## Inventory revisions v1, #97

[Inventory revisions](inventory-v1.md) wrap the existing telemetry v2 metadata
in complete administrator updates and immutable records with enrollment/actor
provenance. Empty component lists and omitted memberships preserve unknowns.
Go rejects duplicate component identities in a revision. Shared schema, Go and
Python fixtures run through `make contract-check` before storage consumers.

## Frozen feature version, CT03 #32

[`hdd-smart-7d.v1`](features-v1.md) fixes the feature order, seven-day UTC
window, daily reduction, `log1p` transform and missing-value rules for the
selected model. `device-audit.feature-window.v1` is the input and
`device-audit.feature-vector.v1` the output; both share
`features-v1.schema.json`. `FeatureWindowV1.Features()` in Go and
`device_audit_models.features.compute` in Python are the references, and the
41 shared vectors hold them within `1e-12 + 1e-12·abs(expected)`. Any other
feature version is rejected: Go returns an error matching
`ErrUnsupportedFeatureVersion` and Python raises `UnsupportedFeatureVersion`.
No endpoint collector reads SMART counters, so the endpoint vector is `incomplete` and the prediction `unknown`.

## Model artifact manifest, CT10 #101

[`device-audit.model-manifest.v1`](model-manifest-v1.md) is the signed record an
activating process checks before it loads a model artifact. It binds the artifact
SHA-256, architecture, parameter count, exact runtime name and version, the frozen
feature version and feature order, and the inference/training purposes under one
publisher Ed25519 signature. `ModelManifestV1.CheckActivation` in Go and
`device_audit_models.manifest.check_compatibility` in Python refuse a mismatched
runtime, feature ordering or digest, and an unknown or unsupported version, with
one stable code each. Python does not verify signatures. The fixtures use a
synthetic artifact; no model architecture is selected.

## Model artifact registry v1, FED07 #112

[The registry contract](model-registry-v1.md) defines the signed upload, the
stored entry, the digest-bound approval and the `active`/`candidate` references.
An upload verifies against the controller's configured publisher key before its
bytes are hashed. Only an approved inference artifact can be active. Go only;
no schema or Python reader yet.

## Device revocation v1, #90

[Device revocation](revocation-v1.md) defines an administrator request with an
opaque reason reference and the durable record the controller stores. Actor,
deployment, receiver time and enrollment digest are server-controlled. Shared
schema, Go and Python fixtures run through `make contract-check` before the
controller consumer.

## Device lifecycle v1, #314

[Device lifecycle](device-lifecycle-v1.md) defines the retire and remove
request, the durable lifecycle event, and the per-device history with its
signing and network key history and evidence cleanup schedule. Decoding rejects
repeated, differently cased, unknown and null keys. Go checks the cross-field
rules a schema cannot (state follows events, one open key of each kind, a key
ends once with a closed reason). Shared schema, Go and Python fixtures run
through `make contract-check` before the controller consumer.

## Component cohorts v1, FLEET01 #71

[Component cohorts v1](component-cohorts-v1.md) defines the request and
report contracts (`device-audit.component-cohorts-request.v1` and
`device-audit.component-cohorts.v1`) for aggregating deduplicated cross-device
component failures by durable `(component_type, component_model)` and optional
group or network segment over bounded non-overlapping windows, preserving
nullable rates and unattributed denominator tallies, plus projection onto
`lifecycle-v2` `ComponentTrendV2` slices. Go only; no Python reader yet.

## Alerts and notifications v1, WP30

[Alerts and notifications v1](alerts-v1.md) defines the console alerts page
(`device-audit.alerts.v1`), administrator acknowledgement response
(`device-audit.alert-acknowledge.v1`), the single `AlertKindV1` enum, and the
pull-based notification feed (`device-audit.notifications.v1`). Notification
events omit hardware serials, raw evidence contents, and user identities.

* [Hardware identity v1](hardware-identity-v1.md) covers private system and part serials on the mesh.
