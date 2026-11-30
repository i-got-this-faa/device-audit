# Device lifecycle contract, SEC12 #314

Record for [issue #314](https://github.com/i-got-this-faa/device-audit/issues/314),
a release blocker found in [#67](release-blockers-67.md). The issue asks for the
contract first and the controller change second, as two pull requests.

## Contract PR

`packages/contracts` gains `device_lifecycle_v1.go`, `device-lifecycle-v1.md`,
`device-lifecycle-v1.schema.json`, 31 golden vectors
(`fixtures/device-lifecycle/v1-vectors.json`), 7 raw-wire cases, a Go test, a
Python reader test and conformance entries for the three record versions. It
changes no controller code.

Reproducer: before this change no contract, schema or vector existed for these
records, and the controller's own decoder accepted a request that repeats
`device_id` (the last value wins) or spells it `Device_id`. The vectors and
`TestDeviceLifecycleStrictJSON` fail on that wire shape; `TestDeviceLifecycleV1Vectors`
could not compile without the types.

| Item | Test | Result |
| --- | --- | --- |
| Types, strict decoding, `Validate` | `TestDeviceLifecycleV1Vectors` (31 subtests), `TestDeviceLifecycleStrictJSON`, `TestDeviceLifecycleRoundTrip` | Pass |
| JSON schema, Python reader, raw-wire cases | `make contract-check` (venv with `rfc3339-validator`) | Pass: 408 golden vectors, 98 wire cases, 38 reader versions |
| Registered in the conformance catalogue | `device-lifecycle-v1` suite in `conformance-v1.json`; the repeated-key case is `invalid_json` in Go and Python and `accepted` by the schema, as for the other contracts | Pass |

## Controller PR

`internal/controller` aliases the contract types and constants, so no caller
changed, and decodes the retire and remove request body with the contract
reader. The only behavior change: a body that repeats a key, spells a key in
another case, sets a field to null or has trailing data is now 400. Before, the
last of a repeated `device_id` won, so a body naming one device twice retired the
device named last.

| Item | Test | Result |
| --- | --- | --- |
| Failing reproducer | `TestDeviceRetirementRemovalAndKeyHistory` with a repeated `device_id`, `Device_id` and a null reason: before the change the repeated-key body returned 201 and retired the device; after, 400 and nothing written | Fail before, pass after |
| No behavior change otherwise | The retirement, removal, rotation and relay admission tests, and the whole `internal/controller`, `apps` and `infra` suites | Pass |
| Served records satisfy the contract | `Validate()` on the retirement event and on the retired, removed, revoked-then-removed and rotated histories (superseded signing and network keys) | Pass |

## Other controller-local console records

| Record | Decision | Reason |
| --- | --- | --- |
| `device-audit.audit-anchor-record.v1` | Deferred | It wraps the anchor state machine (receipt observations, attempts, finality) and a `ModelActorV1`; the vocabulary of anchor and receipt states needs its own contract review with the chain commitment work, and the route is read-only. |
| `device-audit.diagnostic-assignment-record.v1` and `-list.v1` | Deferred | Console views over the signed `diagnostic-assignment.v1` plus result and state fields that are still changing with the probe catalogue; a list contract needs paging and ordering rules decided first. |

Neither is an authorization-critical write route. They stay controller-local and
are listed in the release notes as having no shared schema.

## Not tested

The schema's `date-time` format is asserted only where the Python environment
has `rfc3339-validator`. Fixtures carry UTC timestamps with no fraction; the
controller serves RFC 3339 with up to microseconds, which the Go decoder accepts
and the schema's `date-time` format allows.
