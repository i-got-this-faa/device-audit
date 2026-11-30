# Fleet ingestion, storage and query limits, OPS05 #144

Record for [issue #144](https://github.com/i-got-this-faa/device-audit/issues/144).
Load-generator class: one Linux host, real PostgreSQL 16, synthetic signing
devices over loopback. It measures the controller and database. It does not
measure endpoint sensing capability, Windows collectors, the WireGuard
transport, Docker Compose or a production network.

## Acceptance status

| Item | Status | Evidence |
| --- | --- | --- |
| Reproducible load scenarios for enrollment, ingestion and history queries | Met | `TestFleetLoad`, `make fleet-load PROFILE=ci\|full`, JSON report with hardware and configuration |
| Publish tested fleet and storage limits with hardware and configuration | Met for one host | [capacity-limits.md](../operations/capacity-limits.md) |
| Retention scenario | Partly met | Audit-evidence purge has its own record ([#132](audit-retention-132.md)). Telemetry samples and `device_evidence` have no retention, so storage growth is measured and the gap is stated |
| Overload yields bounded queues and observable backpressure rather than silent loss | Met | admission limiters, `503` with `Retry-After`, exported counters; the harness asserts bounds, refusal accounting and no loss or duplicate after retry |
| Overload raises an alert | Met | `admission_overload` (`TestOpsAdmissionRefusalsAreObservableAndAlert`) |
| Load-generator evidence separated from real sensing capability | Met | the report's `environment.disclaimer`, the capacity guide and this record |

## Reproduction

```sh
TEST_DATABASE_URL='postgres://user@127.0.0.1:5432/device_audit_test?sslmode=disable' make fleet-load PROFILE=ci
TEST_DATABASE_URL=... make fleet-load PROFILE=full   # about a minute on 4 vCPU
```

The role must be able to create databases. The report is
`fleet-load-report.json`. The `database` CI job runs the `ci` profile.

## Scenarios and invariants

1. Enroll the fleet in four chunks. Chunks 1 and 3 run inside the default
   limits, chunks 2 and 4 against a tight limiter with 24 clients. A fleet-page
   checkpoint follows each chunk.
2. Send signed evidence for every device. The first half runs inside the default
   limits, the second half against a tight limiter with 32 clients that retry
   refused envelopes.
3. Read one device's history, inside the limits and against a tight limiter.
4. Measure table sizes and bytes per stored envelope.

Assertions are invariants, never timing thresholds, so a slow shared runner
cannot fail the build: limiter bounds hold, the limiter's refusals equal the 503s
clients saw, admitted equals answers received, the limiter drains, every
refusal has `Retry-After`, every device ends with the exact sequence and row
count, every acknowledgement verifies, history pages never exceed 100 samples and
a full page-through returns every stored sample. A tight-limiter stage that never
refused fails, so the overload is real.

## Results (full profile, 4 vCPU, PostgreSQL 16.15)

See [capacity-limits.md](../operations/capacity-limits.md) for the tables. In
short: 783 acknowledged envelopes per second at 6 in flight with p95 8.9 ms and
no refusal; overload refused 40,004 of 49,604 evidence requests with no lost or
duplicated evidence; fleet page p95 grew from 11.5 ms at 200 devices to 28.5 ms
at 800; one stored envelope costs 3,029 bytes.

## Not covered

- Docker Compose, a second host, tuned or remote PostgreSQL, replication.
- Real endpoints, sensing capability, WireGuard, relay throughput.
- Fleets above 800 devices; per-device fairness.
- Telemetry sample and `device_evidence` retention: it does not exist. A
  follow-up should add it before any long-running deployment relies on these
  numbers.
