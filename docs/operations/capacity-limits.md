# Capacity limits and overload behavior, OPS05 #144

What the controller and its PostgreSQL were measured to absorb, what happens
beyond that, and what an operator sees. Every number comes from
`make fleet-load` (`internal/controller/fleet_load_test.go`) and is
**load-generator evidence**: synthetic devices that hold real Ed25519 keys and
sign real envelopes but sense nothing. These figures bound the controller and
database. They say nothing about endpoint sensing capability, Windows collector
cost, WireGuard or relay throughput, or a production network.

## Measured environment

| Item | Value |
| --- | --- |
| Host | Linux amd64, 4 vCPU Intel Xeon @ 2.1 GHz, 16 GB RAM, cloud sandbox |
| PostgreSQL | 16.15 on the same host, default configuration, database pool of 10 (`infra/database`) |
| Controller | one process, Go 1.27.4; handlers driven in process over loopback |
| Transport | no WireGuard tunnel, no relay, no Docker Compose deployment |
| Profile | `full`: 800 devices, 22,176 stored envelopes, 3,000 stored for one device |

A different host, disk or PostgreSQL configuration changes every number below.
Rerun `make fleet-load PROFILE=full` there before relying on them.

## Published limits (tested)

| Dimension | Tested value | Result |
| --- | --- | --- |
| Enrolled fleet | 800 devices | all enrolled, none lost, in four chunks |
| Evidence ingestion, inside the limits | 12,576 envelopes at 6 in flight | 783 acknowledged per second, p50 5.2 ms, p95 8.9 ms, p99 12.5 ms, 0 refused |
| Enrollment, inside the limits | 800 requests at 2 in flight | about 500 per second, p95 5.5 ms, 0 refused |
| History page (100 samples) | 400 requests at 2 in flight | about 94 per second, p50 19.7 ms, p95 29.2 ms |
| Fleet device page (100 rows) | 200, 400, 600, 800 devices | p95 11.5, 17.2, 23.6, 28.5 ms (grows with fleet size) |
| Stored size of one evidence envelope | 3,029 bytes with indexes | see storage below |

Reading the ingestion number: 800 devices at the 15 second fast cadence
(`packages/telemetry/cadence.go`) send about 53 envelopes per second, roughly
15 times below the measured ceiling on this host. Storage, not ingestion,
binds first.

### Storage

| Cadence | Per device per day | 1,000 devices per day | 1,000 devices per year |
| --- | --- | --- | --- |
| 15 s | 17.4 MB | 17.4 GB | 6.4 TB |
| 60 s | 4.4 MB | 4.4 GB | 1.6 TB |
| 300 s | 0.9 MB | 0.9 GB | 0.3 TB |

Computed from 3,029 bytes per stored envelope (a freshly loaded table: no bloat,
no WAL, no backups). Enrollment adds about 3 KB per device.

**There is no retention for telemetry samples or `device_evidence`.** Only
audit evidence is purged (`PurgeExpiredAuditEvidence`). Until a retention policy
exists, the table grows without bound and the disk is the real fleet limit.
This is an open gap, not a tested capability.

### Fleet page cost

`GET /console/api/fleet/devices` returns at most 100 rows, but each request
scans the whole fleet, so latency grows with enrolled devices (about 11 ms at
200 and 29 ms at 800). It is bounded by the query limiter, not by the page size.
Past 800 devices the growth is extrapolation, not a measurement.

## Overload behavior

Three admission limiters sit in front of PostgreSQL: `evidence` (mesh
`POST /v1/evidence`), `enrollment` (`POST /v1/enrollment/challenges` and
`/v1/enrollment`) and `query` (console `GET /console/api/*` except the
administrator health view). Each keeps a fixed number of requests in flight and
a short bounded queue behind them. A request that finds the queue full, or waits
longer than the maximum wait, is refused at once with `503`, `Retry-After`, and a
body naming only the class and cause. A refused request never reaches storage.

| Class | In flight | Queue | Max wait | Flags |
| --- | --- | --- | --- | --- |
| evidence | 6 | 64 | 2 s | `--evidence-max-in-flight`, `--evidence-max-queue` |
| enrollment | 2 | 32 | 2 s | `--enrollment-max-in-flight`, `--enrollment-max-queue` |
| query | 2 | 32 | 2 s | `--query-max-in-flight`, `--query-max-queue` |

`--admission-max-wait` sets the wait for all three. The in-flight limits sum to
10, the database pool, so admitted work never waits on the pool. The settings are
bounded in code (1024 in flight, 4096 queued, one minute) so a typo cannot
become an unbounded queue. Health and metrics routes are never limited.

### What the load run showed

The overload stages used a deliberately tight limiter (2 in flight, 4 queued,
150 ms for enrollment and evidence; 1 in flight, 2 queued, 100 ms for queries)
and 24 to 32 concurrent clients, on the `full` profile:

| Stage | Requests | Accepted | Refused 503 | Peak in flight | Peak queued |
| --- | --- | --- | --- | --- | --- |
| Enrollment (chunk 4) | 1,826 | 400 | 1,426 | 2 | 4 |
| Evidence | 49,604 | 9,600 | 40,004 | 2 | 4 |
| History reads | 400 | 7 | 393 | 1 | 2 |

In every overload stage the harness asserts, and the run passed:

- the limiter never exceeded its in-flight or queue bound;
- the limiter's refusal count equals the 503s clients saw, and its admitted
  count equals the answers clients got, so nothing is silent;
- every refusal carried `Retry-After`;
- after clients retried the same signed envelope (as the endpoint spool does),
  every device held exactly its sequences: last sequence and stored row count
  matched, so there was no loss and no duplicate;
- a client could still page through the complete history afterwards, 100 samples
  per page at most.

The refusal counts above are large because the test clients retry after a few
milliseconds. A real endpoint backs off, so it generates far fewer.

### What an operator sees

`device_audit_admission_in_flight`, `_queued`, `_limit{kind}`, `_admitted_total`
and `_refused_total{class,cause}` are exported on `/metrics` and in the
administrator health view. The `admission_overload` warning fires when 10 or more
requests are refused within 5 minutes (`OpsThresholds.AdmissionRefusals`,
`AdmissionWindow`) and clears when a full window passes below that. See
[health-metrics.md](health-metrics.md).

## Operating guidance

- A rising `queued` gauge with no refusals means the limits are doing their job.
  Refusals mean offered load exceeds what the database sustains. Check disk and
  PostgreSQL before raising limits.
- Raising `--evidence-max-in-flight` above the free share of the pool of 10
  moves the wait from the limiter to the pool and removes the bound. Raise the
  pool and the limits together, then rerun `make fleet-load PROFILE=full`.
- Plan disk from the storage table, not from ingestion rate.

## Not covered

- The Docker Compose deployment, a second host, a separate database host, tuned
  PostgreSQL, replication or backup load during ingestion.
- Real endpoints, Windows collectors, the WireGuard tunnel and the relay.
- More than 800 enrolled devices, and per-device fairness: one noisy device can
  consume the evidence queue for all.
- Telemetry sample and `device_evidence` retention (does not exist), and
  retention load. Audit-evidence purge is covered by its own validation.
- A formal service level. These are measurements on one host, not guarantees.
