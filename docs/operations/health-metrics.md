# Operational health, metrics and alerts, OPS04 #135

The controller reports its own health from live checks. Nothing here names a
device, account, manifest, round, transaction or evidence ID, and every metric
has a fixed name with a fixed, small label set, so the number of series does not
grow with the fleet. This is a single-controller software feature; it is not an
availability, monitoring-service or production qualification.

## Endpoints

| Route | Access | Purpose |
| --- | --- | --- |
| `GET /readyz` | none | `200 ready` only when every configured dependency answers its check; otherwise `503 not_ready`. The body lists each dependency as `ok`, `failing` or `not_configured` and nothing else. |
| `GET /healthz` | none | The existing summary. With a durable database it now checks live: `status` is `degraded` and the HTTP status `503` while a dependency fails, and `database` reads `unavailable` rather than the value recorded at startup. |
| `GET /metrics` | `Authorization: Bearer <token>` | Prometheus text. Served only when `--metrics-token-file` names a file holding a token of at least 24 bytes; otherwise the route does not exist. |
| `GET /v1/notifications` | `Authorization: Bearer <token>` | Pull-based alert event stream (`opened`, `acknowledged`, `resolved`) ordered by cursor. Served only when `--notifications-token-file` names a file holding a token of at least 24 bytes; otherwise the route does not exist. See [notifications-api.md](notifications-api.md). |
| `GET /console/api/alerts` | viewer or administrator session | Cursor-paginated fleet alerts with filters (`state`, `severity`, `kind`, `device`) and open counts. `controller_ops` alerts are visible to administrators only. |
| `POST /console/api/alerts/{id}/acknowledge` | fresh administrator session + CSRF | Marks an open alert acknowledged by the signed-in administrator. |
| `GET /console/api/ops/health` | administrator session | The same snapshot as JSON, with every alert and its state. |

Dependencies, the only values of the `dependency` label:

- `database`: a PostgreSQL ping within three seconds.
- `relay`: a TCP connection to the self-hosted DERP relay within three seconds
  (mesh transport only). It does not repeat the TLS and DERP ping of the
  startup check, because that needs the mesh state lock the running node holds.
- `relay_admission`: the controller-written relay admission file
  (`--relay-admission-file`). Failing after a publication fails, or when none
  succeeded within three intervals (90 s).
- `chain`: the trusted node, and the independent node when configured, answer
  `eth_chainId` with the pinned chain (anchoring configured only). Wrong chain
  counts as failing.

Results are reused for five seconds so scrapes do not multiply database load.
The controller also evaluates every 30 seconds so the storage-error window and
alert transitions are observed without a scraper. Each alert logs once when it
fires and once when it recovers.

## Metrics

| Metric | Labels | Meaning |
| --- | --- | --- |
| `device_audit_ready` | none | 1 when every configured dependency answers. |
| `device_audit_dependency_up` | `dependency` | 1/0 per configured dependency. Unconfigured ones are omitted. |
| `device_audit_storage_errors_total` | none | Failed repository calls since start. A caller that disconnected is not counted. |
| `device_audit_ingestion_newest_sample_age_seconds` | none | Age of the newest accepted telemetry sample. |
| `device_audit_federated_aggregation_failures` | none | Failed, non-cancelled aggregations in the last 24 hours. |
| `device_audit_anchor_transactions` | `state` = `pending`, `finalized`, `reverted`, `unverified` | Anchor transactions by newest observed state (no observation counts as pending). |
| `device_audit_anchor_oldest_pending_age_seconds` | none | Age of the oldest transaction still pending or unverified. |
| `device_audit_admission_in_flight` | `class` = `evidence`, `enrollment`, `query` | Requests of that class running now. |
| `device_audit_admission_queued` | `class` | Requests waiting for a slot now. |
| `device_audit_admission_limit` | `class`, `kind` = `in_flight`, `queue` | The configured bounds. |
| `device_audit_admission_admitted_total` | `class` | Requests admitted since start. |
| `device_audit_admission_refused_total` | `class`, `cause` = `queue_full`, `wait_timeout` | Requests refused with 503 and `Retry-After` since start. |
| `device_audit_alert_firing` | `alert`, `severity` | 1 while that alert fires. |

A series that needs the database is omitted while the database fails. It is
never exported as zero, so an outage cannot look like a quiet system.

## Alerts and thresholds

| Alert | Severity | Fires when | Clears when |
| --- | --- | --- | --- |
| `database_unavailable` | critical | the database ping fails or exceeds three seconds | it answers again |
| `relay_unavailable` | critical | the relay refuses a TCP connection | it accepts one |
| `relay_admission_stale` | critical | the admission file could not be published, so the relay may still admit a revoked, retired or superseded key | a publication succeeds |
| `chain_unavailable` | warning | a chain node fails or serves another chain | all nodes answer as the pinned chain |
| `storage_errors` | warning | 5 or more storage errors within 5 minutes | a full 5 minutes pass without 5 |
| `ingestion_lag` | warning | newest accepted sample older than 15 minutes | a new sample is accepted |
| `federated_round_failures` | warning | 3 or more failed, non-cancelled aggregations within 24 hours | fewer than 3 remain in the window |
| `anchor_reverted` | critical | any anchor transaction's newest observation is reverted | its newest observation changes |
| `admission_overload` | warning | 10 or more requests refused by an admission limiter within 5 minutes | a full 5 minutes pass below 10 |
| `anchor_pending_too_long` | warning | the oldest pending or unverified transaction is older than 2 hours | none is older |

The thresholds are provisional defaults in code (`OpsThresholds`), not
calibrated to any fleet or service level. Ingestion lag measures the newest
sample across the whole deployment, so a quiet fleet at night also fires it; it
does not see one device going silent.

## Runbook

- **database_unavailable**: check PostgreSQL and the network path. The controller
  keeps running but reports not ready; durable reads and writes fail until it
  returns. Verify `/readyz` returns `200` afterwards.
- **relay_unavailable**: check the relay container, its certificate and port.
  HTTPS enrollment and administration keep working; new mesh sessions fail.
- **relay_admission_stale**: the relay keeps the previous complete file, so a
  device revoked since then may still open relay sessions. Check that the
  controller can write the directory of `relay-admission.json` (`/config` is
  mounted writable for the controller), disk space and the controller log line
  "relay admission could not be published". It republishes every 30 seconds and
  clears itself; until then remove the key by hand (runbook section 3).
- **chain_unavailable**: check the RPC and independent node URLs and the chain
  ID. Receipts stay pending, never finalized, while a node is down.
- **storage_errors**: read the controller log around the first failure; usually a
  database restart, pool exhaustion or a full disk.
- **ingestion_lag**: check that endpoints can reach the controller or relay, and
  that the enrolled devices are running.
- **federated_round_failures**: read the failed aggregation reasons in the round
  console (`no_updates`, `insufficient_participants`, `aggregation_failed`).
- **anchor_reverted**: open the audit manifest, run the chain verification, and
  resubmit only after finding the cause. A reverted anchor is not finality.
- **admission_overload**: offered load exceeds what the database sustains, so the
  controller is refusing work with 503. Endpoints keep their spool and retry with
  backoff, so nothing is lost. Read `device_audit_admission_refused_total` for the
  class, then check disk and PostgreSQL. See
  [capacity-limits.md](capacity-limits.md) before raising limits.
- **anchor_pending_too_long**: the independent node may be missing or behind, or
  the finalized head has not advanced. Without an independent node, receipts
  never finalize.

## Fleet and operational alert evaluator

Alongside live `OpsHealthService` checks, a background evaluator runs in the
controller (default every 1 minute, `--alert-eval-interval`) and writes durable
alerts to PostgreSQL. Passes are serialized with a PostgreSQL advisory lock so
two controller replicas can run safely without duplicating alerts, bounded per
pass, and require two consecutive clear passes before resolving so transient
flickers do not flap. Database read failures never open or resolve alerts.

Evaluated kinds (`packages/contracts/alerts_v1.go`):

- `device_silent`: an enrolled, non-revoked device has not reported for longer
  than `--alert-silent-after` (default `24h`, distinct from the console's
  15-minute offline display threshold because laptops sleep).
- `device_never_reported`: an enrolled, non-revoked device has sent no evidence
  more than 1 hour after enrollment.
- `component_critical` and `component_degraded`: derived from the existing
  `condition-rules.v1` assessment on stored evidence.
- `hardware_changed`: opened per device (`warning`) when `hardware_changes`
  records a non-initial `replaced` or `removed` part. Summarizes only component
  ID and change kind (never a serial), stays open until an administrator
  acknowledges it, and resolves on the next evaluator pass.
- `controller_ops`: derived from the firing `OpsThresholds` alerts above, or an
  agent rollout that [paused](agent-updates.md).
  Visible only to administrators on `/console/api/alerts`.

External systems can poll `GET /v1/notifications` for ordered alert transitions
without serial numbers, raw evidence contents, or user identities; see
[notifications-api.md](notifications-api.md).

## Scope limits

- `OpsHealthService` metrics and `/readyz` reflect one controller process;
  durable alerts and `/v1/notifications` are shared in PostgreSQL and
  coordinated across replicas by an advisory lock.
- Pull-only alert delivery. Point Prometheus at `device_audit_alert_firing`,
  poll `GET /v1/notifications` with `--notifications-token-file`, or read
  `/console/api/alerts`. Outbound delivery (email, Slack, or webhooks) is out of
  scope.
- No histograms and no request-rate metrics.
