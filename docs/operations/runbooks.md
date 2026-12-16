# Operator runbooks: deploy, recover, revoke, rounds, reports, anchors

These runbooks join the existing operations guides into one path an operator can
follow in order. They add no behavior. Each step names the guide that owns the
detail, the check that proves it worked, and what to do when it did not.
[The DOC06 validation record](../validation/operator-runbooks-65.md) says which
steps were run, which were only read against the code, and how a second
developer repeats them.

This is a single-host, self-hosted package. It is not a production
qualification, a service level or a recovery objective.

Request and response shapes for the routes used below are in the
[API reference](api-reference.md). To rerun the drills behind these runbooks on a candidate commit and
decide whether the evidence is current, see [release requalification](release-requalification.md).

## Rules for every runbook

- **Secrets.** Never put a secret in a command line, a ticket, a chat or a log.
  Read them from a file with mode `0600` owned by the service user. `docker
  inspect` shows the database password and GitHub client secret to anyone who can
  run it ([deployment](deployment.md)). The backup passphrase file stays on a
  different host from the backups it protects
  ([backup and restore](backup-restore.md#secret-handling-policy)). A bootstrap
  token is shown once, delivered privately and never put in a URL.
- **Administrator calls.** Every state-changing console call needs an
  administrator session authenticated within five minutes, the `X-CSRF-Token`
  from `GET /auth/session` and the exact configured `Origin`. A `403` means
  reauthenticate, not retry harder.
- **Opaque references.** A `reason_reference` matches
  `^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`. Use a ticket number. Do not put a
  person, serial number or free text in it.
- **Three separate identities.** Networking keys, device signing keys and chain
  commitments are different keys with different owners. No runbook below lets
  one stand in for another, and nothing on-chain holds a raw log or device ID.
- **Bounded control.** No step asks you to raise a limit without measuring it,
  retry without backoff, or run an unrestricted command on an endpoint. There is
  no remote shell, package deployment or configuration management here.
- **Stop on an unexpected result.** Record the output, leave the system as it
  is, and use the failure path in that step.

## 1. Deploy

Follow [deployment](deployment.md). Then check the host:

| Check | Pass | If it fails |
| --- | --- | --- |
| `docker compose ... logs controller` | migrations applied, listener bound | A failed migration or unreachable database stops the controller with the reason. Fix it and restart; nothing applies twice. |
| `curl --cacert <ca> https://<origin>/healthz` | `database=connected`, a `schema_version`, `status` not `degraded` | `503 degraded` names the failing dependency. |
| `curl ... /readyz` | `200` | Strict readiness; see [health and alerts](health-metrics.md). |
| Anonymous `GET /console/api/devices` | `401` | A `200` means the console boundary is open. Stop and do not enroll devices. |
| `sh tools/deploy-smoke.sh` on a spare host | exits 0 and cleans up | Output names the failing path. It needs a running Docker daemon. |

Finality limit: without `DEVICE_AUDIT_CHAIN_INDEPENDENT_RPC_URL` no receipt is
ever reported finalized. A deployment that omits it is working as designed, not
broken.

Enroll an endpoint by issuing one bootstrap token per device
([enrollment](../../infra/enrollment/README.md#issue-and-redeem-one-credential),
[Windows install](windows-endpoint.md)). The controller adds its network public
key to `relay-admission.json` itself; no manual edit. The relay rereads that file
on each admission. Check `relay_admission` in `/readyz` stays `ok`.

Before an enrolled device sends its first accepted telemetry sample, it has no
recorded prediction and the console does not claim it is healthy. Once telemetry
is accepted, the controller records the first prediction asynchronously and
refreshes active devices at most once per `--prediction-min-interval` (default
`15m`) with a bounded `--prediction-sweep-interval` (default `5m`) catch-up
sweep. Without an approved active model, records still persist deterministic
condition and fault results with `model_unavailable` and explicit missing-signal
coverage; predictions expire after `1h` if telemetry stops.

### Optional part prices

After [opting in](deployment.md#optional-online-part-prices), open **Costs**
as an administrator. The page shows the last provider outcome since controller
startup. A cache hit leaves that status unchanged. To verify a fix, refresh a
confirmed public part. Check the new success time. A failed refresh can still
show an older estimate.

| Last outcome | Action |
| --- | --- |
| Key rejected | Run `sh infra/deploy/setup.sh --part-prices` on the controller host and enter a new key. |
| Quota exceeded | Retry after the quota resets. |
| Provider unreachable | Check outbound HTTPS from the controller. |
| Unexpected response | Check the provider API for format changes. |

For a missing part, check that the latest signed endpoint sample contains a
manufacturer and public part number. The controller uses the recorded inventory
when the latest sample has no component report or the inventory is newer.
The device link shows stored estimates by part. Fleet counts represent distinct
devices with each part, so multiplying by the count can miss repeated modules.
Use reviewed supplier quotes for installed costs.

## 2. Back up, restore and drill

Follow [backup and restore](backup-restore.md) and the
[disaster recovery drill](disaster-recovery-drill.md). The short form:

1. `backup` to a new directory. It prints a JSON summary and exits non-zero on
   any failure, removing the partial directory.
2. `verify` the backup, then verify again after copying it off the host.
3. On a clean host, start only an empty database, run `restore`, and only then
   start the controller. Do not start the controller on an empty database after
   a failed restore: it would migrate it and run as a new deployment.
4. Expect administrators to sign in again: the restore revokes every restored
   console session. Check `console_sessions_revoked` in the report.
5. Run `drill` on the restored host, with `--journal-dir`. It exits non-zero
   when a required category is empty, a limit you set is exceeded, or the
   revocation journal is missing, does not verify or is older than
   `--max-journal-age`.

Recovery limits you must accept:

- A backup restores the state at its snapshot. A revocation, retirement,
  removal or console role change made after it is kept in the **revocation
  journal** (`--revocation-journal-dir`), outside the database, and the restore
  re-applies it: pass `--journal-dir` and read `revocation_journal.applied` in
  the report. Keep a copy of the journal off the host. **If the journal is lost
  together with the host**, restore with `--accept-missing-journal`; the report
  then says `journal_missing`, and you must list the devices revoked since the
  backup time and repeat each revocation (section 3) before pointing endpoints
  at the host. Repeated rotation is not journaled.
- No point-in-time recovery, replication or incremental backup.
- The passphrase cannot be rotated in place. Make a new backup under the new
  passphrase, verify it, then destroy the old backups.

## 3. Revoke, retire, rotate and remove a device

In the console, open the device and use Manage device. It offers only the
actions the device's state allows and needs an administrator sign-in from the
last five minutes. Scripts use the administrator console API below. Each call
is idempotent: a repeat returns the original record with no second event.

| Situation | Action | Route |
| --- | --- | --- |
| Device lost, compromised or suspect | Revoke | `POST /console/api/devices/{id}/revocation` |
| Device taken out of service on purpose | Retire | `POST /console/api/devices/{id}/retirement` |
| Retired device's evidence must now age out | Remove | `POST /console/api/devices/{id}/removal` |
| Check what happened to a device | Read | `GET /console/api/devices/{id}/lifecycle-history` (viewer or administrator) |

Revoke:

```sh
curl --cacert "$CA" -b "$COOKIE_JAR" -X POST \
  -H "Origin: $ORIGIN" -H "X-CSRF-Token: $CSRF" -H 'Content-Type: application/json' \
  -d '{"schema_version":"device-audit.device-revocation-request.v1","device_id":"DEVICE","reason_reference":"TICKET-123"}' \
  "$ORIGIN/console/api/devices/DEVICE/revocation"
```

Retire and remove use the same shape with
`device-audit.device-lifecycle-request.v1`. Results: `201` new, `200` repeat,
`401`/`403` denied with no change, `400` bad request, `404` unknown device,
`409` conflicting state (revoking a retired device, removing an active one),
`503` storage failure or uncertain commit. After a `503`, repeat the request
and read the record it returns; do not assume either outcome.

After a revoke or retire:

1. Confirm the record: actor, `reason_reference`, time. `GET .../lifecycle-history`
   shows it and the ended key.
2. The controller removes the device's network public key from
   `relay-admission.json` within moments of the commit. Confirm the key is gone
   from the file and that `/readyz` reports `relay_admission` as `ok`. If the
   `relay_admission_stale` alert fires, the relay still holds the previous file:
   remove the key by hand, then fix the write (see
   [health](health-metrics.md)). An already open relay session is cut only when
   the peer next reconnects; an open tunnel to the controller is cut on its next
   request.
3. Confirm refusal: the device's next sample is rejected (`revoked_key`) and its
   mesh requests get `403`.

Reinstatement does not exist. Revocation cannot be cleared, and neither can
retirement. To bring the hardware back, enroll it as a new device with a new
bootstrap token.

Rotation:

- **Device signing key and network key.** A local administrator adds a
  `rotate_identity` request to the device's `service.json` and restarts the
  service, which rotates before it samples (steps in the
  [Windows guide](windows-endpoint.md#rotate-device-keys)). The console cannot
  start it. If the device is lost, stolen or proven compromised, do not rotate:
  revoke it (section 1) and enroll a new device. Do not edit key files by hand;
  an interrupted rotation is resumed on the next start, and the controller
  refuses any key it has superseded. After a network rotation the controller
  updates `relay-admission.json` itself; confirm `/readyz` shows
  `relay_admission` ok.
- **Controller acknowledgement, audit, diagnostic and relay keys.** These are
  not rotated in place; the supported response is a new deployment
  ([decision](../validation/rotation-operator-313.md)). If one is exposed:
  1. Stop the exposed controller. Keep its database, journal and backups as
     sealed evidence; do not restore them into the new deployment.
  2. Stand up a new deployment on new hosts or volumes with `bootstrap.sh`,
     which generates new `ack.key`, audit, diagnostic and relay keys and a new
     mesh identity.
  3. Distribute the new public keys and region file, issue a new bootstrap token
     per device, and enroll each device again (the Windows guide's
     reinstall-with-bootstrap path). A device enrolled with the old deployment is
     refused by the new one.
  4. Record in the incident log which key was exposed, the cutover time, and that
     old evidence is verifiable only against the old deployment's keys. Say so
     rather than claiming a rotation.
- **TLS certificates, GitHub client secret, database password, backup passphrase.**
  Replace the file or value and restart the service; for the passphrase, see
  section 2.

## 4. Federated rounds

The console shows rounds; it does not run them.

- `GET /console/federated` and `GET /console/federated/{round}` (viewer role)
  show the round, participants, accepted updates, aggregation, held-out
  evaluation and promotion as separate stages.
- **Limit: there is no HTTP route to open, cancel, close or aggregate a round.**
  Those calls exist as the Go `federated.Coordinator` API only
  ([round lifecycle](../../internal/controller/federated-rounds.md)). Nothing
  schedules `CloseExpiredRounds`; a round closes when a later call touches it
  after its deadline. An operator cannot trigger a round from this package.
- Endpoints submit one staged envelope each to `POST /v1/federated/updates`
  over their own mesh connection. There is no operator submission command.
- A round page that shows **Denied** (`502`) means a stored aggregation,
  evaluation or promotion failed its integrity check. Treat it as an incident:
  do not promote a model from that round and keep the database for review.
- A `federated_round_failures` alert means three failed aggregations in 24
  hours. Read the reasons on the round pages (`no_updates`,
  `insufficient_participants`, `aggregation_failed`). Revoked or retired devices
  are refused as participants by design.
- Aggregation is not promotion. Only a stored promotion decision makes a
  candidate the active model. The real two-endpoint round is still untested
  ([TST10](../validation/training-rollout-142.md)).

## 5. Reports and exports

Administrator session; both routes are read-only.

| Report | Route | Limits |
| --- | --- | --- |
| Device lifecycle (recommendation, sustainability, longevity, citations) | `GET /console/exports/devices/{device}/lifecycle[?window_days=N]` | 25 devices, 2 MiB |
| Fleet audit manifests with verification and anchor state | `GET /console/exports/audit-manifests[?device_id=...&limit=N]` | `limit` 1 to 50; `truncated` is set when more exist |

Any other or repeated query key is `400`. A document over 2 MiB is `413` and is
never cut, so narrow the query. The export carries opaque references, not key
material or evidence bytes. A manifest past retention is marked `expired`.

What an export does not say: its anchor state is the stored state, not a fresh
chain check, and endpoint truthfulness is `not_established`. Before relying on
an anchor, run section 6. An export is not a regulatory report, a
privacy claim or a prediction guarantee.

## 6. Verify an anchor

1. Open `/console/audit-manifests/{id}` and press **Verify now**, or call
   `GET /console/api/audit-manifests/{id}/anchor/verification` as an
   administrator. Each call re-reads the evidence and the chain and writes
   nothing.
2. Read the verdict and its reason. Every report states
   `scope: integrity_only` and `endpoint_truthfulness: not_established`:
   verification covers integrity and finality of a commitment, never whether the
   device told the truth.

| Verdict | Meaning | Operator action |
| --- | --- | --- |
| `verified` | Evidence intact, request and chain agree, finalized on both nodes | None. |
| `pending` | Not included, or above the finalized head, or no independent node | Wait. If it lasts past two hours (`anchor_pending_too_long`), check the independent node and the finalized head. |
| `unverified` | Node outage, nodes disagree, or no request or transaction | Check both RPC URLs and the chain ID. Do not treat as failure or success. |
| `reverted` | Failed, reorganized out, or the nonce was consumed elsewhere | Find the cause before resubmitting. A reverted anchor is not finality. |
| `wrong_digest`, `wrong_chain` | Evidence or request differs from the chain, or the node serves another chain or registry code | Stop. Compare the reason with [the verdict table](../validation/chain-receipt-verification-127.md#verdicts) and escalate. |
| `evidence_missing`, `evidence_expired`, `evidence_invalid` | Evidence absent, past retention, or a signature fails | Restore from a verified backup if absent. Expired evidence cannot be re-verified. |

HTTP `401`/`403`/`404`/`503` is shown as an access or availability message,
never as a verdict. A `503` on the route means the verifier is not configured:
set `--chain-descriptor-file`, `DEVICE_AUDIT_CHAIN_RPC_URL`,
`DEVICE_AUDIT_CHAIN_SIGNER_URL` and the independent RPC URL.

To anchor a manifest, an administrator sends
`POST /console/api/audit-manifests/{id}/anchor`. The signer service holds the
chain key; the controller never does. A fee ceiling or the rolling 24-hour
budget refuses a request before signing, and a later attempt reuses the same
logical request. Do not raise the ceiling to clear a refusal without reading
[the anchorer record](../validation/chain-anchorer-52.md).

Finality limits: finality here is local to the nodes you configured. With one
node it is not independent. A stored `finalized` observation is never trusted
over a fresh check. No Base Mainnet or Sepolia evidence exists yet.

## 7. Alerts and overload

Use the [alert runbook](health-metrics.md#runbook) and
[capacity limits](capacity-limits.md). Every response is bounded:

| Alert | First response | Never |
| --- | --- | --- |
| `admission_overload` | Read `device_audit_admission_refused_total{class,cause}`. Endpoints keep their spool and retry with backoff, so nothing is lost. Check disk and PostgreSQL. | Raise `--*-max-in-flight` past the free share of the pool of ten without raising the pool and rerunning `make fleet-load PROFILE=full`. Raise any queue beyond its coded bound. |
| `database_unavailable` | Check PostgreSQL and the network path; verify `/readyz` returns `200` afterwards. | Start a second controller on an empty database. |
| `relay_unavailable` | Check the relay container with `docker compose ... ps relay` and `docker compose ... logs relay`, using the project and env files from [deployment](deployment.md#set-up-a-host-with-one-command), then its certificate and TCP port; HTTPS enrollment and console keep working while new mesh sessions wait. | Reissue `relay.crt` while the previous pair is recoverable; that breaks every endpoint's pin. |
| `relay_admission_stale` | Check controller write access to `relay-admission.json`, disk space, and `relay admission could not be published` in the controller log; until publication recovers, remove any revoked key by hand (section 3). | Leave a revoked key in `relay-admission.json` while waiting for recovery. |
| `storage_errors` | Read the log around the first failure: restart, pool exhaustion or a full disk. | Delete rows by hand. |
| `ingestion_lag` | Check endpoint reachability and that devices are running. A quiet fleet at night also fires it. | Treat one silent device as visible here; it is not. |
| `federated_round_failures` | Open `/console/federated` and read the failed aggregation reasons (`no_updates`, `insufficient_participants`, `aggregation_failed`; section 4). | Promote a candidate from a round whose integrity check failed. |
| `anchor_reverted`, `anchor_pending_too_long`, `chain_unavailable` | Section 6. | Resubmit before finding the cause. |

Measured limits (one host, synthetic devices) are in
[capacity limits](capacity-limits.md). Telemetry samples have no retention, so
disk is the binding limit; plan from the storage table and watch free space.
