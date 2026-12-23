# Troubleshoot Windows endpoint collection and delivery

Use this runbook for an enrolled `DeviceAuditEndpoint` installation. For a
first install or an interrupted upgrade, start with the
[Windows endpoint walkthrough](windows-endpoint.md). Record the package
commit, Windows build, UTC incident window and delivery mode. Use a dedicated
test admission and a restorable lab image for fault injection.

## Identify the failing boundary

Use `sc.exe query DeviceAuditEndpoint` and `sc.exe qc DeviceAuditEndpoint` to
check the state, image path, configuration path and LocalService account. The
default evidence directory is
`%ProgramData%\DeviceAudit\Endpoint\evidence`. Use the paths in the installed
`service.json` if they differ. Check the timestamps in `service.log` and
`service.log.previous`, the Windows Service Control Manager events, and the controller's
last durable sample. The service can report `RUNNING` before the pipeline
queues a sample. A historic first-sample log entry only proves earlier activity.

Record counts, UTC timestamps and relevant error text with private values
removed. Keep raw service logs, envelopes, bootstrap credentials and private
state in the lab or deployment. Relay admission uses the X25519 network
identity. Envelope verification uses the Ed25519 device signing identity.
Controller acknowledgement and model publisher keys have their own roles.
Chain commitments are outside this procedure and carry no raw logs or device
identifiers.

## A sensor is denied or missing

1. Use the [LocalService sampling report procedure](windows-endpoint.md#verify-sensor-access-under-localservice).
   Allow a full sampling window, stop the service cleanly, inspect the report
   from that stop and start the service again. Match the source's reads, null
   counts, reasons and details to the incident. The GPU Engine denial fixture
   reported `permission_denied` with detail `pdh_access_denied`. Check
   separately for `sensor_unavailable`, `not_applicable` and
   `collection_error`. A null value means the reading is unknown or
   inapplicable. Preserve the reason.
2. Confirm the source is scheduled and its provider is available to the
   installed token. Restore the documented package grants if they drifted.
   For provider or driver issues, use the endpoint's approved maintenance
   procedure. Keep the service on LocalService with its installed service SID
   and minimum privileges. Leave a denied optional sensor null if it cannot
   be read under that policy. Escalate persistent denial of a required sensor.
3. Compare a new report after recovery and verify that unrelated sources
   still produce readings and signed telemetry. An all-null snapshot logs
   `snapshot without any known metric was not signed` on the first occurrence
   in a run. Such snapshots do not reserve a sequence. A probe in an
   administrator console uses a different token.

## The spool is offline, full or blocked by a disk error

1. Check whether `delivery` is configured. With no delivery object, the
   queue is local by design. With delivery enabled, `retained, retry in`
   in the spool log indicates a retryable send error. A
   `spool delivery stopped:` message requires investigation before a restart.
   If the log says `mesh request failed; commit outcome may be uncertain`,
   keep the head intact and check the controller for a durable receipt.
   Check the controller acknowledgement, mesh peer admission and any
   authenticated rejection. In particular, a verified `revoked_key` ends
   the admission and stops collection. Follow the
   [retirement and retention procedure](../validation/service-uninstall-137.md).
2. The log `signed evidence spool full; retained queued records and rejected new evidence`
   means the configured byte or record cap prevented an append. The worker
   preserves older records and continues sampling. Restore approved delivery
   to free capacity. Keep `spool-*.json`, the acknowledgement and sequence
   state intact. For a stopped checkpoint, use the
   [TST08 measurement procedure](../validation/spool-recovery-140.md#windows-qualification-procedure).
3. For a disk write failure, check the SCM exit and `pipeline failed:` log
   if it could be written. Restore free space on the evidence volume without
   removing endpoint state, then start the service. Startup discards safe
   uncommitted `spool.pending` and checks the committed records. A
   `committed spool record has no final newline` error means committed data
   requires investigation. Stop and preserve it. Manual truncation or deletion
   can destroy signed evidence.
4. Confirm the controller accepts the retained sequences once and that the
   endpoint retires them after verifying matching signed acknowledgements.
   A lost response can be retried using the exact signed head while the
   controller still holds the accepted record, even if the envelope has
   since expired. The service archives a head itself after the controller's
   signed `expired` rejection. In other cases, reconcile an expired head with
   the controller before archiving it. For an expired head confirmed never accepted, the
   [owner-only archive command](../../apps/endpoint-agent/README.md#signed-evidence-spool-tel03-27)
   preserves its bytes without acknowledging it. Use it only with an
   authorized state-owner maintenance path and the writer stopped. The
   packaged LocalService state is private. If that maintenance path is
   unavailable, leave the head in place and escalate. Keep the latest
   archived sequence locally if exporting older archives.
5. Reconcile known overflow counts, write failures and new durable samples.
   The first overflow alert is per run. Use completed summaries where
   available. An interrupted run can lose its count. Spool rejects and
   failed writes can leave gaps because signing reserved the sequence first.
   Keep unexplained gaps unclassified. Draining retained evidence cannot
   recover snapshots that never committed.

## Identity or sequence state cannot be loaded

1. Stop the service and preserve the private state and evidence in place.
   Record the actual error. For example, `identity decryption failed` is
   the load error when the protected bytes cannot be opened. On Windows,
   confirm the expected machine, LocalService context and installed ACLs.
   An interactive administrator attempt is a different DPAPI context.
   `identity unavailable; explicit enrollment required for first provisioning`
   can also occur on an existing installation with unreadable or missing key
   state. Check for an existing admission before considering any provisioning.
   `sequence state missing beside admission; refusing to reset; reconcile with operator`
   and `sequence state checksum failed` require sequence reconciliation.
2. Keep `identity.keys`, `admission.json`, `sequence.state`, any
   `rotation.journal` and the spool together. Use the
   [NET06 rotation procedure](../validation/identity-rotation-130.md) for an
   interrupted rotation. A verified accepted journal can finish on open.
   A pending rotation needs the same request resumed through its original
   rotation flow. Deleting the journal discards that recovery path.
3. Have the operator reconcile admission and key history, local reservations,
   queued evidence and the controller's accepted high-water mark. A backup
   can be behind the local reservation mark even when it matches the last
   controller receipt. Consider recovery of the original state only if its
   DPAPI context, identity continuity and reservation history can be
   established. The agent has no repair command for a corrupt key or
   sequence file. Keep the service stopped if continuity is uncertain.
4. If the original state is unrecoverable, use an explicit administrator
   retirement and new enrollment decision. Preserve the old evidence and
   document the loss or inability to deliver it. A new admission cannot
   deliver old envelopes by re-signing them. Never remove key, receipt or
   sequence files to force startup, and never use purge or reinstall to
   bypass retirement. After recovery of the original state, require matching
   admitted keys and a newly accepted sequence above the reconciled mark.

## A key rotation fails or stops

A rotation requested in `service.json` (see [Rotate device keys](windows-endpoint.md#rotate-device-keys))
or by `--rotate-identity` fails with one of these:

| Message | Meaning and next step |
| --- | --- |
| `identity storage is in use` | The service holds the identity. Stop `DeviceAuditEndpoint`, then run again. |
| `queued evidence is signed by the current signing key ...` | A signing rotation needs an empty spool. Run `--spool-drain` until it ends, then rotate. If delivery is blocked, fix that first (spool section above). |
| `rotate_identity requires delivery settings` | The service config has no `delivery` block, so there is no controller to rotate against. |
| `rotate_identity request ... is already applied` (log) | The device no longer holds the key the request names. Nothing was done; remove `rotate_identity` from `service.json`. |
| `rotation outcome is unknown ... run the same command again` | The relay or controller did not answer, or the answer could not be verified. `rotation.journal` is kept. Run the same command when the relay and controller are reachable; do not delete the journal. |
| `the controller refused the rotation (reason)` | A signed refusal. The identity is unchanged. A revoked or retired device cannot rotate; enroll a new device. |

A rotation that was interrupted is finished by the next start that still has the
request, or by a start with an accepted journal. While `rotation.journal` is open
the service cannot sign, so a long controller outage during a rotation holds back
new evidence until it ends; remove the request only after the journal is gone.

## A model download or startup activation is rejected

1. A failed download leaves any earlier verified stage in place.
   `digest_mismatch` indicates that downloaded bytes differ from the signed
   digest. The truncated-transfer fixture returned
   `read model download: unexpected EOF`. Match `invalid_signature`,
   `runtime_mismatch` or `feature_order_mismatch` to the approved publisher,
   runtime or feature order before retrying. If the registry rejected the
   candidate, leave the promoted model in place and send the rejection to
   the model operator.
2. Check `endpoint model activation rejected: health_check_failed` for a
   failed readiness probe and `endpoint model activation rejected: interrupted`
   for an uncommitted attempt found on restart. These cases retain the prior
   selected model. Preserve the activation journal, configured base and
   working slots. For `endpoint model activation commit uncertain: journal_write_failed`,
   resolve the storage problem and confirm what the surviving journal selects
   on restart before reporting a rollback or a successful activation.
3. Use the [approved model staging procedure](../../apps/endpoint-agent/README.md#stage-an-approved-registry-model-fed04-44)
   with the service stopped and an authorized state-owner maintenance path.
   A normal restart skips a stage whose digest is already recorded as
   attempted. A byte-identical restage also has that digest. Use a new
   verified stage after the operator resolves the rejection. Escalate if no
   supported maintenance path exists for the packaged LocalService state.
   Keep the trust checks and ML05 requirements in place.
4. Check which artifact is selected and that signed collection continues.
   `unknown` with `model_unavailable` can reflect a failed worker or
   rejected model. `unknown` with `insufficient_evidence` can occur with a
   working model when input features are missing. The packaged sampler
   lacks the SMART inputs for scored inference. Readiness and fresh signed
   telemetry establish separate outcomes from a scored prediction.

## Enrollment reports an untrusted certificate

`TLS certificate untrusted` means the installer does not trust the
controller's certificate. Installers include the CA that setup created, so
this follows a CA change (setup printed `the controller CA changed`) or an
installer created before the change.

1. Create a new installer in Onboarding and run it on the machine.
2. If the controller uses a certificate from another CA, add that CA under
   **Additional CA certificate** before creating the installer.
3. Revoke the older installers in Onboarding.

Endpoints that finished enrolling deliver over the mesh and are unaffected.

## Enrollment on a proxy-only or HTTPS-inspecting network

The agent connects to the controller directly and trusts only the
controller's CA. It does not use a system or WinHTTP proxy, so its pinned
TLS connection cannot be intercepted.

- `TCP connection failed` or `controller request timed out` on a network
  that only allows outbound traffic through a proxy: allow direct HTTPS
  from the endpoints to the controller address and port, and to the relay
  port that setup printed.
- `TLS certificate untrusted` or `TLS handshake failed` when the controller
  works from another network: an inspecting proxy or firewall replaced the
  certificate. Exempt the controller address from HTTPS inspection. Do not
  add the inspection CA under **Additional CA certificate**: that lets the
  inspecting device read and change enrollment traffic.

## Mesh delivery could not be fetched after admission

1. Look for `identity admitted, but mesh delivery could not be fetched`.
   The controller admitted the identity, but the endpoint could not read
   the controller's mesh delivery settings. The endpoint does not start
   without them, so it never runs silently offline.
2. Restore the controller's reachability. Then run Setup or the Linux
   installer script again, or let the service restart. Setup's rollback
   keeps the admitted identity and its installer config, so the next Setup
   run repairs the device. The retry spends no installer use. The installer
   config is removed once delivery is saved.
3. If the installer was revoked or has expired, the endpoint removes the
   installer config and runs the admitted identity with a local queue only.
   To restore delivery, use Create installer in Onboarding with the same
   device prefix. On Linux, run the installer script again with the new
   config. On Windows, Setup's repair does not accept a new config: run
   `Uninstall-EndpointService.ps1 -PurgeState`, revoke the old device record
   (open the device in the console, then Manage device > Revoke),
   then install with the new installer. Purging deletes reports
   that were never delivered.
4. `no mesh server configured` is not this failure. That controller has no
   mesh server, and the endpoint queues signed evidence locally by design.

## The relay is unavailable

1. Look for `self-hosted DERP relay unavailable` and the associated region,
   host, port and connect or ping error. A cold mesh session needs relay
   discovery. An established direct UDP session can continue during a relay
   outage. Separately check the controller's readiness and current receipt
   of evidence. HTTPS enrollment or console reachability alone cannot
   establish mesh delivery.
2. With the relay operator, check the approved hostname and port, route,
   TLS certificate and configured pin, and both current network public keys
   in the relay admission file. A TLS or relay admission failure can also
   appear as relay unavailable. Restore the intended relay and admission
   settings under the [deployment procedure](deployment.md#after-enrolling-endpoints).
   Keep the existing endpoint identity, controller pins and queue. Do not
   disable TLS verification or admit a revoked or superseded peer. Relay
   admission and controller admission must both allow delivery.
3. Allow the delivery worker to retry. After correcting a terminal delivery
   error, restart the service to resume. Verify authenticated acceptance
   of the retained head and a fresh signed sample at the controller.
   Account for any overflow, expiry or unclassified loss from the outage
   using the spool procedure above. A relay probe alone does not prove drain.

## Delivery failure codes

When delivery fails after enrollment, the endpoint logs one machine-matchable
line with no keys, tokens, or raw payload bytes:

```text
delivery failed reason=<code>: <detail>
```

Windows Setup (`Distribution.ps1`) and the Linux onboarding script match
`reason=<code>` to report the cause and fix. Match the logged code against this
table:

| Code | What the agent observed | Fix |
| --- | --- | --- |
| `relay_cert_pin_mismatch` | The relay TLS certificate SHA-256 did not match the `sha256-raw:` pin in `derp-region.json`. | Restore the previous `relay.crt` and `relay.key` on the controller host. If they are lost, delete both and rerun setup, which issues a new certificate and pin; then reinstall. On Windows run `Uninstall-EndpointService.ps1 -PurgeState`; on Linux run `sudo device-audit-uninstall --yes`. Then install with a new installer. |
| `relay_tls_failed` | Relay TLS verification or handshake failed (untrusted CA, hostname mismatch, expired/not-yet-valid cert, or non-TLS port). | Verify the relay certificate chain, hostname, and this machine's system clock. |
| `relay_unreachable` | TCP dial, DNS resolution, timeout, or DERP upgrade failed before handshake completed. | Allow outbound TCP on the configured relay host and port and verify the relay service is running. |
| `relay_admission_denied` | TCP, TLS, HTTP 101, and the DERP greeting succeeded, and the relay closed the session after receiving this endpoint's X25519 network key. | Open the device in **Devices > Manage device**. If it is revoked, retired or removed, reinstall it: on Windows run `Uninstall-EndpointService.ps1 -PurgeState`; on Linux run `sudo device-audit-uninstall --yes`. Then install with a new installer. If it is active, look for `relay admission could not be published` in the controller log. The controller writes the relay admission file; do not edit it. |
| `mesh_admission_denied` | The controller rejected the mesh peer with HTTP 403 (`unauthorized_peer` or `deployment_mismatch`, unsigned) or a signed admission rejection (`unauthorized_peer`, `deployment_mismatch`, `unknown_device`). | Open the device in **Devices > Manage device**. If it is revoked, retired or removed, reinstall it: on Windows run `Uninstall-EndpointService.ps1 -PurgeState`; on Linux run `sudo device-audit-uninstall --yes`. Then install with a new installer. |
| `controller_unreachable` | Relay preflight succeeded, then the mesh HTTP request or response to the controller failed (controller offline, mesh path blocked, or Tailcat peer allowlist dropped the key). | Check that the controller mesh listener is running, reachable over the relay, and admits this device's network key. |
| `controller_unavailable` | The controller returned HTTP 408, 429, or 5xx (for example overload or `storage_unavailable`). | Check controller and PostgreSQL health; the endpoint keeps the report queued and retries with backoff. |
| `clock_skew_or_expired` | The controller returned a verified signed rejection with `expired` or `future_timestamp`. | Synchronize this machine's clock (`w32tm /resync` on Windows, `timedatectl` / NTP on Linux) and restart the endpoint service. |
| `signature_rejected` | The controller returned a verified signed rejection with `invalid_signature`, `payload_digest_mismatch`, or `key_mismatch`. | Revoke the device in **Devices > Manage device**, then reinstall. On Windows run `Uninstall-EndpointService.ps1 -PurgeState`; on Linux run `sudo device-audit-uninstall --yes`. Then install with a new installer. |
| `device_revoked` | The controller returned a verified signed rejection with `revoked_key`, ending admission and stopping local collection. | Follow the [retirement and retention procedure](../validation/service-uninstall-137.md); purge local state and re-enroll with a new installer if this host should keep reporting. |
| `sequence_replay` | The controller returned a verified signed rejection with `replay`. | The machine was usually restored from a snapshot or cloned from another enrolled machine. Give it its own enrollment. On Windows run `Uninstall-EndpointService.ps1 -PurgeState`; on Linux run `sudo device-audit-uninstall --yes`. Then install with a new installer. Revoke the old record if no other machine uses it. |
| `enrollment_rejected` | The controller returned a verified signed rejection with an enrollment code (`bootstrap_invalid`, `challenge_expired`, `challenge_reused`, or `enrollment_conflict`). | Check the device identity in **Devices > Manage device**, then retry enrollment with a fresh installer from **Onboarding**. |
| `invalid_payload` | The controller returned a verified signed rejection with `invalid_payload` that could not be recovered automatically. | Check that the endpoint agent and controller versions and payload schemas are compatible. |
| `ack_verification_failed` | The response did not parse as a valid CT04 acknowledgement, failed Ed25519 signature or envelope verification, or returned an accepted acknowledgement with a non-200 HTTP status. | The controller was usually rebuilt without its previous state. Restore that state, or reinstall. On Windows run `Uninstall-EndpointService.ps1 -PurgeState`; on Linux run `sudo device-audit-uninstall --yes`. Then install with a new installer. |
| `unknown` | A delivery failure did not match any known classification. | Inspect the accompanying `service.log` or `journalctl` lines and connectivity to the configured relay. |

## Dry-run evidence and remaining device checks

The 30 November 2026 dry-run used Linux amd64, Go race tests, synthetic
collectors, temporary private state and a disposable loopback PostgreSQL
cluster. The device workflows below still need selected physical Windows
endpoints running the signed package under SCM as LocalService.

| Failure | Fixture result | Physical Windows verification pending |
| --- | --- | --- |
| Sensor denied | `TestSensorCollectorDistinctNullReasonsDoNotFailOtherSources` distinguished PDH denial, missing thermal and absent battery while the vendor GPU source still returned values. `TestInferenceFailureDoesNotStopSignedServiceSampling` verified continued signed CPU and memory samples with those missing readings. | Observe denial and the subsequent sampling report under the installed token. Verify the allowed readings and fresh signed samples during and after recovery. Follow [TST06](../validation/target-qualification-61.md) and [TST07](../validation.md#installed-endpoint-pressure-tst07-139). |
| Spool offline, full or disk write failure | `TestFullSpoolRestartRecovery` retained two records (2,150 bytes) across a 22.604 s partition, injected a partial write and exercised overflow and interruption. After relay and controller readiness, the fixture lost the post-commit response, retried the exact head and stored each retained record once within 15.544 s. The next accepted sample confirmed one write loss and three overflows. `TestSpoolDiskFullDuringWrite` verified staging cleanup and `TestSpoolCommittedRecordRequiresNewline` verified refusal of a damaged committed record. | Exercise the dedicated NTFS volume, SCM restart, reboot, retained hashes, signed acknowledgements and loss accounting in [TST08](../validation/spool-recovery-140.md#windows-qualification-procedure). |
| Key or sequence state damaged | `TestIdentityStorageFailsClosed` rejected corrupt and missing identity state. `TestEvidenceSequenceFailsClosed` refused to change damaged state or recreate missing state. `TestRotationCrashDoesNotLoseIdentityOrReuseSequence` resumed journaled rotations without reusing a reserved sequence. Corrupt-key recovery stopped at refusal and preservation. | Verify the DPAPI and ACL failure boundary with disposable enrolled state on the original host, then verify continuity only if the original state can be reconciled. Otherwise exercise operator retirement and explicit new enrollment while preserving the old evidence. |
| Model rejected | `TestDownloadAndStageApprovedModel` preserved the previous verified stage after rejected transfers. `TestServiceSamplingContinuesThroughActivationRejection` kept signing while a failing readiness probe left the previous model selected. `TestModelActivationCrashRecovery` covered exits before and after the journal commit. The [TST10 software checks](../validation/training-rollout-142.md) passed. | Under the signed service, exercise a supported state-owner staging path, a rejected stage, restart and continued signing with the prior model. Check the journal and selected artifact after interruption. Record any unavailable maintenance path. |
| Relay outage | `TestScopedRelayDirectAndRelayDelivery` verified closed-relay preflight failure and delivery over both direct and relayed paths. In `make recovery-proof`, established direct delivery continued through a relay restart, and forced DERP stored no evidence during a 15 s outage before storing the next sample 2.723 s after restart. The PostgreSQL spool test above verified backlog drain after both components returned. | With a live controller, exercise an established direct path, a fresh session and a relay-only path. Record durable receipts, spool drain and any gaps after restoring the intended relay. |

The broader `make recovery-proof` attempt did not pass. Its direct long
partition assertion expected `evidence not sent`, while the service logged
`retained, retry in` with `self-hosted DERP relay unavailable` and
`connection refused`. The captured output ends after the forced-DERP
short restart and leaves the forced-DERP long partition unverified.

The identity and model transfer tests were also rerun with a temporary Go
test overlay that printed the returned errors without changing assertions.
`make check` passed against the disposable cluster. `make model-check`
passed 106 tests. `make cross-build` built the Windows amd64 and Darwin arm64
agents, and the Windows amd64 endpoint test binary compiled. Physical
Windows recovery and Windows test execution were not performed for PKG05.
