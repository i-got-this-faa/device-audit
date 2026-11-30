# Full spool restart and recovery

[TST08 #140](https://github.com/i-got-this-faa/device-audit/issues/140) uses
the [TEL10 overflow and disk-full checks](endpoint-spool-and-probe-limits.md#overflow-and-disk-full-recovery-tel10-95),
the [TST07 installed-service setup](../validation.md#installed-endpoint-pressure-tst07-139),
the [NET06 admitted key history](identity-rotation-130.md), and the
[TEL09 receipt recovery](spool-drain-96.md). Follow the existing
[retention and delivery rules](../../apps/endpoint-agent/README.md#signed-evidence-spool-tel03-27)
and [sequence policy](evidence-sequence-87.md).

## Automated evidence

Run on Linux with a disposable PostgreSQL cluster. Use a test database role
that can create and drop the isolated database. Run the existing TEL10 checks
alongside the new scenario.

```sh
export TEST_DATABASE_URL='postgres://user@127.0.0.1:5432/postgres?sslmode=disable'
go test -race -count=1 -v -run '^Test(FullSpoolRestartRecovery|ServiceSpoolOverflowMatchesSignedSequenceGap|SpoolDiskFullDuringWrite|SpoolCommittedRecordRequiresNewline)$' ./apps/endpoint-agent
```

| Boundary | Check |
| --- | --- |
| Partition and storage failure | Stop the controller process and relay. With one record queued and one slot free, inject ENOSPC after a partial write to `spool.pending`. Assert the error and partial file. On restart, discard staging while retaining the original signed file. |
| Capacity and repeated restarts | Two orderly stops and an abrupt process exit at the overflow boundary leave the same two signed records byte for byte. Every replacement reloads the queue and identity. The service logs a failed send, two clean summaries and three overflow alerts. Nothing reaches PostgreSQL during the partition. TEL10 separately covers the exact byte cap and one-byte-short case. |
| Reconnect and deduplication | Restore the relay and controller with the same keys, address and database. Commit the head and discard its authenticated reply before dequeue. The next process uses the normal spool drain, replays the head, preserves the original receipt time and accepts the other record. Assert an empty queue, exactly two rows and both original envelopes verified against admitted key history. The test gives this staged drain 90 s after controller and relay readiness, using the NET03 test bound. |
| Loss accounting | Two retained records at sequences 2 and 4, one failed write at 3 and overflow at 5, 6 and 7 yield a fresh accepted record at 8. The abrupt run skips the clean summary. Its loss is known from the test's exit boundary and durable reservation, which a physical gap alone does not establish. |

On 30 November 2026, the focused race run passed on Linux amd64 with
PostgreSQL 16.15. The partition lasted 22.251 s and the queue retained 2,150
bytes across two files. The discarded-receipt attempt and backlog drain took
15.480 s after controller and relay readiness. The controller accepted three
rows in total, with the four accounted gaps above. A Linux PowerShell 7.4
fixture with mocked CIM checked parsing, record hashes, overflow counters,
empty-queue reporting and refusal to overwrite a checkpoint. With the same
PostgreSQL cluster, `make check` passed, including 106 Python model tests.
`make cross-build` passed for Windows amd64 and Darwin arm64.

## Windows qualification procedure

Run on each dedicated physical Windows test endpoint with a disposable
controller, PostgreSQL and relay. Keep checkpoints, event logs and evidence
in the private lab. Publish only aggregate results.

1. Install the [signed Windows package](../../packaging/windows/README.md),
   configure [automatic delivery](../../apps/endpoint-agent/README.md#automatic-delivery-tel09-96)
   and use the same admitted test device, signing key, sequence state and
   controller acknowledgement key throughout. Disable diagnostic assignments,
   training and other sequence consumers for this test. Record Windows build,
   package commit and executable SHA-256, sampling cadence, both spool caps,
   relay path, clock offset and the predeclared recovery deadline. For the
   two-record lab case, use the 90 s NET03 test bound after routes are restored
   and the service and controller are ready. Record any different deadline
   before the run. Set the caps in the lab configuration before starting.
   Record baseline accepted sequences and timestamps on the controller.
2. Block both the direct controller path and DERP, including relay fallback,
   while preserving local collection. Confirm delivery failures in the
   endpoint log and a flat controller count for this identity. Keep the
   partition in place until the queue reaches its cap and a new snapshot
   triggers the overflow alert. Stop the service cleanly and record a
   checkpoint. Start it again, wait for another overflow, and repeat after
   an SCM-managed restart and a host reboot. Record SCM event times, process
   IDs while running, the boot UTC values and the last UTC at which the
   controller count remained unchanged. Stop the service for each checkpoint.
   Compare the retained sequences, file hashes and queue size across stops.
   Check that new samples are rejected and the acknowledgement stays put.
3. Exercise disk pressure in a separate partition window with at least one
   slot and enough configured queue bytes left for the next record. Put only
   the test evidence directory on a dedicated, drive-letter-mounted NTFS test
   volume with space reserved on the host. Keep the OS, identity and reports
   elsewhere. Use a removable lab filler file on that volume to reduce free
   space below the amount needed for an append. Observe free bytes and the
   actual storage error or service exit through SCM and Windows event logs.
   Capture a stopped checkpoint before releasing pressure if possible. Remove
   only the filler, restart with the partition still in place, and compare
   the pre-pressure retained hashes. Record whether staging existed and
   whether it cleared. An exit before the append and an append failure are
   distinct outcomes. A run without an observed storage failure leaves this
   step unverified.
4. With the service stopped and no pending storage fault, capture the
   retained queue before reconnect. Keep the test window inside the oldest
   envelope's expiry and the controller's retention window. Record when the
   routes return, then resume the service. Poll for the pre-reconnect
   sequences to reach PostgreSQL and for those files to leave the queue.
   Record both timestamps. Calculate elapsed time from route restore and
   from service readiness. Stop and capture the post-drain acknowledgement
   and any newer records. The checkpoint is a stopped snapshot, so use the
   live poll for the timing and include its polling interval. Repeat a
   reconnect with the same identity and check that already accepted rows
   keep their original receipt times. If the lab can drop an acceptance
   after commit, do that for one head before restart and verify exact-retry
   recovery as in TEL09. Record whether that fault was actually induced.
5. Compare the retained sequence, signature and payload digests with the
   controller before accepting the result. Check exactly one row per retained
   sequence and no changes to earlier accepted rows. Confirm the controller
   has accepted a new signed snapshot above the losses. Reconcile the
   controller's missing sequences between the baseline and that new snapshot
   with the sum of per-run overflow summaries and observed storage failures.
   Allow unsigned snapshots no sequence charge. Count overlapping log
   snapshots only once. The alert reports the first overflow of a run.
   Keep any unexplained gap as unclassified loss, including gaps from runs
   interrupted before their totals could be written. Record discrepancies and
   any missing observations. Restore the routes and remove the test
   installation using the [PKG04 procedure](service-uninstall-137.md).

Run this command at each stopped checkpoint with a new report filename. The
script records digests and selected counters. It does not verify signatures
or run maintenance against the LocalService spool.

```powershell
pwsh -File tools/service/Measure-SpoolRecovery.ps1 `
  -ServiceConfig 'C:\ProgramData\DeviceAudit\Endpoint\service.json' `
  -Report 'C:\PrivateLab\tst08-overflow-01.json' -Phase 'overflow-01'
```

On the private test database, bind the deployment, device and inclusive
sequence bounds using psql variables. Compare the result with the private
checkpoint JSON. Accepted rows have passed controller signature verification.

```sql
SELECT sequence, received_at,
       encode(sha256(convert_to(envelope->>'signature', 'UTF8')), 'hex') AS signature_sha256,
       envelope->>'payload_sha256' AS payload_sha256
FROM device_evidence
WHERE deployment_id = :'deployment' AND device_id = :'device'
  AND sequence BETWEEN :'low'::bigint AND :'high'::bigint
ORDER BY sequence;
```

## Untested physical flows

The Linux process exits and injected disk error do not establish Windows
SCM or DPAPI behavior, real NTFS exhaustion, physical reboot or power-loss
durability, or Windows direct and relayed recovery timing. No installed lab
devices were available for this run. No real-device measurements are recorded.
