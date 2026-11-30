# Sustained installed endpoint soak (TST05 #59)

**Physical qualification pending.** Run this procedure on each physical Windows
endpoint. Keep per-endpoint results, including failed or incomplete runs.
[TST08](spool-recovery-140.md) covers induced faults and full-spool recovery.
This run measures steady operation with delivery, inference, diagnostics and
local training active. [FED12](federated-minimization-117.md) describes the
training staging boundary and what an eventual submission can reveal.

## Limits to agree before collection

Record agreement on these TST05 test limits in the private lab record before
starting. The scorer uses these defaults. Record the installed package
provenance, controller and relay revisions, Windows build, model version and
digest, sampling configuration, spool caps, and observed clock offset. Use a
common UTC timebase and keep the endpoint awake on AC.

| Measure | Limit |
| --- | --- |
| Window | At least 72 continuous hours per endpoint. Poll the service and committed spool every 5 s plus query time. A gap over 15 s or a failed poll makes the run ineligible. |
| Service memory | Compare first and last 15-minute medians. At most 8 MiB growth each in private bytes and working set. Keep OS peak working set at or below 64 MiB. |
| Queue | Record start, end, growth and peak in bytes and records. Both end counters must be zero and all observations must stay within the configured spool caps. |
| Sampling and delivery | Eight 60 s sources and 60 s emissions. At most 75 s between controller-accepted endpoint collection timestamps, including both window edges. Keep TEL08 at 2% of one core and 64 MiB RSS, or tighter configured limits. Zero unsigned, rejected or unexplained missing snapshots. |
| Recovery | Zero unexpected SCM recoveries, observed process replacements, delivery retries and diagnostic recoveries. Record confirmed failure categories even if the service continued. Use TST08 for induced restart and reconnect limits. |
| Inference | At least 30 scored service observations in the window, 60–65 minutes apart, with no uncovered edge longer than 65 minutes. Preserve the full ML05 resource gate and capture service-token evidence. |
| Diagnostics and training | At least three successful managed diagnostics and three locally staged budgeted training runs. Space training starts at least 24 h apart. Allow at most 26 h between runs of each workload or at a window edge. Preserve FED08 and the assignment's diagnostic limits. |

## Run and collect evidence

1. Use the [signed Windows package](../../packaging/windows/README.md) with
   a test controller, PostgreSQL and relay. Enable
   [automatic delivery](../../apps/endpoint-agent/README.md#automatic-delivery-tel09-96)
   and [managed diagnostics](../../apps/endpoint-agent/README.md#managed-diagnostic-recovery-dia06-110).
   Use the [TST07 setup](../validation.md#installed-endpoint-pressure-tst07-139)
   for TEL08 and service inference. Start the installed LocalService endpoint
   and confirm controller acceptance before starting the observer. Keep the
   config, runtime, keys and package fixed through the run. Allow retention
   through evidence export. Save the service log and its rotated copy often
   enough to cover the whole window, and export SCM events around the window.
   Keep these files and signed records in the private lab.

   In an elevated PowerShell 7 console, write to a private directory outside
   service state and evidence. The observer writes process and queue counters,
   identity hashes and Windows version to a new JSONL file. A killed observer
   leaves its partial journal. It inspects only committed spool filenames and
   sizes. A moving queue is a live observation. Use TST08 stopped checkpoints
   for exact record and signature comparisons.

   ```powershell
   pwsh -File tools/service/Measure-EndpointSoak.ps1 -Hours 72 `
     -ServiceConfig 'C:\ProgramData\DeviceAudit\Endpoint\service.json' `
     -Report 'C:\PrivateLab\tst05-observer.jsonl'
   ```

2. Run the workloads in the observer window.

   - Use an ML05-approved signed model and matching evaluation. Capture scored
     service results with confirmed complete features, model digest and UTC
     timestamps. Review service `unknown` reasons, worker errors and telemetry
     continuity. Verify the [ML08 resource gate](../../tools/inference/README.md)
     for the same model on the target class, with 30 predictions at least one
     hour apart, 16 MiB artifact, 64 MiB peak worker working set, 250 ms CPU per
     prediction, 200 ms p95, 1 s maximum accepted latency, 2 s timeout and
     at most 1 s added sweep start delay. A separate interactive worker run
     supplies resource evidence for that account. LocalService qualification
     still requires service-token evidence. Current telemetry lacks the SMART
     inputs for scored service inference and the checked-in model failed ML05.
     Record the missing prerequisite, keep any actual `unknown` results, and
     leave the scored timestamps empty if scoring cannot run.
   - About every 24 h, dispatch an allowlisted read-only assignment via the
     authorized [DIA05 path](diagnostic-dispatch-109.md). Record the accepted
     signed terminal result and its finish time. Record any retries, expired
     or rebooted jobs, other terminal failures, and uncompleted assignments.
   - Invoke [FED08 staging](../../apps/endpoint-agent/README.md#budgeted-federated-update-staging-fed08-113)
     from the installed binary under the interactive training account with a
     separately enrolled eligible test identity on the same machine. Schedule
     an open round and attempt near hour 1, then at least 24 h after each prior
     attempt. The service holds its own identity store open. Keep the training
     inputs and staged update local. Save worker start/end and resource evidence
     with exit and staging result. Verify below-normal priority, one logical
     processor, 256 MiB peak working set, and 600 s or the round deadline.
     Require AC and, when a battery is present, a known charge of at least
     20% with neither low nor critical flags. Count a start in the review JSON
     only after the attempt satisfies the budget and stages the signed update.
     Record overlap with telemetry and any diagnostic or inference work.
     This path requires the operator to launch each attempt.

3. After the observer writes its end marker, stop the service cleanly to flush
   the covering `sampling-report-*.json`. Exclude that planned stop from the
   recovery count. Use the first and last sample timestamps in the journal
   as the UTC window. Export accepted endpoint telemetry collection times as a
   JSON array using the private controller database. Use the private psql
   variables `deployment`, `device`, `start_utc` and `end_utc` with this query.

   ```sql
   SELECT COALESCE(json_agg(collected_at ORDER BY collected_at), '[]'::json)
   FROM device_evidence
   WHERE deployment_id = :'deployment' AND device_id = :'device'
     AND collected_at BETWEEN :'start_utc'::timestamptz AND :'end_utc'::timestamptz
     AND received_at <= :'end_utc'::timestamptz
     AND convert_from(payload_bytes, 'UTF8')::jsonb->>'source' = 'endpoint';
   ```

   Use unaligned tuples-only output (`psql -At`) for the JSON input. Review
   source-level misses, deadlines and null reasons in the TEL08 report.
   TEL08 CPU measures the service process. Its counters exclude collector
   child processes.
   Reconcile unsigned and overflow totals in the service summary, durable
   sequence gaps, and verified diagnostic results. A shared sequence gap is
   not necessarily a telemetry loss. Count SCM recoveries from the event
   export and delivery retries from the complete service log. Deduplicate
   overlapping log captures. If a log rotated out, leave its counts unknown.
   Diagnose and preserve discrepancies before restarting or clearing state.

4. Fill in a private review JSON with the following keys. Counts are
   nonnegative integers. Use zero only where the underlying evidence
   establishes zero. Use null for unknown counts to retain an incomplete
   verdict. Use UTC timestamp arrays in increasing order. Version strings
   and evidence references belong in the private report.

   ```json
   {
     "scm_recoveries": null,
     "delivery_retries": null,
     "diagnostic_recoveries": null,
     "unsigned_samples": null,
     "spool_rejections": null,
     "unexplained_losses": null,
     "failure_categories": [],
     "scored_inference_utc": [],
     "successful_diagnostics_utc": [],
     "budgeted_training_starts_utc": [],
     "package_commit": "",
     "controller_version": "",
     "relay_version": "",
     "model_version_and_digest": "",
     "scm_and_service_log_review": "",
     "ml05_resource_and_service_evidence": "",
     "fed08_worker_and_staging_evidence": "",
     "diagnostic_receipt_evidence": ""
   }
   ```

   Evidence references identify the reviewed artifacts and where to find
   them. Keep failure categories short and free of device identifiers.
   Run the scorer with the observer JSONL, the native TEL08 sampling report,
   the SQL JSON array and the review JSON in that order.

   ```sh
   python3 tools/service/score_endpoint_soak.py observer.jsonl sampling.json telemetry.json review.json
   ```

   Exit 0 means the recorded limits and coverage are ready for evidence
   review. Exit 1 means at least one limit or coverage check failed. Exit 2
   means incomplete or invalid input. Verify each evidence reference,
   installation provenance and workload outcome before reporting physical
   qualification. The scorer cannot verify a reviewer's claims or recover
   evidence between polls. Publish only aggregate results.

## Validation ledger

On 30 November 2026, six scorer tests passed on Linux with Python 3.14.10.
They cover the full-duration fixture, drift, queue growth, gaps, process
replacement, retries, missing workloads and incomplete evidence. A fixture
run through the CLI returned 0, 1 and 2 for reviewable, regressed and
interrupted inputs. A shortened PowerShell 7.4.13 run on Linux with mocked
SCM exercised process counters, committed queue enumeration, start and end
markers, and refusal to overwrite the journal.

The targeted FED12 minimization and TST08 restart tests passed under Go's
race detector. The TST08 lab used PostgreSQL 16.15 and drained two retained
records once each after 15.507 s, within its 90 s test limit.
`make model-check` passed 106 tests with the pinned dependencies on Python
3.13.14. The initial system-Python run lacked the RFC3339 validation dependency.
`make check` passed with the pinned Python dependencies and disposable
PostgreSQL 16.15. `make cross-build` built Windows amd64 and Darwin arm64
endpoints.

The physical Windows soak, SCM and NTFS live observations, signed package and
controller operation, scored LocalService inference, diagnostic receipts, and
periodic FED08 training with real endpoint data remain untested here. No
real-endpoint soak measurements were taken.
