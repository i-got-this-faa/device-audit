# Installed endpoint qualification, TST06 #61

| Claimed endpoint target | Installed signed candidate | Sensor availability and sampling resources | Scored inference and worker recovery | Bounded signed diagnostics, offline delivery and reboot |
| --- | --- | --- | --- | --- |
| HP Victus 15-fb0xxx, Ryzen 5 5600H (12 logical processors), 16 GB RAM, AMD iGPU and NVIDIA RTX 3050 Laptop GPU. Windows 11 Home Single Language 25H2 x64, baseline 26200.9711. | Untested | Untested | Untested. The checked-in HDD model fails ML05 and the service lacks its SMART features. | Untested |

This is the only selected V1 configuration in the
[release scope](../roadmap/release-scope.md#endpoint-platform-matrix). Record
regression evidence for later cumulative builds before claiming support. The
second physical machine required by other gates remains unavailable. Hosted
Windows Server, other Windows configurations, Linux and macOS are outside
the endpoint claim. The [capability matrix](../requirements.md#measured-release-capability-matrix-cap01-58)
links prior sensor runs on the Victus. Those runs predate this installed
candidate qualification.

## Run on the selected hardware

1. **Establish the installed release.** Use a restorable lab image, a test
   deployment with PostgreSQL, an admitted mesh endpoint and dedicated keys.
   Verify the source commit, archive SHA-256 and trusted signer through the
   [TST09 procedure](windows-lifecycle-141.md). Record the full Windows build
   and edition, hardware class, installed executable SHA-256, service account
   and running image, controller and relay revisions, and delivery mode.
   Check SCM is running the installed candidate under LocalService with its
   service SID. Start the UTC run log. Keep the endpoint signing, mesh
   admission, diagnostic authority and telemetry acknowledgement keys in
   their separate roles. Preserve the package and configuration through the
   trials. Record restarts, reboot boundaries and any planned lab changes.
2. **Verify signed telemetry and sensors.** Use the
   [TEL08 configuration](sampling-94.md) with all eight sources and 60 s
   read and emission intervals. On a clean service stop, retain
   `sampling-report-*.json` for the concurrent inference window. Record
   known and null reading counts, exact null reasons, provider misses,
   deadlines, CPU percent of one core and peak working set. The declared
   service caps stay at 2% and 64 MiB. Record collector child costs
   separately because the TEL08 process counters exclude them. Compare
   known readings with the native Windows checks in the
   [capability reproduction guide](../validation.md#reproducing-the-capability-matrix-cap01-58).
   Verify signed, endpoint-origin snapshots against the admitted key and
   reconcile acceptance, sequence, retries and gaps with the test controller.
   Review CPU, memory, volume use, network, battery, thermal, GPU engine and
   vendor GPU separately. A null needs an observed reason. Compare
   System/Application error evidence against native event counts and
   distinguish on-demand storage health from scheduled fixed-volume use.
3. **Measure installed inference with sampling active.** Require a trusted
   signed active model, a matching passing held-out evaluation, and complete,
   fresh input from the installed telemetry path. Capture service prediction
   logs and native process start/exit and resource accounting for its worker
   children. Correlate results, active model digest, worker token and parent,
   attempt times and TEL08 source starts over the same UTC window. Build the
   ML05 resource JSON using the [ML08 report format](../../tools/inference/README.md),
   including `artifact_sha256`. Retain the underlying timings for review.
   Require at least 30 scored predictions at least 3,600 s apart. Record
   artifact size (≤16 MiB), peak working set (≤64 MiB), maximum CPU per
   prediction (≤250 ms user plus kernel), nearest-rank p95 (≤200 ms), max
   accepted wall latency (≤1,000 ms), enforced timeout (2,000 ms), and worst
   added delay to a 60 s sweep start (≤1,000 ms, including misses). An
   interactive ML08 worker run with reviewed complete input can help isolate
   worker costs. Keep it as separate evidence. If an eligible model, complete
   inputs or installed-worker measurements are unavailable, record the
   prerequisite and leave installed inference untested. Preserve observed
   `unknown` predictions and their actual reasons.
4. **Observe worker failure and recovery.** In the disposable lab, capture
   timeout, CPU limit, memory limit and crash separately. For each proven
   failure, record trigger, worker exit and timing, `unknown` with
   `model_unavailable`, signed telemetry before/during/after, and a fresh
   worker scoring at the next eligible cadence without a service restart.
   The ML08 Windows test can drive its own workers through these paths.
   It uses a test executable and does not establish installed-candidate
   recovery. The installed image has no test fault switch. Record any
   failure that cannot be induced or observed on it as untested.
5. **Dispatch bounded signed diagnostics.** Use the fresh-admin
   [DIA05 routes](diagnostic-dispatch-109.md) and the
   [DIA06 service configuration](../../apps/endpoint-agent/README.md#managed-diagnostic-recovery-dia06-110).
   Submit both allowlisted probes, `storage_health.v1` and
   `system_errors.v1`, with valid arguments for this device. Record
   assignment deadlines, elapsed time and output bytes against each signed
   budget. Capture worker accounting for the one-process job, five-second
   user CPU limit, 64 MiB committed-memory cap, 56 MiB monitoring threshold
   and child exit. Verify a signed terminal result and original evidence
   references in the durable controller record. Record provider errors
   separately from worker-limit failures. Inspect production job limits and
   use the native Windows worker tests for CPU, memory and timeout
   containment as supporting evidence.
6. **Exercise DIA06 failure paths as separate assignments.** Capture the
   durable worker start before interrupting a run. A short probe that
   completes before the action does not exercise the in-flight branch.
   Keep service and controller clocks aligned and restore connectivity
   within the reporting window.

   | Trial | Observe before recovery | Verify after recovery |
   | --- | --- | --- |
   | Finish offline, then lose an accepted response | Lease the assignment online. Cut the test delivery path while the probe is active and confirm the signed terminal envelope commits locally. | Restore delivery. In the test controller path, drop the first acceptance response after committing the result. Verify an exact-byte retry with the original signature, sequence and references, one stored result and terminal transition, no rerun, and retirement only after acceptance. |
   | Reboot with unfinished work | Observe the durable start and verify no terminal commit before the lab reboot. | Verify SCM restarts the candidate, signed telemetry resumes and the result is `rebooted` / `agent_restarted` with the original boot reference and no worker rerun. |
   | Cancel while offline | Cut delivery during active work and submit cancellation on the controller. Verify the worker is still active on reconnect, or that restart left a durable start with no terminal commit. | Verify `cancelled` / `cancel_requested`, exactly one accepted result and no rerun. If completion committed first, the original outcome must survive. Record that separately and retry the cancellation trial. |

   Compare the private outbox and controller records in place. Record the
   delivery mode and elapsed offline, reconnect and acceptance times, plus
   any unexpected additional worker starts. If the lab cannot observe the
   required boundary or induce a lost response safely, keep that case
   untested. The [DIA06 tests](diagnostic-recovery-110.md) show the expected
   transitions and a reproducible fixture-backed lost-response trial.

## Score and review the evidence

Copy the following into a private `tst06.json`. Set every trial status to
`pass`, `fail` or `untested` after observing the outcome. For a pass, set
`evidence` to the location of the reviewed observations, including UTC
bounds, versions, actual metrics and receipt or recovery verdicts where
applicable. Use the same candidate, target and signed model across the
applicable trials. Set report paths relative to the manifest (or absolute),
or leave them null if the corresponding measurement has not run. Record
failed attempts and their evidence even when another prerequisite is missing.

```json
{
  "schema": "tst06-evidence.v1",
  "target": "windows-11-home-single-language-25h2-x64-hp-victus",
  "windows_build": null,
  "package_commit": null,
  "package_sha256": null,
  "installed_executable_sha256": null,
  "model_sha256": null,
  "sampling": null,
  "evaluation": null,
  "resources": null,
  "trials": {
    "physical_target_and_installed_release": {"status": "untested", "evidence": null},
    "signed_telemetry_and_sensor_availability": {"status": "untested", "evidence": null},
    "installed_localservice_inference": {"status": "untested", "evidence": null},
    "inference_timeout_and_fresh_worker": {"status": "untested", "evidence": null},
    "inference_cpu_memory_and_crash_recovery": {"status": "untested", "evidence": null},
    "online_bounded_signed_diagnostics": {"status": "untested", "evidence": null},
    "offline_result_and_ack_retry": {"status": "untested", "evidence": null},
    "reboot_during_probe": {"status": "untested", "evidence": null},
    "offline_cancellation": {"status": "untested", "evidence": null}
  }
}
```

From the source checkout on the evidence review machine:

```sh
PYTHONPATH=models/src python3 tools/service/score_target_qualification.py /private/tst06.json
```

The scorer checks TEL08 report source coverage and process limits, recomputes
both ML05 gates and compares their artifact digests to the recorded active
model. Exit 0 means the bundle is ready for evidence review. Exit 1 means a
recorded trial or computed gate failed. Exit 2 means incomplete or invalid
input. The scorer consumes operator verdicts for installation provenance,
signatures, native sensors and recovery. Review the cited artifacts, token,
build, time alignment and observed cases before qualifying a cell. A fixture,
cross-build, comparable machine or previous package leaves the cell open.
Keep raw logs, device identifiers, enrollment records and signed envelopes
in the private lab. Share the aggregate ledger. There is no chain step.

## Executed locally

On 30 November 2026, Linux x86_64 with Go 1.27.4 and disposable PostgreSQL
16.15, six focused Go race tests passed. They exercised the inference worker
launcher and signed fixture sampling during an injected worker failure.
Endpoint diagnostic tests exercised signed assignments, durable process-exit
recovery and cancellation at reconnect. The enrollment integration test
used PostgreSQL, the local mesh and a fixture probe to exercise offline
completion and acceptance-response loss. No Windows worker, LocalService
or physical sensor ran in those tests.

To repeat the focused checks, set `TEST_DATABASE_URL` to a disposable
PostgreSQL database and run:

```sh
go test -race -count=1 -v -run '^(TestInferenceSubprocess|TestInferenceFailureDoesNotStopSignedServiceSampling|TestEndpointDiagnosticAssignment|TestDiagnosticOutboxProcessRecovery|TestDiagnosticCancelsRunningProbeOnReconnect|TestEndpointEnrollmentPostgres)$' ./apps/endpoint-agent
PYTHONPATH=models/src:models/tests python3 -m unittest discover -s tools/service
```

On Linux, all 15 service scorer tests passed, including nine synthetic
TST06 tests. The empty manifest returned exit 2. Adding the checked-in
held-out report returned exit 1 and reproduced its failures in
average-precision improvement, Brier skill, observed/expected ratio and
calibration slope. `make check` passed with the disposable database and
the pinned Python dependencies on Python 3.13.14. `make model-check`
passed all 106 tests. `make cross-build` built Windows amd64 and Darwin
arm64. The contracts were unchanged. No browser or chain trial ran.

No installed-candidate
resource report or diagnostic receipt was collected. Physical telemetry,
scored inference, worker containment and recovery, signed diagnostic
delivery, offline cancellation and native reboot all remain release blockers
for the selected Victus.
