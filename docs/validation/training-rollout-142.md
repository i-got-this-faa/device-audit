# Local training and verified rollout qualification, TST10 #142

| Claimed endpoint target | Signed installed release and native training budget | Authenticated submission | Evaluated activation | Tamper / interrupted transfer / failed activation / rejected candidate |
| --- | --- | --- | --- | --- |
| HP Victus 15-fb0xxx, Ryzen 5 5600H, 16 GB, AMD iGPU and NVIDIA RTX 3050 Laptop GPU. Windows 11 Home Single Language 25H2 x64, baseline 26200.9711. | Untested | Untested | Untested | Untested / Untested / Untested / Untested |

The [release matrix](../roadmap/release-scope.md#endpoint-platform-matrix)
selects this one configuration. The two-physical-endpoint round is untested.
See [TST06](target-qualification-61.md) for prerequisites and prior
qualification evidence. The checked-in HDD report fails four ML05 checks,
and the scheduled telemetry path does not supply complete SMART features
or verified outcome labels. No real held-out evaluation of a federated
candidate is recorded. These prerequisites remain open.

## Run on the installed release

1. Follow [TST09](windows-lifecycle-141.md) and TST06 to establish a signed
   installed candidate on each physical endpoint and a restorable lab
   deployment. Record UTC, the full Windows build and edition, hardware
   class, package source commit and SHA-256, installed executable SHA-256,
   SCM image and account, and controller and relay revisions. Record direct
   or relayed delivery. Pin the publisher independently of the device signing
   key and the mesh identity. Commission a verified working inference model
   and retain its digest, evaluation digest and a scored inference result.
2. Open one FED01 round with two distinct admitted peers and application keys,
   a registered training-purpose base, a common CT03 feature version and
   a deadline that allows both submissions. Use each endpoint's own reviewed
   CT03 feature windows with verified seven-day outcomes. Follow the
   [FED02 input constraints](../../apps/endpoint-agent/README.md#offline-local-training-fed02-42)
   and the [FED08 command](../../apps/endpoint-agent/README.md#budgeted-federated-update-staging-fed08-113)
   with the installed binary. Use a separately enrolled interactive training
   identity during concurrent service sampling. Record that identity's role
   in the private ledger. For the service identity, training requires
   exclusive access to its state directory during a maintenance window.
3. Capture training wall time, CPU, peak working set and exit for each run.
   Observe the native worker's job affinity, memory cap and priority while it
   runs. Require one logical processor, below-normal priority, at most
   256 MiB and 600 seconds or the remaining round time, whichever is less.
   Require AC and, if a battery is present, known charge of at least 20%
   with neither low nor critical flags. Check the 24-hour spacing between
   attempts, including started attempts that fail. Follow the
   [pressure procedure](../validation.md#installed-endpoint-pressure-tst07-139)
   for refusal and interruption. Record observed power and time of each
   trigger, worker termination and the absence of a new completed update
   after a failure. An attempt that finishes before interruption leaves the
   interruption trial untested.
4. From each endpoint, post the exact staged envelope within its validity
   window to `POST /v1/federated/updates` over its own admitted application
   mesh connection. The release command stages the file. This step requires
   an operator-side mesh client using the enrolled peer in place. If one is
   unavailable, leave submission and the two-endpoint round untested. Keep
   the identity directory private. Allowlist the
   [FED12 fields](federated-minimization-117.md#captured-request-and-controller-logs)
   when inspecting request captures, controller logs and any relay or client
   logs used in the run. Only the staged envelope may cross this submission
   boundary. Verify independently that both receipts match durable accepted
   updates for the same round and that the two signing keys and mesh peers
   match the participant snapshot. Record sample counts, payload field names,
   receipt verdicts and update digests in the shared ledger. Keep signed
   envelopes, raw logs, labels, feature windows and identifiers private.
5. Close and aggregate via the [round coordinator](../../internal/controller/federated-rounds.md).
   Verify the aggregation references both accepted updates. Score the actual
   aggregated artifact on held-out data using the frozen ML05 policy. Bind
   the publisher-signed evaluation to its digest and record the
   [FED10 decision](model-promotion-115.md), including the comparison with
   the active baseline. If evaluation tooling cannot score the actual
   candidate, leave that trial open. Use only the promoted inference artifact,
   a compatible signed CT10 manifest and the exact approved report for the
   [staging and startup activation procedure](../../apps/endpoint-agent/README.md#stage-an-approved-registry-model-fed04-44).
   Stop the service to release its state lock for staging and use the owner
   principal. Start it with staging enabled and record the activation log,
   selected digest, retained slot and scores after restart. Use TST06's
   original ML05 inference limits and report format for measured inference.
   A synthetic readiness probe alone does not establish a scored prediction
   on installed telemetry.

## Negative trials on the lab deployment

Begin each trial with a working committed active model and record the active,
last-working and staged state. Use a distinct later candidate for the fault
trials. Record what crossed the boundary, the actual rejection reason,
before/after file and model digests, scored inference after restart and
signed telemetry before/after, including during startup activation where
applicable. Preserve any earlier verified stage and record the maintenance
window separately from a sampling failure.

| Trial | Inject and observe | Required result |
| --- | --- | --- |
| Tampered artifact | At the lab origin serving the approved digest, substitute equal-length artifact bytes after valid metadata. Leave the signed manifest intact. | Digest rejection, no replacement stage, and the prior active and last-working slots survive restart. |
| Interrupted download | Terminate the test transfer after partial bytes arrive and before the expected body completes. Retry with the intact transfer once the failure evidence is saved. | No partial stage is published. Restart still selects the prior model. A fresh complete download can stage successfully. |
| Failed activation | Stage a valid later model and approved report, then induce a scoped worker failure during the startup readiness probe without altering publisher or evaluation checks. In a separate run, interrupt activation after the pending journal write and before commit if the timing can be observed. | Capture `health_check_failed` or, after restart, `interrupted` for the corresponding run. The prior slots survive and inference resumes on the earlier active digest. A rejected attempt is not retried on ordinary restart. |
| Rejected candidate | Run FED10 with a real failing or regressing candidate. Attempt retrieval of its digest through the admitted mesh; query current metadata separately. | The candidate stays unavailable. Metadata still names the last promoted model. Endpoint staging and restart keep the working model selected. |

Use a disposable lab origin and state. If the installed release cannot safely
exercise a fault at the required boundary, record the cell as untested with
the reason. The Linux fault fixtures can reproduce each software branch. They
do not qualify Windows transfer, worker failure or power-loss behavior.

For each cell, record `pass`, `fail` or `untested`, the target and build,
UTC window, measured values or observed reason, and a private evidence
reference. A two-endpoint pass needs records from two physical machines,
distinct admissions, the same round and both accepted updates, reviewed
minimized submissions, the real held-out decision and rollout evidence.
Keep failed attempts in the ledger. The privacy limits in FED12 still
apply. The procedure uses no chain submission.

## Repeat the local software checks

Run from the source checkout with `TEST_DATABASE_URL` set to a disposable
PostgreSQL instance:

```sh
tools/training-rollout-gate.sh
```

The runner requires all 12 named race tests to pass and refuses skipped or
missing results. Endpoint tests exercise fixture-backed budget enforcement,
exact signed staging output, HTTP transfer and verification, and activation
journal recovery. The download test activates a verified stage, then checks
after each rejected download and a fresh state open that both committed slots
survive. The controller tests use PostgreSQL with fixture participants and a
simulated mesh peer. They check authenticated update admission, aggregation,
evaluation-gated promotion, and that a regressing aggregate cannot be
downloaded. The tests use separate fixtures across endpoint and controller
boundaries. Native training, real held-out metrics, an installed service
token, a live release transfer and a physical two-endpoint round require the
lab procedure above.

## Executed checks on 30 November 2026

- Linux amd64, Go 1.27.4 and disposable PostgreSQL 16.15. All 12 focused
  race tests passed without skips. The runner also rejected a missing
  database setting and a command that exited successfully without running
  the named tests.
- `make check` passed with the disposable database. `make model-check`
  passed all 106 tests on Python 3.13.14 with the pinned requirements. `make cross-build` built Windows amd64 and Darwin arm64.
  The Windows endpoint test binary compiled.
- No Windows test binary, installed service, physical training round,
  release mesh transfer, browser or chain trial ran. The wire contracts did
  not change.
