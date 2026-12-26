# Windows startup observation

The optional `startup` block in telemetry v2 and telemetry history v1 describes
the most recent observed Windows kernel start. Send it only after the
controller advertises `startup_v1`. Omission means no observation.

- `schema_version` is `device-audit.startup.v1`.
- `started_at` is the UTC timestamp of Kernel-General event 12, no later than
  sample collection. A repeated device and start time is one observed boot.
- `duration_ms` is the Diagnostics-Performance event 100 BootTime in milliseconds
  (1 through 86400000), or null when unavailable. It includes post-boot work.
- `restart` is `unclean` when Kernel-Power event 41 accompanies the start,
  otherwise `unknown`. No root cause or planned restart is inferred.

No event XML, log messages, account names or process names are sent.
Counts exclude fixtures. Boots missed between observations are not estimated.

## Reporting and coverage

The Windows service checks the event channels every five minutes and queues
an observation with the next valid signed sample. It can miss boots between
polls. Event 100 must have a BootStartTime within 30 seconds of the kernel
start. A [Kernel-Power event 41](https://learn.microsoft.com/en-us/troubleshoot/windows-client/performance/event-id-41-restart)
in the following two minutes marks the preceding shutdown as unclean.
Neither threshold has been qualified on a physical Windows host.

Hardware insights counts distinct starts in the preceding 30 days across
non-revoked devices in this deployment. The fleet panel is independent of
cohort filters. The median and 95th percentile use the observed duration
at the corresponding rank (`percentile_disc`). A later report can supply a
missing duration. An unknown duration never enters the percentile population.
Device history lists distinct starts on the current page, so a start may
appear again on another page.

## Controller downgrade

A queued sample can predate a controller rollback. After verifying a signed
`invalid_payload` rejection, the agent removes fields the controller cannot
accept and signs a replacement with a new sequence. Collection time and
expiry stay unchanged.

Older controllers omit capabilities on rejection. For a sample containing
both startup and component part numbers, the agent first retries without
startup. If that sample also receives a signed `invalid_payload` rejection
without capabilities, the agent retries without the part-number inventory.
Each replacement removes at least one optional field. A controller that
accepts the first replacement keeps the component inventory.

## Agent downgrade

Agents before `startup_v1` refuse to open an evidence spool that contains this
field. An upgrade trial therefore never writes it, so rollback always leaves a
readable spool. Reporting starts when the service next starts, at the latest
at the next kernel start. After that, deliver the queue before you install an older
agent by hand, or it stops with a corrupt spool error.
