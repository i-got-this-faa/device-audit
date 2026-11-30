# Service uninstall and local key/evidence retention, PKG04 #137

Uninstall stops and removes the DeviceAuditEndpoint service. The default
policy keeps local device keys, the local model and queued evidence. Purge
deletes those three classes and then removes the endpoint state directory
when it contains only the endpoint's own entries. The Windows service
control manager, a live service process and a physical device were not run
in this environment.

## Policy

`endpoint-agent --apply-local-retention keep|purge --service-config <file>`
writes `retention.json` beside the service configuration. The record names
the policy and the three classes. It has no device identifier, key, log
line or evidence bytes. Keep leaves the classes in place. Purge deletes
classified files only: identity keys and admission, `rotation.journal`
and its temporary file (they hold the next key seeds), model slots and the
known files in the installed image's `model` directory, and queued spool,
diagnostic and federated update files. That model directory is the `model`
folder beside `endpoint-agent.exe`, or beside the install root when the
image is `release-<slot>\endpoint-agent.exe`. A directory that is only named
`model` is not purged. `service.log` and sampling reports stay until the
Windows purge removes the whole recognized state directory. A file or
directory that is not in the classification refuses the purge before
anything is deleted. The evidence spool lock is held from the worker check
through the retention record, and purge does not delete that lock. A lock
that is already held refuses the change, so a running worker is not
declared uninstalled. If the image is gone, purge removes an empty state
directory and refuses a nonempty one instead of deleting it unclassified.

The operation does not open a network connection. Repeating the same policy
succeeds. Keep after purge is refused, because the deleted keys are not
restored.

`tools/service/Uninstall-EndpointService.ps1` stops the service, stops any
remaining `endpoint-agent.exe` from the install directory, deletes the
service registration, and invokes the agent. `-PurgeState` forces purge.
The installed package copies that script. `Reinstall-DeviceAudit.ps1`
checks the signed package, then asks the agent for `resume_retained` or
`enroll_new`. It does not submit a bootstrap and it does not call the
controller.

## Server-ended admission

Evidence delivery already receives `revoked_key` when the controller has
revoked the device. Retirement uses that same admission flag, so the
endpoint does not add a retirement request of its own. On `revoked_key` it
writes `evidence/admission-ended.json` with the schema and reason only,
cancels sampling, and the Windows service treats that exit as a clean stop
so recovery does not start the worker again. Reinstall of an identity with
that marker is refused. Keep does not delete the marker. Purge deletes the
keys and the marker; the reinstall plan is `enroll_new`, and the private
key bytes are no longer on disk. A new enrollment is a different device.
This does not clear `revoked_at` or a retirement record on the controller.

## Tests

`apps/endpoint-agent/retention_test.go` and the revoked case in
`TestSpoolDrainKeepsUnacknowledgedHead`:

| Check | Result |
| --- | --- |
| Keep, including a second keep, leaves keys, model and queued evidence and plans `resume_retained` | Pass |
| Purge, including a second purge, removes those three classes, leaves the service log, and plans `enroll_new` | Pass |
| Keep after purge is refused | Pass |
| A held spool lock refuses uninstall and leaves the queue and retention record untouched | Pass |
| A foreign evidence file, and a model path in another directory named `model`, refuse purge and leave the keys and that model | Pass |
| The evidence spool lock is held while retention runs, and purge does not delete it | Pass |
| Retention runs with an unreachable enrollment origin and does not read or change the bootstrap file; `retention.go` has no HTTP client | Pass |
| `revoked_key` is an ended admission; other blocked deliveries are not | Pass |
| An ended admission refuses reinstall, survives keep, and the service pipeline does not sample | Pass |
| Purge of an ended identity removes the key material and the marker and plans a new enrollment | Pass |
| Purge removes `rotation.journal` with the keys; keep leaves it | Pass |
| The retention record and the ended-admission marker contain no device identifier or private key | Pass |

## Not run

- Windows service control manager stop, delete, process termination, takeown and a second uninstall on a live service. The script was not executed here.
- `Reinstall-DeviceAudit.ps1` against a signed package, Program Files and ProgramData.
- A PostgreSQL controller retirement followed by a live endpoint reinstall. The endpoint behavior above is the local half of that case. The controller already refuses to restore admission (SEC11 #133). This change does not call that API.
- Reboot, power loss, and an endpoint that is offline at the moment the controller retires it and is then reinstalled before any `revoked_key` rejection has been seen. Until delivery observes the rejection, a retained identity can queue locally. It cannot clear the server retirement, and the next rejection records the marker and stops sampling.
