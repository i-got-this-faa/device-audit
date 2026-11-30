# Operator path to rotate device keys, SEC12 #313

Record for [issue #313](https://github.com/i-got-this-faa/device-audit/issues/313),
a release blocker found in [#67](release-blockers-67.md). The rotation protocol
itself is [#130](identity-rotation-130.md); this record covers who starts it,
what bounds it, and what happens to controller-side keys.

## Decisions

**Trigger.** Two forms of one local request, both run the same code and checks:

1. `rotate_identity` in `service.json` (`{"kind": "signing|network", "from_key":
   "<current key>"}`), applied by the service at its next start before it samples.
   This is the packaged Windows path: the identity is DPAPI-protected for the
   service account and its directory ACL names only SYSTEM and the service SID, so
   an administrator's own process cannot open it. The administrator who can write
   `service.json` can rotate; the service cannot rewrite its own config. The
   request applies only while the device still holds `from_key`, so it does
   nothing on later starts and a stale request cannot loop.
2. `endpoint-agent --rotate-identity signing|network --service-config <file>`,
   for a state owner who can open the identity with the service stopped (the
   lab, Linux, a maintenance path). It rotates once and exits.

Either way a failure or interruption keeps `rotation.journal`, and the next start
or run resumes it. The bounds are:

- It is local and administrator-gated. The agent has no listener and no command channel from the
  controller, and the diagnostic poll accepts only allowlisted read-only
  probes, so no remote shell or unrestricted control exists. The identity
  directory is private to the service account and `identity.lock` is exclusive,
  so the command fails with "identity storage is in use" while the service runs.
- It sends only the signed #130 rotation requests, over the device's own
  admitted Tailcat session, to the controller key pinned in the service config.
- It requires `delivery` settings in the service config. It refuses an unknown
  kind, a running service, an open diagnostic job and, for a signing rotation,
  any queued evidence (evidence signed by the old key cannot be delivered once
  the controller supersedes it, and the spool rejects records the new key did
  not sign). The refusal happens before any sequence is reserved.
- A signature-verified refusal from the controller leaves the identity
  unchanged. A lost or unverifiable answer keeps the journal and says to run
  the same command again.

**Console request: not offered.** An administrator cannot ask a device to
rotate from the console. That would need a command channel into the agent,
which is the remote control the bounds above exclude. The administrator's
response to a suspect device is revocation (or retirement), which the controller
enforces without the device's help. Rotation is for planned replacement and
for a key that is suspected but not proven exposed. Revisit if a signed
assignment channel is added for other reasons.

**Controller-side keys: no rotation in this release.** The acknowledgement,
audit, diagnostic and relay keys are not rotated in place. Endpoints pin the
acknowledgement and diagnostic public keys, the relay node key is in the region
file the fleet holds, and the revocation journal key derives from `ack.key`, so
an in-place change needs a signed handover that no current contract carries.
The supported response to an exposed key is a new deployment with new keys and
re-enrollment of every device. [Runbook section 3](../operations/runbooks.md)
holds the procedure and the old deployment's backups are kept only as sealed
evidence. The decision is the engineers' reading of the issue's two options;
cier can ask for in-place controller key rotation as a later issue.

## Acceptance evidence

| Item | Test | Result |
| --- | --- | --- |
| Installed agent can rotate; rotation completes against a real controller | `tools/e2e` journey 6b, run with `make e2e-check`: real controller, relay and agent binaries; `--rotate-identity signing` then `network` over the real Tailcat session | Pass. Signing key id changes and the network key does not; then the reverse. Identity status shows the new key. |
| An interrupted rotation resumes from `rotation.journal` | Journey 6b: controller stopped, `--rotate-identity network` fails with "run the same command again" and leaves `rotation.journal`; controller restarted, the same command completes and removes the journal | Pass |
| Old evidence verifies; sequences not reused | Journey 6b: the pre-rotation row stays stored (2, then 3 rows) and each acknowledgement sequence is above the previous one plus the rotation's reserved number | Pass |
| The relay follows a network rotation | Journey 6b waits for the replacement network key to enter `relay-admission.json` and the superseded key to leave, with no operator edit | Pass |
| Superseded keys cannot send | [#130 ledger](identity-rotation-130.md) | Pass (unchanged) |
| The service-config request gates | `TestRotateRequestValidation`, `TestConfiguredRotationIsIdempotentOnTheKeyItNames`, `TestConfiguredSigningRotationRefusesQueuedEvidence`: needs delivery; names a valid kind; does nothing for a key the device no longer holds; refuses queued evidence before any journal | Pass |
| Refusals before any change | `TestRotateIdentityRejectsUnknownKindAndMissingDelivery`, `TestRotateIdentitySigningRefusesQueuedEvidence`, `TestRotateIdentityFailsWhileTheServiceHoldsTheIdentity`: no `rotation.journal` is written | Pass |
| Controller key exposure has a tested response | Journey 6c: a second deployment is provisioned with fresh acknowledgement and mesh keys; a device enrolled with the old deployment is refused by it; the same device ID re-enrolls with a new token and delivers evidence; its acknowledgement does not verify under the old pinned key | Pass |

## Not tested

- The `service.json` request on a running service. The service host exists only
  on Windows. Its gating is unit tested, and its mesh step is the function
  journey 6b exercises, but no test starts a service with a request.
- A real Windows service: the command was run on Linux. `GOOS=windows go vet`
  passes, but DPAPI-protected key replacement and the Windows service stop and
  start steps in the guide are unrun.
- A power loss in the middle of a rotation on the real binary. The #130 child
  process exit tests cover the journal stages.
- A real NAT or WAN path. The relay and mesh ran on loopback.
- The 6c procedure was run without `bootstrap.sh` (the harness provisions the
  same files with the same binaries) and without Docker.
- Rotation of a device that the controller has already revoked or retired: the
  controller refuses it, and the guide says to enroll a new device instead.
