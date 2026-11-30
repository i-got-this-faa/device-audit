# Release-notes limits from the SEC12 blockers (#311 to #314)

Limits that [B-22](../roadmap/blocker-register.md) closed on, drafted so both
developers can accept them for the release notes of
[REL01 #68](https://github.com/i-got-this-faa/device-audit/issues/68) and
[REL02 #69](https://github.com/i-got-this-faa/device-audit/issues/69). **Neither
developer has accepted any of them.** Acceptance is recorded in the table at the
end by the developer, in a reviewed commit. Until a row is accepted the limit has
not been accepted, and the approved notes may not omit it.

## Limits to state in the release notes

Wording for the *Limitations* section of the approved notes, each bounded by its
validation record.

1. **Revocation journal lost with the host ([#311](../validation/revocation-journal-311.md)).**
   A restore re-applies revocations from the revocation journal. A journal lost
   together with the host cannot be recovered; the operator restores with
   `--accept-missing-journal` and repeats the revocations by hand. Cutting the
   end of the journal after the last backup is not detectable, and anyone holding
   `ack.key` can forge the journal (there is no `ack.key` rotation). A device
   enrolled after the backup is not restored. The Compose `/journal` mounts, a
   second physical host and power loss between the journal write and the commit
   were not tested.
2. **Relay admission file is stale if a write fails ([#312](../validation/relay-admission-312.md)).**
   The controller rewrites the relay admission file on every revoke, retire,
   rotation and enrollment. If the file cannot be written the relay keeps the
   previous complete file, so a device revoked since then stays admitted at the
   relay until a later write succeeds or an operator removes its key. The alert
   and `/readyz` show this; nothing denies the path automatically. Open relay
   sessions are not cut; the device is refused at its next connection. Not tested
   on a deployed controller and relay, in Docker, or with an open session being cut.
3. **Windows service key rotation is untested ([#313](../validation/rotation-operator-313.md)).**
   An administrator rotates device keys with a `service.json` request or
   `--rotate-identity`. The `service.json` request on a running Windows service
   and DPAPI-protected key replacement were not run on a real Windows service;
   they have unit tests and a Linux run only. A power loss in the middle of a
   rotation on the real binary and a real NAT or WAN path were not tested.
4. **No in-place controller key rotation ([#313](../validation/rotation-operator-313.md)).**
   Controller acknowledgement, audit, diagnostic and relay keys are not rotated in
   place, because endpoints pin them and no contract carries a signed handover.
   The supported response to an exposed controller key is a new deployment with
   new keys and re-enrollment of devices.

Also state, from [#314](../validation/device-lifecycle-contract-314.md): the
audit anchor record and the diagnostic assignment records remain controller-local
and have no shared contract yet.

## Acceptance

Each developer replaces `no` with `yes`, the date and a one-line statement in a
reviewed commit. A row left at `no` keeps the limit open.

| Limit | @CierCier accepted | @jR4dh3y accepted |
| --- | --- | --- |
| 1. Revocation journal lost with the host | no | no |
| 2. Relay keeps the previous admission file when a write fails | no | no |
| 3. Windows `service.json` rotation untested | no | no |
| 4. No in-place controller key rotation | no | no |
| Anchor and assignment records controller-local | no | no |
