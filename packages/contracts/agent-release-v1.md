# Signed agent release, `device-audit.agent-release.v1`

`agent-release.json` lists the endpoint agents of one Device Audit release:
the version, the source commit, and the target, SHA-256 and size of each
payload. The release workflow signs it with the Ed25519 release key. Agents
carry the public keys that they trust, so a controller can pass a release on
but cannot make one.

- `version` is a plain release tag such as `v1.3.0`. Development builds cannot
  be signed.
- `agents` is sorted by `target` (`GOOS-GOARCH`) without duplicates.
- `size` is in bytes, from 1 to 64 MiB.
- Every field is required. Unknown and duplicate fields are rejected.
- The signature covers every other field in the application signing format:
  schema version, version, commit, key ID, the number of agents, then target,
  digest and size of each.

For `windows-amd64` the payload is a ZIP containing exactly the Windows
package (`device-audit-windows-amd64.zip`), `provenance.json`, `provenance.p7s`,
`signer.sha256` (lowercase certificate fingerprint), `Distribution.ps1`,
`Update-DeviceAudit.ps1` and `Start-AgentUpdate.ps1`. The outer signature
covers the package, certificate pin and installer together. The installer
also verifies the detached CMS signature and the source commit. Other
targets carry a single executable.

## Update exchange

A device that can update itself sends `device-audit.agent-update-check.v1` to
`POST /v1/agent-update` over the mesh: its `target` and running `version`. It
adds `installing` with an attempt ID just before it installs, and `failure`
with an attempt ID and a fixed reason (`untrusted`, `storage`, `start_failed`
or `interrupted`) after an update did not work.

The answer is 204, or `device-audit.agent-update-offer.v1` with an `attempt_id`
and the signed `release`. The device downloads its payload in ranges from
`GET /v1/agent-update/agents/{target}`. It installs only if the answer to
`installing` repeats the attempt and carries a fresh `permit`. The controller acknowledgement
key signs the canonical fields `device-audit.agent-install.v1`, deployment ID,
device ID, target, current version, attempt ID, release signature and decimal
`issued_at_unix` in seconds. The Ed25519 signature is hex-encoded in
`signature`. An authorization lasts 60 seconds, allowing up to 10 seconds
of forward clock skew. Once issued it authorizes that installation even if
the policy subsequently changes. Linux pins the controller and device in
root-owned storage at onboarding and verifies the permit again there.

The release key is separate from device, mesh, TLS, acknowledgement, model
publisher, diagnostic and chain keys.
