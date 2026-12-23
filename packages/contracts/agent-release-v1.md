# Signed agent release, `device-audit.agent-release.v1`

`agent-release.json` lists the endpoint agents of one Device Audit release:
the version, the source commit, and the target, SHA-256 and size of each
binary. The release workflow signs it with the Ed25519 release key. Agents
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

The release key is separate from device, mesh, TLS, acknowledgement, model
publisher, diagnostic and chain keys.
