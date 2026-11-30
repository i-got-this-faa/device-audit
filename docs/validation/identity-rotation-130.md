# NET06 #130 independent identity rotation and revocation

Signing-key and network-key rotation for
[issue #130](https://github.com/i-got-this-faa/device-audit/issues/130).
The two keys rotate independently. History keeps every key a device was
admitted with. A superseded or revoked network key cannot rejoin or send a new
request. An interrupted signing rotation does not mint a replacement identity
or reuse the sequence it reserved.

Networking identity, device signatures and chain commitments stay separate.
Nothing here is written on a chain, and no raw log or device identifier is
added to one.

## What runs

Migration `022_identity_rotation.sql` keeps `public_key` on
`device_key_history`, adds `device_network_key_history`, and records each
rotation in `device_identity_rotations`. A signing-key change is allowed only
while the transaction sets `device_audit.signing_rotation=admit`. A network-key
change is allowed only while it sets `device_audit.network_rotation=admit`.
Neither setting clears `revoked_at` or moves `last_sequence` backwards. The
old key stays in history with `end_reason=superseded` and cannot be enrolled
again.

The mesh routes are `POST /v1/identity/signing-rotation`,
`POST /v1/identity/network-rotation/challenges` and
`POST /v1/identity/network-rotation`. Receipts and challenges are signed by the
controller acknowledgement key. That key is not the device key, the tunnel
key, or a chain key. An exact retry of a committed request returns the original
receipt. For a network rotation, that retry is still accepted from the previous
tunnel key so a lost response can finish. A different request from that key is
denied and the peer is disconnected.

The endpoint writes `rotation.journal` before it swaps `identity.keys`. It
reserves the next sequence once, signs that exact request, and retries those
bytes until a verified receipt arrives. A verified rejection drops the journal
only when the receipt names that same request. A transport failure, an unsigned
error, or a signed rejection for a different request keeps the journal. `load`
installs an accepted journal before it will create or use another identity, and
the rotation call that finds that journal returns the installed admission
instead of starting another rotation. While a journal is open, evidence,
diagnostics and training cannot reserve another sequence.

A lost network completion is retried on the session that is still open, from
the previous key or the replacement key, using the same request bytes. After
that session is gone, the next mesh session posts those stored bytes with the
replacement key from the journal. The stored key is used only when the
replacement session cannot be opened, and only for that same completion. The
endpoint then installs the journal's keys and does not generate another
identity. Any other request from the superseded key is denied, including after
the repository is reopened, and that key cannot open a new session. PKG04 purge removes the
journal before `identity.keys` and syncs the directory, so an interruption
cannot leave a journal that reinstalls a purged identity. Keep leaves the
journal, so an interrupted rotation can still finish.

## Acceptance ledger

| Acceptance | Check | State | Evidence |
| --- | --- | --- | --- |
| Signing and network keys rotate independently, and old evidence still verifies | `TestIdentityRotationIndependentHistoryAndRevocation`, `TestRotationKeepsIdentitiesIndependent` | Pass, 30 Nov 2026 | PostgreSQL 16.15 on loopback; endpoint fixture. History shows the old signing key `superseded` and the network key unchanged, then the old network key `superseded` and the signing key unchanged. `VerifyStoredEvidence` and an exact replay of the pre-rotation envelope succeed. A new sequence signed by the superseded key is `key_mismatch` and does not advance the mark. |
| A superseded or revoked network identity cannot rejoin or resend, including after restart | Same controller test | Pass, 30 Nov 2026 | `NetworkPeerBinding` rejects the old key. A new send on that injected peer is HTTP 403 and disconnects. `NewPostgresRepository` on the same database still rejects it. Revocation ends the current network-history row as `revoked` and the new key cannot bind or send. A direct `UPDATE` back to the old network key, or back to the old signing key, is refused by the triggers. Enrolling the superseded signing key does not create a device. |
| A lost network-rotation response can be retried, and the old key still cannot send anything else | `TestIdentityRotationIndependentHistoryAndRevocation`, `TestRestartFinishesStoredCompletionOnReplacementKey`, `TestRestartUsesStoredKeyOnlyForTheSameCompletion`, `TestRestartLeavesJournalWhenCompletionIsRejected`, `TestMeshSessionPostsStoredCompletionBeforeOtherRequests` | Pass, 30 Nov 2026 | The controller accepts the same completion from the previous key and from the replacement key, and a different send from the previous key is HTTP 403 and disconnects. After the session is gone, the endpoint posts the stored completion on the replacement key, or on the stored key only when the replacement session fails, then installs that journal. A 403 or a mismatched receipt leaves the journal and `identity.keys`. This is not a Tailcat rejoin. |
| An interrupted rotation does not lose the identity or reuse the sequence | `TestRotationCrashDoesNotLoseIdentityOrReuseSequence`, `TestRotationRejectionDoesNotRewindSequence` | Pass, 30 Nov 2026 | A child process exits at `signing-sequence-reserved`, `signing-response`, `signing-accepted` and `network-response`. Resume uses the reserved sequence once. Evidence during the open journal fails and does not move the mark. After a verified `revoked_key` rejection the key file is unchanged and the next evidence sequence skips the reserved value. Loading the store after `signing-accepted` installs the new signing key without calling the controller again. |

## Commands

On 30 Nov 2026, Linux, against local PostgreSQL 16.15 on loopback and the
pinned Python test requirements (jsonschema 4.25.1):

- `make check` passed. That is `go vet`, `go test -race ./...` with the test
  database set, `make model-check` (106 Python tests), `make fake-check`, and
  an empty `go fmt` diff.
- `make cross-build` passed for the endpoint agent (`windows/amd64` and
  `darwin/arm64`).
- `make contract-check` passed: 377 golden vectors, 91 wire cases, 35 reader
  versions.

## Not tested

- A real Tailcat session, NAT or WAN rejoin. The controller tests inject the
  tunnel peer, as #90 does. `make recovery-proof` (the 90-second NET03
  partition) was not run.
- Power loss, disk reset and Windows DPAPI. The crash is `os.Exit` in a child
  process after the journal rename. Unix key protection here is an access check
  and a checksum, not DPAPI.
- A real identity provider, a console page, relay admission export, and any
  chain transaction.
- Reinstatement. Revocation still cannot be cleared. Rotation does not
  re-admit a revoked device.
