# Identity rotation v1

`device-audit.signing-rotation.v1`, `device-audit.network-rotation-start.v1`,
`device-audit.network-rotation.v1`, `device-audit.network-rotation-challenge.v1`
and `device-audit.identity-rotation-receipt.v1` rotate an admitted device's
Ed25519 signing key and its X25519 network key independently.

The signing rotation names the current signing key and the next one, and repeats
the current network key. The network rotation keeps the signing key. Its start
asks for a sealed possession challenge; the completion opens that challenge with
the new network key. Neither message resets the shared evidence sequence or
clears revocation. Sequence values start at 2, the same floor as evidence.

A receipt is signed by the controller acknowledgement key. `accepted` names the
key that is now admitted and the key it replaced. `rejected` names a contract
rejection reason. A lost response is not a rejection: the same request bytes
remain the retry. This receipt is not an evidence acknowledgement and it is not
a chain commitment. Network identity, device signatures and chain commitments
stay separate. No raw log or device identifier is written on a chain.

The schema checks shape. It does not prove that a signature is authentic, that
a key was admitted, or that an old key can no longer rejoin.
