# CHAIN03 #52 durable Anchorer submission evidence

29 November 2026, Linux cloud development container, PostgreSQL 16 and Foundry
(Anvil/Forge) v1.7.1 with solc 0.8.39. Local lab evidence only: no Base
Mainnet or Sepolia RPC, signer service, funded account or deployment was used.

## What is implemented

`packages/audit.DurableAnchorer` submits a stored manifest's CT09 public
commitment as `anchor(1, id, C)`, with C computed by CHAIN07 for the deployment
domain taken from an **enabled** CHAIN01 descriptor. Before signing it checks
the node's chain ID, the registry's runtime-code Keccak-256, the writer's
current authorization and the registry's stored entry for the ID. It then takes
the writer nonce (the higher of the node's pending count and the stored ledger),
quotes a worst-case fee (gas estimate +25%, twice the latest base fee plus tip,
plus the OP Stack `getL1FeeUpperBound` bound, required on chain IDs 8453/84532)
and applies the per-transaction ceiling and the rolling 24-hour reservation
budget. The external signing service is asked, over `eth_signTransaction`,
for exactly that EIP-1559 call; the returned envelope is decoded and every field
must equal the approved call (zero value, no access list). The signed bytes,
hash, nonce and reserved fee are committed to PostgreSQL **before** broadcast.

`internal/controller.AuditAnchorStore` (migration 017) stores:

- `audit_anchor_requests`: one row per deployment, adapter and commitment ID,
  with a random `anchor-req:` retry identifier, the CT09 ID/B, C, chain ID,
  registry and requesting administrator. It must reference a stored manifest
  commitment with the same digest.
- `audit_anchor_transactions`: one signed transaction per request, with a
  random `evm-tx:` transaction reference. Nonces are unique per writer.
- `audit_anchor_attempts`: append-only outcomes from a fixed vocabulary.

All three tables are immutable. A per-adapter PostgreSQL advisory lock
serializes nonce and fee allocation across controller processes.
`POST /console/api/audit-manifests/{id}/anchor` (fresh administrator) submits;
`GET` (administrator) reads the request. The view carries only opaque IDs,
the evidence class and outcomes; `anchor_state` is `unverified` or `pending`,
never `finalized`. The controller resumes stored work at startup and every five
minutes when `--chain-descriptor-file`, `DEVICE_AUDIT_CHAIN_RPC_URL` and
`DEVICE_AUDIT_CHAIN_SIGNER_URL` are configured.

## Acceptance evidence

| Case | Result | Test |
| --- | --- | --- |
| Authorized submission to the registry; opaque commitment, transaction and retry identifiers persisted | Anvil mined status 1 from the writer to the registry, one `Anchored(1, id, C)` event with the CHAIN07 C, matching `anchors(id)` | `TestDurableAnchorerSubmitsThroughRPCAndSigner` |
| Fee ceiling exceeded | Refused before signing; writer nonce stayed 0; request kept; later attempt reused the same request ID | Anvil test, `TestAuditAnchorStorePersistsOneLogicalRequestAcrossFeeFailureAndRestart`, `TestDurableAnchorerFeeRefusalsKeepOneLogicalRequest` |
| Rolling 24-hour budget | Third reservation refused until the window passed | `TestDurableAnchorerFeeRefusalsKeepOneLogicalRequest` |
| Lost broadcast and restart | Signed bytes stored before broadcast; a new adapter with a signer that refuses every call rebroadcast the identical bytes; one nonce spent | Anvil test and PostgreSQL restart test |
| Duplicate requests | Six concurrent adapters over one database and eight goroutines over one adapter each signed exactly one transaction and returned identical IDs; a mined ID re-requested from an empty store is refused as `already_anchored` before signing | `TestAuditAnchorStoreSerializesDuplicatesAcrossProcessesAndRejectsUnknownCommitments`, unit and Anvil tests |
| Conflicting audit records | Altered digest for a stored ID, a commitment with no stored manifest, an on-chain digest conflict and a cross-registry store all refused; nothing replaced | Store and unit tests |
| Unsafe chain or signer | Wrong chain, wrong code, revoked writer, RPC outage, zero fee cap, signer outage and signer changes to calldata, recipient, value, fee or access list all stop before a transaction is stored | `TestDurableAnchorerStopsBeforeSigningOnUnsafeState`, Anvil revoked writer |
| No secret signer material or private evidence in receipts | Anchor rows and API responses contain no manifest nonce, device ID, evidence ID or manifest digest; API responses contain no signed bytes or transaction hash; the process never holds the writer key | Store and route tests |

The local Anvil anchor used 71,941 gas at an effective price of about 1.0 gwei
(Anvil base fee pinned to 0.001 gwei). The reserved worst case was
90,084,746,367,800 wei, under the 0.0001 ETH ceiling; the signed envelope was
213 bytes. These are local numbers, not Base quotes.

## Reproduce

```sh
export TEST_DATABASE_URL=postgres://...device_audit_test?sslmode=disable
go test -race -count=1 ./packages/audit/... ./internal/controller -run 'Anchor'
go test -race -tags=chain_integration -count=1 -v ./contracts/integration
make check PYTHON=/path/to/pinned-test-environment/bin/python
make cross-build
```

## Not shown

- Base Mainnet or Sepolia submission, live fee quotes, the OP Stack L1 fee
  oracle on a real chain, a funded writer and the production signing service
  or its custody. Anvil's unlocked account stood in for the signer.
- Sender recovery: the adapter cannot recover the signer's address without
  secp256k1; the node rejects a wrong-sender nonce only indirectly. Writer
  authorization at inclusion is a receipt check (#126/#127).
- Receipt states after broadcast, finality, reverts, reorganization, nonce
  reconciliation and release of fee reservations are done in #126
  ([validation](chain-receipts-126.md)); replacement transactions are not. Reservations are never released here, so the rolling budget
  is conservative. Receipt verification against recomputed evidence is #127.
- Queue saturation bounds and alerting on stuck requests.
