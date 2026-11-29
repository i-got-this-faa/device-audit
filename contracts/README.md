# Smart-contract audit verification

Smart contracts are an explicit user decision in the handoff. CHAIN01 #47 now
selects [Base Mainnet and its release policy](release-policy.md), with a separate
writer, threshold administrator and L1-derived finality. The disabled deployment
descriptor in `release-policy.json` contains no deployed contract or account.
`release-policy.schema.json` checks descriptor shape. `contracts/policy.Parse`
also enforces the selected fee ceilings. Those checks are not chain evidence.
`packages/audit.Anchorer` is the application-facing boundary; CHAIN03 #52
implements durable submission ([evidence](../docs/validation/chain-anchorer-52.md)).

## Commitment registry

[AuditCommitmentRegistry](src/AuditCommitmentRegistry.sol) implements CHAIN02
#48. Its constructor takes an explicit administrator address and authorizes
zero writers. Only that administrator can grant or revoke writers with
`setWriter(address,bool)`. Administrator rotation requires nomination and
acceptance by the nominated account. Nominating the zero address cancels a
pending transfer. Active writers must be revoked before nomination, and the
current and pending administrators cannot be granted writer access. The
deployment policy requires a verified threshold multisig for administration.

The writer computes the CHAIN07 commitment C off-chain for the configured
chain and registry, then submits `anchor(1,id,C)`. Only version 1 is accepted
and every reused ID reverts. The public `anchors(id)` getter returns version
and C, with version zero indicating an unused ID. The only audit event is
`Anchored(uint8 version, bytes32 indexed id, bytes32 commitment)`. Role events
expose chain account addresses. Keep raw evidence, device identifiers and
the private inputs to the commitment off-chain. Receipt verification must
recompute C from off-chain records in the pinned domain. See the
[canonical encoding and Base receipt mapping](commitment-v1.md).

## Local verification

With Foundry v1.7.1, run from the repository root:

```sh
cd contracts
forge fmt --check
forge test -vv
```

The suite deploys the registry in Forge's EVM, checks the three shared CHAIN07
vectors and asserts the exact event topics, data and public readback for a
commitment bound to that local deployment. It also tests invalid versions,
authorization, revocation, writer rotation, administrator transfer and replay.
The zero chain ID and the maximum supported chain ID are exercised. Foundry's
chain ID cheatcode rejects values above that maximum before contract execution.

A separate local Anvil RPC run (chain ID 31337) deployed the registry with
separate deployer, administrator and writer accounts. The authorized write in
block 7 produced one matching event and a matching public read. Permission
changes by the deployer and outsider reverted without logs, as did submissions
by the outsider, unapproved writer and revoked writer, and a duplicate ID.

### CHAIN04 replay and receipt evidence

With Forge and Anvil v1.7.1 on PATH, run from the repository root on a system
with Unix sockets:

```sh
go test -race -tags=chain_integration -count=1 -v ./contracts/integration
```

The suite starts disposable Anvil chains (31337 and 31338), deploys the compiled
registry and uses the CHAIN07 fixture and Go encoder to exercise mined receipts
and historical state:

- Identical and altered replays, including a replay by a replacement writer,
  mined with status zero and no logs. The original commitment survived. A
  revoked writer could not reserve a fresh ID. The newly authorized writer
  could submit the original ID and digest for that fresh commitment in a new
  transaction.
- Anvil rejected the original signed transaction on the second chain for
  chain ID mismatch. The destination had no receipt or entry. A locally bound
  digest for the same ID could finalize in each deployment. Resubmitting the
  source digest for an occupied ID reverted in both the other registry and the
  other chain. An authorized first write with a foreign digest could be mined,
  but the receipt checks found a digest conflict in the destination domain
  and assigned no evidence receipt.
- Successful inclusion stayed pending at `latest` and `safe`, and passed the
  local receipt checks at the `finalized` boundary, including writer
  authorization at the inclusion block. Failed execution stayed
  `reverted/transaction_failed` after its block fell below the finalized head.
  Restoring a pre-inclusion snapshot and mining a replacement block removed the
  original receipt and state, producing `reverted/reorganized` for the
  previously observed inclusion.

For #124, all three Anvil tests and all six Forge tests passed. The run also
passed `forge fmt --check`, `make check`, `make cross-build`, `make model-check`
and `make contract-check` (367 golden vectors and 81 wire cases). The Python
checks used the pinned test requirements.

CT09 defines off-chain receipt observations and evidence-verification states.
The Anvil receipt checks run against a single node with a simulated finalized
head. Live Base deployment, L1-derived finality with independent verification,
RPC outages and source disagreement, durable CT09 receipt resolution/history,
and operational reorganization recovery remain untested here. Production fee
measurement and multisig/signer custody remain follow-up work.

### CHAIN03 durable submission

`go test -race -tags=chain_integration -count=1 -v ./contracts/integration`
also runs `TestDurableAnchorerSubmitsThroughRPCAndSigner`. It submits the
CHAIN07 fixture commitment through `packages/audit.DurableAnchorer` with the
production JSON-RPC chain client and the `eth_signTransaction` signer (Anvil's
unlocked writer stands in for the signing service). It covers a fee-ceiling
refusal before signing, a lost broadcast followed by a restart that rebroadcasts
the stored bytes without signing, the mined event and state, a duplicate request
that spends no nonce, an ID already on-chain and a revoked writer. See
[chain-anchorer-52](../docs/validation/chain-anchorer-52.md).
