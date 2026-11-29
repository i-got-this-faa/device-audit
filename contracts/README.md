# Smart-contract audit verification

Smart contracts are an explicit user decision in the handoff. CHAIN01 #47 now
selects [Base Mainnet and its release policy](release-policy.md), with a separate
writer, threshold administrator and L1-derived finality. The disabled deployment
descriptor in `release-policy.json` contains no deployed contract or account.
`release-policy.schema.json` checks descriptor shape. `contracts/policy.Parse`
also enforces the selected fee ceilings. Those checks are not chain evidence.
`packages/audit.Anchorer` is the application-facing boundary.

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

CT09 defines off-chain receipt observations and evidence-verification states.
The application `packages/audit.Anchorer`, durable native receipt resolution,
and reorganization handling remain follow-up work. Base deployment, finality,
fee measurement and multisig/signer custody remain outside this local evidence.
