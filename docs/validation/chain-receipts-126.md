# CHAIN05 durable anchor receipt tracking, 29 November 2026

Record for [issue #126](https://github.com/i-got-this-faa/device-audit/issues/126),
building on [CHAIN03 #52](chain-anchorer-52.md). Local lab evidence only:
PostgreSQL 16 and Anvil (Foundry v1.7.1, solc 0.8.39). No Base RPC, signer
service, funded account or second real node was used.

**Result:** every stored signed anchor transaction is reconciled into
`pending`, `finalized`, `reverted` or `unverified` observations, appended once
per change to `audit_anchor_receipts` (migration 018, immutable). A pending,
reverted or unverified transaction never reports `finalized`; the console
anchor view shows `finalized` only from the newest observation, with the local
verification time.

## Rules implemented

Finalized needs all of: matching chain ID and registry code; a receipt for the
stored hash in the canonical block at its height; status 1; recipient the
registry and sender the writer; exactly one `Anchored(1, id, C)` event with the
stored values; transaction input equal to the reviewed calldata; the writer
authorized and the registry entry equal to C at the inclusion block; block at
or below the trusted node's `finalized` head; and an independent node agreeing
on the block, its canonical hash and status with that block finalized there.

| Observation | State, reason |
| --- | --- |
| No receipt, nonce not consumed | pending, `not_included` |
| Included above the finalized head, or independent node behind | pending, `above_finalized_head` |
| No independent node or it is down | pending, `independent_source_unavailable` |
| Receipt in a non-canonical block | pending, `inclusion_not_canonical` |
| Node unreachable | unverified, `chain_unavailable` |
| Wrong chain or code | unverified, `deployment_unverified` |
| Not the intended call, event, writer or state | unverified, `receipt_mismatch` |
| Nodes disagree | unverified, `source_disagreement` |
| Mined with status 0 | reverted, `transaction_failed` (terminal, fee settled) |
| Was included, now not canonical | reverted, `reorganized` |
| No receipt, nonce consumed, registry has no entry | reverted, `commitment_absent` (terminal, reservation released) |
| All checks pass | finalized, with the local verification time and settled fee |

## Evidence

| Case | Test |
| --- | --- |
| Delayed confirmation reaches finality only when both nodes finalized | `TestReceiptTrackerDelayedConfirmationReachesFinality` |
| No independent node, one down, one disagreeing | `TestReceiptTrackerNeverFinalizesWithoutIndependentNode` |
| Chain outage is unverified, not a revert; wrong code | `TestReceiptTrackerChainOutageIsNotARevert` |
| Failed execution, settled fee | `TestReceiptTrackerFailedExecutionIsReverted` |
| Reorganization then re-inclusion; commitment absent | `TestReceiptTrackerReorganizationAndAbsentCommitment` |
| Seven kinds of unintended receipt, non-canonical block | `TestReceiptTrackerRejectsUnintendedReceipts` |
| PostgreSQL: delay, failed tx, outage, restart with a new store and tracker, convergence, immutability, schema checks, settled fees replacing reservations | `TestAuditAnchorReceiptsConvergeAcrossDelayOutageRevertAndRestart` |
| Anvil: unmined, included above the finalized head, snapshot-revert reorganization, rebroadcast, finalized after mining through the finalized head | `TestReceiptTrackerFollowsAnvilFromPendingToFinalizedAndReorg` (`-tags=chain_integration`) |

## Not shown

- Base Mainnet or Sepolia, OP Stack `l1Fee` in a real receipt, a funded
  writer and the production signer.
- Independence: the Anvil test uses two clients of one node. It proves the RPC
  parsing and the finalized-head rule, not that two real providers agree.
- Rebroadcast or replacement after `reorganized` is an operator step. The
  controller does not resend a dropped transaction, and the one-transaction
  per request constraint of migration 017 still holds.
- Alerts: a reverted or unverified append logs a warning only.
- Receipt verification against recomputed evidence is #127.
