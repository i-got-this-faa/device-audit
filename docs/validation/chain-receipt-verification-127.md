# CHAIN06 chain receipt verification, 29 November 2026

Record for [issue #127](https://github.com/i-got-this-faa/device-audit/issues/127),
building on [CHAIN05 #126](chain-receipts-126.md) and
[AUD03 #120](audit-verification-120.md). Local lab evidence only: PostgreSQL 16
and Anvil (Foundry v1.7.1, solc 0.8.39). No Base RPC, signer service, funded
account or second real node was used.

**Result:** `AuditAnchorStore.VerifyAuditReceipt` and
`GET /console/api/audit-manifests/{id}/anchor/verification` recompute the
manifest, its evidence, the domain-bound chain commitment and the receipt on
two nodes, and report one distinct verdict. It reads no stored `anchor_state`
or receipt row and writes nothing. Every report carries
`scope: integrity_only` and `endpoint_truthfulness: not_established`.

## Verdicts

| Situation | Verdict, reason |
| --- | --- |
| Evidence intact, request and chain agree, finalized on both nodes | `verified` |
| Evidence bytes edited, or stored manifest commitment differs from the recomputed one | `wrong_digest`, `evidence_digest_differs` |
| Stored request names another commitment ID | `wrong_digest`, `request_commitment_id_differs` |
| Stored chain commitment differs from the one recomputed in the pinned domain | `wrong_digest`, `recorded_chain_commitment_differs` |
| Registry holds another commitment under the ID | `wrong_digest`, `chain_commitment_differs` |
| Request stored for another chain or registry | `wrong_chain`, `request_domain_differs` |
| Node is another chain or serves other registry code | `wrong_chain`, `deployment_unverified` |
| Mined with status 0 | `reverted`, `transaction_failed` |
| Was included, no longer canonical | `reverted`, `reorganized` |
| Nonce consumed elsewhere, registry has no entry | `reverted`, `commitment_absent` |
| Manifest or a record absent | `evidence_missing` |
| Manifest or a record past retention | `evidence_expired` |
| Manifest signature or a device signature does not verify | `evidence_invalid` |
| Not included, above the finalized head, no independent node | `pending` (CHAIN05 reason) |
| Node outage, nodes disagree, no anchor request or transaction | `unverified` |

## Evidence

| Case | Test |
| --- | --- |
| Verified from recomputed values; nothing written | `TestVerifyReceiptRecomputesCommitmentAndVerifiesFinalizedAnchor` |
| A stored `finalized` row does not verify an empty chain | `TestVerifyReceiptIgnoresStoredFinalizedObservation` |
| Five wrong-digest causes | `TestVerifyReceiptReportsWrongDigest` |
| Wrong request domain, chain ID, registry code | `TestVerifyReceiptReportsWrongChain` |
| Failed, reorganized, absent | `TestVerifyReceiptReportsRevertedReceipts` |
| Missing, tombstoned, expired, bad signature | `TestVerifyReceiptReportsUnavailableAndExpiredEvidence` |
| Outage, independent node down or disagreeing, below finalized head, no request | `TestVerifyReceiptNeverVerifiesWithoutChainAgreement` |
| PostgreSQL: stored rows, edited chain commitment, another registry, expiry, no writes | `TestAuditReceiptVerificationRecomputesFromStoredEvidenceAndChain` |
| Route: admin only, 503 until configured, 404 unknown manifest | `TestAuditReceiptVerificationRouteRequiresAdminAndConfiguration` |
| Anvil: pending, reorganized, rebroadcast then verified; other manifest, edited evidence, other registry | `TestReceiptVerificationRecomputesCommitmentAgainstAnvil` (`-tags=chain_integration`) |

## Not shown

- Base Mainnet or Sepolia, a funded writer, the production signer and a real
  independent node. The Anvil test uses two clients of one node.
- The reverted-by-reorganization verdict needs the last stored inclusion hash
  from CHAIN05 observations; without any stored observation a dropped
  transaction is reported `pending` (`not_included`), not `reverted`.
- Verification re-reads the chain on every call; there is no caching or rate
  limit beyond the console session, and no console screen renders the verdict.
- The wrong-chain check for a node on another chain ID relies on the
  `deployment_unverified` observation, so it is not separated from wrong
  registry code.
