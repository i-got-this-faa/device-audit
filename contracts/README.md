# Smart-contract audit verification

Smart contracts are an explicit user decision in the handoff. CHAIN01 #47 now
selects [Base Mainnet and its release policy](release-policy.md), with a separate
writer, threshold administrator and L1-derived finality. The disabled deployment
descriptor in `release-policy.json` contains no deployed contract or account.
`release-policy.schema.json` checks descriptor shape. `contracts/policy.Parse`
also enforces the selected fee ceilings. Those checks are not chain evidence.
`packages/audit.Anchorer` is the application-facing boundary.

Initial contract requirements:

- Register authorized audit writers and support revocation/rotation.
- Anchor a canonical, domain-separated evidence/report commitment with an
  random opaque audit ID. CT09 #79 defines the
  [versioned commitment encoding](../packages/contracts/audit-v1.md); policy
  version and signed manifest metadata remain off-chain. Go/Python fixtures
  check this format; a future chain runtime still needs interoperability tests.
- Reject unauthorized submissions and replay/overwrite of an existing ID.
- Emit a verifiable receipt and expose the commitment for later verification.
- Distinguish submitted transactions from finalized evidence; handle reorgs
  or the selected platform's equivalent.
- Keep logs, serial numbers, hostnames and sensitive model artifacts off chain.

Test authorization, immutable commitments, replay, rotation, finality and
off-chain digest verification before deploying a contract. Do not infer log
truth from a hash, signature, contract transaction, or model output. No real
chain account, signing key, deployment or transaction is created by the scaffold.

CT09 #79 also defines off-chain pending/finalized/reverted receipt observations
and evidence-verification states. The legacy `packages/audit.Anchorer` interface
is unchanged and has no implementation. A consumer must adopt the versioned
contracts explicitly; a receipt boolean or parsed fixture cannot establish
finality. Real deployment, authorization/reorganization and signer-custody tests
remain open. The selected policy does not implement the legacy interface.

CHAIN07 #123 specifies the [canonical EVM commitment and Base receipt mapping](commitment-v1.md).
Shared contract-layout/adapter fixtures bind CT09 to chain ID and registry;
actual EVM execution and native receipt resolver tests remain consumer gates.
