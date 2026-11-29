# EVM opaque commitment encoding v1, CHAIN07 #123

This is the shared contract/adapter specification PR, before dependent registry
or adapter consumers. Review of these vectors and receipt semantics is required
before those consumers merge. It supplies no deployed registry or live adapter.

## Canonical bytes

Keep CT09 signed manifests and public commitments unchanged. Let M be
SHA256(manifest SigningBytes || decoded 64-byte Ed25519 signature), as defined
by EnvelopeRequestSHA256V1. Let B be the existing blinded CT09 digest:
SHA256("device-audit/audit-commitment/v1" || NUL || ID[32] || nonce[32] || M[32]).
The canonical chain preimage is exactly:

| Field | Encoding |
| --- | --- |
| Domain/version | ASCII `device-audit/evm-commitment/v1` followed by one NUL |
| Chain ID | 32-byte unsigned big-endian integer; v1 permits 1..2^64-1 |
| Registry | Exact 20 address bytes, nonzero |
| Anti-replay ID | Exact 32 random bytes from the manifest commitment ID |
| Blinded manifest digest B | Exact 32 bytes |

C = SHA256(preimage), **not** EVM Keccak-256. There are no length prefixes,
JSON, decimal strings, hex text, padding for the address, or optional fields.
The Solidity equivalent is
`sha256(abi.encodePacked(prefix, uint256(block.chainid), address(this), bytes32(id), bytes32(B)))`.
`abi.encode` is different and must not be used. The registry must reject execution on chain
IDs outside the v1 range. The adapter derives its domain from pinned deployment
configuration. Any contract-side recomputation uses `block.chainid` and
`address(this)`, never caller-supplied domain fields.
Changing version, chain, registry, ID, nonce, manifest or signature changes C.

The adapter accepts addresses only as `0x` plus 40 lowercase hex characters;
ID and digest use 64 lowercase hex characters without `0x`. Parsing rejects
wrong prefixes, extra/truncated bytes, nonzero upper chain-ID bytes and a domain
other than the externally configured domain. No normalization of ambiguous
input is permitted. ChainDomainV1 is a local typed API, not a new JSON wire type.

Only version 1, ID and C are stored/emitted on-chain. B, M, nonce, manifest,
evidence, policy, deployment identifiers and signing keys remain off-chain.
The registry insertion API is specified as `anchor(uint8 version, bytes32 id,
bytes32 commitment)` with event `Anchored(uint8 version, bytes32 indexed id,
bytes32 commitment)`. Reject versions other than 1, unauthorized writers and
**every** reused ID, including identical retries. Store immutable version/C by
ID. The adapter computes C before calling; the registry cannot authenticate its
relationship to a private manifest. Verifiers must independently recompute it.
Opaque shape does not prove random generation, anonymity or measurement truth.

## Base receipt mapping (normative consumer handoff)

Use the pinned CHAIN01 descriptor for chain ID, registry, code hash and adapter
ID. Mainnet 8453 and Sepolia 84532 never share a deployment binding. The local
receipt resolver stores descriptor revision, chain ID, registry, transaction
hash, block hash/height, transaction index, log index, writer, version, ID and C.
Native hashes are `0x` plus 64 lowercase hex characters; indices/heights are
nonnegative integers. No RPC URL or credentials are accepted in references.

CT09 `AuditReceiptV1` remains an off-chain observation of ID/**B**, not ID/C.
`CheckCommitment` therefore still compares the original CT09 public commitment.
The adapter must load that commitment, recompute C in the pinned domain, then
check exact event and registry state version/ID/C. Never put C into
`commitment_sha256` of a v1 receipt. That would silently change its semantics.

`adapter_id` comes from the descriptor. `transaction_reference` is a generated
opaque local key such as `evm-tx:<random-id>` resolving to the immutable native
transaction/deployment tuple. `block_reference` is null before inclusion, else
an opaque `evm-block:<random-id>` resolving to block hash/height in that same
domain. Reference resolution must fail closed on missing records, another
adapter/domain, mutated bindings, wrong event/log, mismatched ID/C/version,
failed execution, wrong registry/code or unauthorized historical writer.
Native receipt data are not a receipt proof simply because they parse.

Apply CHAIN01's confirmation algorithm and observation table without change:
pending includes canonical inclusion above the verified finalized head;
finalized requires successful canonical inclusion at/below the independently
cross-checked L1-derived finalized head. `finalized_at` is local verification
time, not block time. Failed execution maps to reverted/transaction_failed;
lost canonical inclusion to reverted/reorganized; proven invalidated-and-absent
write to reverted/commitment_absent. Unavailable or inconsistent sources leave
current anchor state unverified and preserve history; fabricate no receipt.
Replacements get new transaction references and the same immutable ID/B/C.
Digest conflict stops submission. No confirmation-count shortcut is allowed.

## Fixtures and operational limits

`fixtures/commitment/v1-vectors.json` publishes exact preimages, M, B and C from
the CT09 synthetic signed manifest for Base, Sepolia and another registry.
Regenerate with `python3 contracts/fixtures/commitment/generate.py`.
`go test ./packages/contracts ./contracts/...` checks adapter encoding, strict
parsing and independent contract-layout reconstruction. These are contract
**specification fixtures**, not Solidity execution, RPC or deployment tests.
The existing policy observation fixtures cover the finality state table.

Before enabling consumers, review this format/receipt mapping. Registry bytecode
must then pass real EVM ABI/event, authorization, replay, rotation and reorg tests;
the resolver must pass durable reference/domain and native receipt failure tests.
No signer, key custody, fees, live Base finality or production privacy behavior
is established here. Continue to use CHAIN01's disabled descriptor and runbook.
