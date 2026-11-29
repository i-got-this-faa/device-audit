package contracts

import "time"

const (
	// AuditReceiptVerificationV1Version versions AuditReceiptVerificationV1.
	AuditReceiptVerificationV1Version = "device-audit.audit-receipt-verification.v1"
)

// AuditReceiptVerdictV1 is the single outcome of verifying a chain receipt
// against evidence recomputed from the stored records.
type AuditReceiptVerdictV1 string

const (
	// AuditReceiptVerified: the evidence verified, the commitment recomputed in
	// the pinned domain equals the stored one, and the chain shows exactly that
	// commitment finalized by an authorized writer on two agreeing nodes.
	AuditReceiptVerified AuditReceiptVerdictV1 = "verified"
	// AuditReceiptWrongDigest: a digest differs. Either the recomputed manifest
	// commitment is not the one recorded, the recorded chain commitment is not
	// what the pinned domain yields, or the chain holds another commitment for
	// the ID.
	AuditReceiptWrongDigest AuditReceiptVerdictV1 = "wrong_digest"
	// AuditReceiptWrongChain: the request was made for another chain or
	// registry, or the node is not the pinned deployment.
	AuditReceiptWrongChain AuditReceiptVerdictV1 = "wrong_chain"
	// AuditReceiptReverted: the transaction failed, lost its canonical block or
	// was never recorded and can no longer land.
	AuditReceiptReverted AuditReceiptVerdictV1 = "reverted"
	// AuditReceiptEvidenceMissing: a manifest or referenced record is absent.
	AuditReceiptEvidenceMissing AuditReceiptVerdictV1 = "evidence_missing"
	// AuditReceiptEvidenceExpired: the manifest or a record is past retention,
	// so its bytes cannot be recomputed.
	AuditReceiptEvidenceExpired AuditReceiptVerdictV1 = "evidence_expired"
	// AuditReceiptEvidenceInvalid: a signature does not verify or its signer is
	// unknown.
	AuditReceiptEvidenceInvalid AuditReceiptVerdictV1 = "evidence_invalid"
	// AuditReceiptPending: no final answer yet; it may still finalize.
	AuditReceiptPending AuditReceiptVerdictV1 = "pending"
	// AuditReceiptUnverified: the chain could not be checked, or sources disagree.
	AuditReceiptUnverified AuditReceiptVerdictV1 = "unverified"
)

// AuditReceiptVerificationV1 is a freshly computed verification of one stored
// manifest's chain receipt. It is never read from a stored result and never
// trusts a stored success flag. Verified establishes integrity and finality
// only (Scope, Truthfulness), never that an endpoint observed truthfully.
// Reason is a stable short code that holds no evidence content, and
// ChainCommitmentSHA256 is the opaque value recomputed in the pinned domain.
type AuditReceiptVerificationV1 struct {
	SchemaVersion         string                `json:"schema_version"`
	DeploymentID          string                `json:"deployment_id"`
	ManifestID            string                `json:"manifest_id"`
	CommitmentID          string                `json:"commitment_id"`
	CheckedAt             time.Time             `json:"checked_at"`
	Verdict               AuditReceiptVerdictV1 `json:"verdict"`
	Reason                string                `json:"reason"`
	EvidenceStatus        string                `json:"evidence_status"`
	AnchorState           string                `json:"anchor_state"`
	AdapterID             string                `json:"adapter_id"`
	TransactionReference  *string               `json:"transaction_reference"`
	ChainCommitmentSHA256 *string               `json:"chain_commitment_sha256"`
	// FinalityVerifiedAt is the local verification time, never a block time.
	FinalityVerifiedAt *time.Time              `json:"finality_verified_at"`
	Scope              string                  `json:"scope"`
	Truthfulness       string                  `json:"endpoint_truthfulness"`
	References         []AuditReferenceCheckV1 `json:"references"`
}
