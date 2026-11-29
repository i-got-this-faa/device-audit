package audit

import (
	"context"

	"github.com/i-got-this-faa/device-audit/contracts/policy"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// CHAIN06 #127: verify a chain receipt against recomputed evidence.
//
// VerifyReceipt trusts no stored success flag. It recomputes the manifest
// signature, commitment and every evidence digest (VerifyManifest), derives the
// chain commitment C in the pinned deployment domain, compares it with the
// recorded request, and then asks the trusted and independent nodes (through
// the CHAIN01 confirmation algorithm) whether exactly that commitment was
// finalized by the authorized writer. It writes nothing.

// Reasons beside the receipt reasons, for outcomes that are not about a node.
const (
	VerifyReasonNoAnchorRequest     = "no_anchor_request"
	VerifyReasonNoTransaction       = "no_signed_transaction"
	VerifyReasonRequestIdentity     = "request_commitment_id_differs"
	VerifyReasonRecordedDigest      = "recorded_chain_commitment_differs"
	VerifyReasonRequestDomain       = "request_domain_differs"
	VerifyReasonChainDigest         = "chain_commitment_differs"
	VerifyReasonEvidenceNotVerified = "evidence_not_verified"
)

// ReceiptVerifyInput is the stored state of one manifest and its anchor.
// Transaction is nil when no anchor was requested or signed. RecordedDomain is
// the chain and registry the request was stored for.
type ReceiptVerifyInput struct {
	Evidence VerifyInput
	// Request is the stored logical request; nil when none exists.
	Request *AnchorRequest
	// RecordedDomain is the domain the stored request was made for.
	RecordedDomain contracts.ChainDomainV1
	// Transaction is the stored signed transaction; nil when none exists.
	Transaction *AnchorTransaction
	// LastInclusionHash is the newest block hash a stored observation named.
	LastInclusionHash *string
}

// VerifyReceipt returns the distinct verdict for one manifest's receipt.
func (r *ReceiptTracker) VerifyReceipt(ctx context.Context, in ReceiptVerifyInput) (contracts.AuditReceiptVerificationV1, error) {
	report, err := VerifyManifest(in.Evidence)
	out := contracts.AuditReceiptVerificationV1{SchemaVersion: contracts.AuditReceiptVerificationV1Version,
		DeploymentID: report.DeploymentID, ManifestID: report.ManifestID, CommitmentID: report.CommitmentID, CheckedAt: report.CheckedAt,
		EvidenceStatus: report.EvidenceStatus, AnchorState: policy.AnchorUnverified, AdapterID: r.deployment.AdapterID,
		Scope: contracts.AuditVerificationScopeV1, Truthfulness: contracts.AuditTruthfulnessV1, References: report.References}
	if err != nil {
		return out, err
	}
	verdict := func(v contracts.AuditReceiptVerdictV1, reason string) (contracts.AuditReceiptVerificationV1, error) {
		out.Verdict, out.Reason = v, reason
		return out, nil
	}

	// 1. The evidence must itself verify; the chain proves nothing about it.
	switch report.EvidenceStatus {
	case "verified":
	case "evidence_missing":
		return verdict(contracts.AuditReceiptEvidenceMissing, VerifyReasonEvidenceNotVerified)
	case "evidence_expired":
		return verdict(contracts.AuditReceiptEvidenceExpired, VerifyReasonEvidenceNotVerified)
	case "digest_mismatch":
		return verdict(contracts.AuditReceiptWrongDigest, "evidence_digest_differs")
	default:
		return verdict(contracts.AuditReceiptEvidenceInvalid, VerifyReasonEvidenceNotVerified)
	}

	// 2. Recompute C from the recomputed manifest commitment in the pinned domain.
	c, err := contracts.ChainCommitmentSHA256V1(r.deployment.Domain, in.Evidence.Commitment)
	if err != nil {
		return out, err
	}
	out.ChainCommitmentSHA256 = &c
	if in.Request == nil {
		return verdict(contracts.AuditReceiptUnverified, VerifyReasonNoAnchorRequest)
	}
	if in.Request.AdapterID != r.deployment.AdapterID || in.RecordedDomain != r.deployment.Domain {
		return verdict(contracts.AuditReceiptWrongChain, VerifyReasonRequestDomain)
	}
	if in.Request.Commitment != in.Evidence.Commitment {
		return verdict(contracts.AuditReceiptWrongDigest, VerifyReasonRequestIdentity)
	}
	if in.Request.ChainCommitmentSHA256 != c {
		return verdict(contracts.AuditReceiptWrongDigest, VerifyReasonRecordedDigest)
	}
	if in.Transaction == nil {
		return verdict(contracts.AuditReceiptUnverified, VerifyReasonNoTransaction)
	}
	if in.Transaction.AdapterID != r.deployment.AdapterID || in.Transaction.Writer != r.deployment.Writer {
		return verdict(contracts.AuditReceiptWrongChain, VerifyReasonRequestDomain)
	}
	if in.Transaction.RequestID != in.Request.RequestID {
		return verdict(contracts.AuditReceiptWrongDigest, VerifyReasonRequestIdentity)
	}
	ref := in.Transaction.TransactionReference
	out.TransactionReference = &ref

	// 3. Observe the chain for the recomputed values, not the stored ones.
	observed := r.Observe(ctx, TrackedTransaction{Transaction: *in.Transaction, CommitmentID: in.Evidence.Commitment.CommitmentID,
		ChainCommitmentSHA256: c, LastInclusionHash: in.LastInclusionHash})
	out.AnchorState = observed.State
	switch observed.State {
	case policy.AnchorFinalized:
		at := r.now().UTC()
		out.FinalityVerifiedAt = &at
		return verdict(contracts.AuditReceiptVerified, "")
	case policy.AnchorReverted:
		return verdict(contracts.AuditReceiptReverted, observed.Reason)
	case policy.AnchorPending:
		return verdict(contracts.AuditReceiptPending, observed.Reason)
	}
	switch observed.Reason {
	case ReceiptReasonDeploymentUnverified:
		return verdict(contracts.AuditReceiptWrongChain, observed.Reason)
	case ReceiptReasonReceiptMismatch:
		// A different commitment under this ID is a digest failure, not an outage.
		version, stored, err := r.trusted.StoredAnchorAt(ctx, r.deployment.Domain.RegistryAddress, in.Evidence.Commitment.CommitmentID, nil)
		if err == nil && version != 0 && (version != 1 || stored != c) {
			return verdict(contracts.AuditReceiptWrongDigest, VerifyReasonChainDigest)
		}
	}
	return verdict(contracts.AuditReceiptUnverified, observed.Reason)
}
