package controller

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"errors"
	"math/big"
	"net/http"

	"github.com/i-got-this-faa/device-audit/packages/audit"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// CHAIN06 #127: receipt verification against recomputed evidence.

// UseAuditKey sets the public half of the controller audit key that receipt
// verification checks manifest signatures against (#127). The receipt tracker
// supplies the trusted and independent nodes.
func (s *AuditAnchorService) UseAuditKey(auditKey ed25519.PublicKey) { s.auditKey = auditKey }

// anchorVerificationBasis reads the stored request and signed transaction for a
// commitment without applying the domain filter of the submission path, so a
// request made for another chain is reported rather than hidden.
func (s *AuditAnchorStore) anchorVerificationBasis(ctx context.Context, adapterID, commitmentID string) (*audit.AnchorRequest, contracts.ChainDomainV1, *audit.AnchorTransaction, *string, error) {
	r := s.repository
	var request audit.AnchorRequest
	request.Commitment = contracts.AuditCommitmentV1{SchemaVersion: contracts.AuditCommitmentV1Version}
	var chainID, registry string
	err := r.db.QueryRowContext(ctx, `SELECT `+anchorRequestColumns+` FROM audit_anchor_requests
		WHERE deployment_id=$1 AND adapter_id=$2 AND commitment_id=decode($3,'hex')`, r.deploymentID, adapterID, commitmentID).
		Scan(&request.RequestID, &request.AdapterID, &request.Commitment.CommitmentID, &request.Commitment.CommitmentSHA256,
			&chainID, &registry, &request.ChainCommitmentSHA256, &request.CreatedAt, &request.RequestedBy.Issuer, &request.RequestedBy.Subject)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, contracts.ChainDomainV1{}, nil, nil, nil
	}
	if err != nil {
		return nil, contracts.ChainDomainV1{}, nil, nil, repositoryUnavailable(err)
	}
	var domain contracts.ChainDomainV1
	id, ok := new(big.Int).SetString(chainID, 10)
	if !ok || !id.IsUint64() {
		return nil, contracts.ChainDomainV1{}, nil, nil, repositoryUnavailable(errors.New("malformed stored chain ID"))
	}
	domain = contracts.ChainDomainV1{ChainID: id.Uint64(), RegistryAddress: "0x" + registry}
	request.CreatedAt = request.CreatedAt.UTC()
	tx, err := scanAnchorTransaction(r.db.QueryRowContext(ctx, `SELECT `+anchorTransactionColumns+` FROM audit_anchor_transactions
		WHERE deployment_id=$1 AND request_id=$2`, r.deploymentID, request.RequestID))
	if errors.Is(err, sql.ErrNoRows) {
		return &request, domain, nil, nil, nil
	}
	if err != nil {
		return nil, contracts.ChainDomainV1{}, nil, nil, repositoryUnavailable(err)
	}
	var hash sql.NullString
	if err := r.db.QueryRowContext(ctx, `SELECT encode(block_hash,'hex') FROM audit_anchor_receipts
		WHERE deployment_id=$1 AND transaction_reference=$2 AND block_hash IS NOT NULL ORDER BY observation_id DESC LIMIT 1`,
		r.deploymentID, tx.TransactionReference).Scan(&hash); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, contracts.ChainDomainV1{}, nil, nil, repositoryUnavailable(err)
	}
	var last *string
	if hash.Valid {
		h := "0x" + hash.String
		last = &h
	}
	return &request, domain, &tx, last, nil
}

// VerifyAuditReceipt recomputes everything from raw rows and the chain: the
// manifest, its evidence and signatures, the chain commitment in the pinned
// domain, and the receipt on the trusted and independent nodes. It reads no
// stored anchor_state or receipt observation and writes nothing.
func (s *AuditAnchorStore) VerifyAuditReceipt(ctx context.Context, manifestID string, auditKey ed25519.PublicKey, tracker *audit.ReceiptTracker) (contracts.AuditReceiptVerificationV1, error) {
	input, lookupErr, err := s.repository.auditVerifyInput(ctx, manifestID, auditKey)
	if err != nil {
		return contracts.AuditReceiptVerificationV1{}, err
	}
	in := audit.ReceiptVerifyInput{Evidence: input}
	// The commitment ID is the manifest's own, recomputed by VerifyManifest.
	commitmentID := input.Commitment.CommitmentID
	if input.Manifest != nil {
		if recomputed, err := input.Manifest.Commitment(); err == nil {
			commitmentID = recomputed.CommitmentID
		}
	}
	in.Request, in.RecordedDomain, in.Transaction, in.LastInclusionHash, err = s.anchorVerificationBasis(ctx, tracker.Deployment().AdapterID, commitmentID)
	if err != nil {
		return contracts.AuditReceiptVerificationV1{}, err
	}
	report, err := tracker.VerifyReceipt(ctx, in)
	if err := verifyResultError(err, *lookupErr); err != nil {
		return contracts.AuditReceiptVerificationV1{}, err
	}
	return report, nil
}

func (s *AuditAnchorService) verifyReceipt(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		http.Error(w, string(contracts.AuditManifestRejectionInvalidRequest), http.StatusBadRequest)
		return
	}
	if s.receipts == nil || len(s.auditKey) != ed25519.PublicKeySize {
		http.Error(w, "receipt_verification_unavailable", http.StatusServiceUnavailable)
		return
	}
	report, err := s.store.VerifyAuditReceipt(r.Context(), r.PathValue("id"), s.auditKey, s.receipts)
	if err != nil {
		status, text := auditManifestStatus(err)
		http.Error(w, text, status)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, report)
}
