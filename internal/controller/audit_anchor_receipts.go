package controller

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
	"time"

	"github.com/i-got-this-faa/device-audit/contracts/policy"
	"github.com/i-got-this-faa/device-audit/packages/audit"
)

// CHAIN05 #126: PostgreSQL receipt observations (migration 018).

var _ audit.ReceiptStore = (*AuditAnchorStore)(nil)

const receiptColumns = `transaction_reference, state, coalesce(reason, ''), block_number::text, encode(block_hash,'hex'),
	finalized_head::text, settled_fee_wei::text, observed_at`

func scanReceipt(row interface{ Scan(...any) error }) (audit.ReceiptObservation, error) {
	var o audit.ReceiptObservation
	var number, hash, head, fee sql.NullString
	if err := row.Scan(&o.TransactionReference, &o.State, &o.Reason, &number, &hash, &head, &fee, &o.ObservedAt); err != nil {
		return o, err
	}
	parseU := func(v sql.NullString) (*uint64, error) {
		if !v.Valid {
			return nil, nil
		}
		n, ok := new(big.Int).SetString(v.String, 10)
		if !ok || !n.IsUint64() {
			return nil, errors.New("malformed stored block number")
		}
		u := n.Uint64()
		return &u, nil
	}
	var err1, err2 error
	o.BlockNumber, err1 = parseU(number)
	o.FinalizedHead, err2 = parseU(head)
	if err := errors.Join(err1, err2); err != nil {
		return o, err
	}
	if hash.Valid {
		h := "0x" + hash.String
		o.BlockHash = &h
	}
	if fee.Valid {
		n, ok := new(big.Int).SetString(fee.String, 10)
		if !ok {
			return o, errors.New("malformed stored fee")
		}
		o.SettledFeeWei = n
	}
	o.ObservedAt = o.ObservedAt.UTC()
	return o, o.Validate()
}

func (s *AuditAnchorStore) latestReceipt(ctx context.Context, q dbQueryer, reference string) (*audit.ReceiptObservation, error) {
	o, err := scanReceipt(q.QueryRowContext(ctx, `SELECT `+receiptColumns+` FROM audit_anchor_receipts
		WHERE deployment_id=$1 AND transaction_reference=$2 ORDER BY observation_id DESC LIMIT 1`, s.repository.deploymentID, reference))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, repositoryUnavailable(err)
	}
	return &o, nil
}

// TrackedAnchorTransactions lists the adapter's signed transactions whose
// newest observation is absent or not terminal.
func (s *AuditAnchorStore) TrackedAnchorTransactions(ctx context.Context, adapterID string) ([]audit.TrackedTransaction, error) {
	r := s.repository
	rows, err := r.db.QueryContext(ctx, `SELECT t.transaction_reference, t.request_id, t.adapter_id, encode(t.writer_address,'hex'), t.nonce::text,
			encode(t.transaction_hash,'hex'), t.signed_transaction, t.reserved_fee_wei::text, t.created_at,
			encode(q.commitment_id,'hex'), encode(q.chain_commitment_sha256,'hex'), q.chain_id::text, encode(q.registry_address,'hex')
		FROM audit_anchor_transactions t
		JOIN audit_anchor_requests q ON q.deployment_id=t.deployment_id AND q.request_id=t.request_id
		WHERE t.deployment_id=$1 AND t.adapter_id=$2
		ORDER BY t.nonce`, r.deploymentID, adapterID)
	if err != nil {
		return nil, repositoryUnavailable(err)
	}
	var out []audit.TrackedTransaction
	for rows.Next() {
		var t audit.TrackedTransaction
		var chainID, registry string
		tx, err := scanAnchorTransaction(scanTail{rows, []any{&t.CommitmentID, &t.ChainCommitmentSHA256, &chainID, &registry}})
		if err != nil {
			rows.Close()
			return nil, repositoryUnavailable(err)
		}
		if chainID != new(big.Int).SetUint64(s.domain.ChainID).String() || "0x"+registry != s.domain.RegistryAddress {
			rows.Close()
			return nil, audit.ErrAnchorConflict
		}
		t.Transaction = tx
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, repositoryUnavailable(err)
	}
	rows.Close()
	tracked := out[:0]
	for _, t := range out {
		latest, err := s.latestReceipt(ctx, r.db, t.Transaction.TransactionReference)
		if err != nil {
			return nil, err
		}
		if latest != nil && latest.Terminal() {
			continue
		}
		t.Latest = latest
		var hash sql.NullString
		if err := r.db.QueryRowContext(ctx, `SELECT encode(block_hash,'hex') FROM audit_anchor_receipts
			WHERE deployment_id=$1 AND transaction_reference=$2 AND block_hash IS NOT NULL ORDER BY observation_id DESC LIMIT 1`,
			r.deploymentID, t.Transaction.TransactionReference).Scan(&hash); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, repositoryUnavailable(err)
		}
		if hash.Valid {
			h := "0x" + hash.String
			t.LastInclusionHash = &h
		}
		tracked = append(tracked, t)
	}
	return tracked, nil
}

// scanTail scans a transaction row followed by extra columns.
type scanTail struct {
	row   interface{ Scan(...any) error }
	extra []any
}

func (s scanTail) Scan(dest ...any) error { return s.row.Scan(append(dest, s.extra...)...) }

// AppendReceiptObservation appends o unless the newest stored observation of
// the transaction is the same state. A per-transaction lock makes concurrent
// controllers append each transition once.
func (s *AuditAnchorStore) AppendReceiptObservation(ctx context.Context, o audit.ReceiptObservation) (bool, error) {
	if err := o.Validate(); err != nil {
		return false, err
	}
	r := s.repository
	tx, err := r.beginWrite(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`,
		"device-audit/anchor-receipt/"+r.deploymentID+"/"+o.TransactionReference); err != nil {
		return false, repositoryUnavailable(err)
	}
	latest, err := s.latestReceipt(ctx, tx, o.TransactionReference)
	if err != nil {
		return false, err
	}
	if latest != nil && latest.Same(o) {
		return false, nil
	}
	var reason, number, head, fee any
	var hash []byte
	if o.Reason != "" {
		reason = o.Reason
	}
	if o.BlockNumber != nil {
		number = new(big.Int).SetUint64(*o.BlockNumber).String()
		hash, _ = hex.DecodeString(strings.TrimPrefix(*o.BlockHash, "0x"))
	}
	if o.FinalizedHead != nil {
		head = new(big.Int).SetUint64(*o.FinalizedHead).String()
	}
	if o.SettledFeeWei != nil {
		fee = o.SettledFeeWei.String()
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit_anchor_receipts (deployment_id, transaction_reference, state, reason,
			block_number, block_hash, finalized_head, settled_fee_wei, observed_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`, r.deploymentID, o.TransactionReference, o.State, reason, number, hash, head, fee,
		o.ObservedAt.UTC()); err != nil {
		return false, repositoryUnavailable(err)
	}
	return true, repositoryCommit(tx)
}

// AuditAnchorReceiptV1 is one receipt observation in the console view. It
// carries the state, reason and local observation time only.
type AuditAnchorReceiptV1 struct {
	State      string    `json:"state"`
	Reason     *string   `json:"reason"`
	ObservedAt time.Time `json:"observed_at"`
}

// receiptHistory reads every observation of one transaction, in order.
func (s *AuditAnchorStore) receiptHistory(ctx context.Context, reference string) ([]audit.ReceiptObservation, error) {
	rows, err := s.repository.db.QueryContext(ctx, `SELECT `+receiptColumns+` FROM audit_anchor_receipts
		WHERE deployment_id=$1 AND transaction_reference=$2 ORDER BY observation_id`, s.repository.deploymentID, reference)
	if err != nil {
		return nil, repositoryUnavailable(err)
	}
	defer rows.Close()
	var out []audit.ReceiptObservation
	for rows.Next() {
		o, err := scanReceipt(rows)
		if err != nil {
			return nil, repositoryUnavailable(err)
		}
		out = append(out, o)
	}
	if err := rows.Err(); err != nil {
		return nil, repositoryUnavailable(err)
	}
	return out, nil
}

// anchorStateFromReceipts is the CT09 anchor state shown for a request with a
// signed transaction: pending until a receipt is observed, then the newest
// observation's state. Only a finalized observation reports finalized.
func anchorStateFromReceipts(history []audit.ReceiptObservation) (string, *time.Time) {
	if len(history) == 0 {
		return policy.AnchorPending, nil
	}
	latest := history[len(history)-1]
	if latest.State == policy.AnchorFinalized {
		at := latest.ObservedAt
		return latest.State, &at
	}
	return latest.State, nil
}
