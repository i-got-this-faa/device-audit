package controller

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/hex"
	"errors"
	"log/slog"
	"math/big"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/i-got-this-faa/device-audit/contracts/policy"
	"github.com/i-got-this-faa/device-audit/internal/controller/auth"
	"github.com/i-got-this-faa/device-audit/packages/audit"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// AuditAnchorStore is the PostgreSQL store behind the durable Anchorer
// (CHAIN03 #52). Requests, signed transactions and attempts are immutable rows.
type AuditAnchorStore struct {
	repository *PostgresRepository
	domain     contracts.ChainDomainV1
}

func NewAuditAnchorStore(repository *PostgresRepository, domain contracts.ChainDomainV1) (*AuditAnchorStore, error) {
	if repository == nil || domain.Validate() != nil {
		return nil, errors.New("anchor store requires a repository and a valid chain domain")
	}
	return &AuditAnchorStore{repository: repository, domain: domain}, nil
}

var _ audit.AnchorStore = (*AuditAnchorStore)(nil)

func decodeHexAddress(address string) []byte {
	raw, _ := hex.DecodeString(strings.TrimPrefix(address, "0x"))
	return raw
}

func (s *AuditAnchorStore) EnsureAnchorRequest(ctx context.Context, request audit.AnchorRequest) (audit.AnchorRequest, bool, error) {
	r := s.repository
	if existing, found, err := s.storedRequest(ctx, r.db, request.AdapterID, request.Commitment.CommitmentID); err != nil {
		return audit.AnchorRequest{}, false, err
	} else if found {
		return s.sameRequest(existing, request)
	}
	tx, err := r.beginWrite(ctx)
	if err != nil {
		return audit.AnchorRequest{}, false, err
	}
	defer tx.Rollback()
	// The commitment must be the stored public commitment of a signed manifest.
	var stored []byte
	err = tx.QueryRowContext(ctx, `SELECT commitment_sha256 FROM audit_manifests WHERE deployment_id=$1 AND commitment_id=decode($2,'hex')`,
		r.deploymentID, request.Commitment.CommitmentID).Scan(&stored)
	if errors.Is(err, sql.ErrNoRows) {
		return audit.AnchorRequest{}, false, contracts.AuditManifestRejectionNotFound
	}
	if err != nil {
		return audit.AnchorRequest{}, false, repositoryUnavailable(err)
	}
	if hex.EncodeToString(stored) != request.Commitment.CommitmentSHA256 {
		return audit.AnchorRequest{}, false, audit.ErrAnchorConflict
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO audit_anchor_requests (deployment_id, request_id, adapter_id, commitment_id, commitment_sha256,
			chain_id, registry_address, chain_commitment_sha256, created_at, actor_issuer, actor_subject)
		VALUES ($1,$2,$3,decode($4,'hex'),decode($5,'hex'),$6,$7,decode($8,'hex'),$9,$10,$11)`,
		r.deploymentID, request.RequestID, request.AdapterID, request.Commitment.CommitmentID, request.Commitment.CommitmentSHA256,
		new(big.Int).SetUint64(s.domain.ChainID).String(), decodeHexAddress(s.domain.RegistryAddress), request.ChainCommitmentSHA256,
		request.CreatedAt.UTC(), request.RequestedBy.Issuer, request.RequestedBy.Subject)
	if err != nil {
		var pgError *pgconn.PgError
		if errors.As(err, &pgError) && pgError.Code == postgresUniqueViolationSQLState {
			tx.Rollback()
			// A concurrent duplicate created it first.
			existing, found, rerr := s.storedRequest(ctx, r.db, request.AdapterID, request.Commitment.CommitmentID)
			if rerr != nil || !found {
				return audit.AnchorRequest{}, false, repositoryUnavailable(errors.Join(err, rerr))
			}
			return s.sameRequest(existing, request)
		}
		return audit.AnchorRequest{}, false, repositoryUnavailable(err)
	}
	if err := repositoryCommit(tx); err != nil {
		return audit.AnchorRequest{}, false, err
	}
	return request, true, nil
}

// sameRequest returns the stored request unless the repeat names another
// digest, chain commitment or domain for the same commitment ID.
func (s *AuditAnchorStore) sameRequest(existing, request audit.AnchorRequest) (audit.AnchorRequest, bool, error) {
	if existing.Commitment != request.Commitment || existing.ChainCommitmentSHA256 != request.ChainCommitmentSHA256 {
		return audit.AnchorRequest{}, false, audit.ErrAnchorConflict
	}
	return existing, false, nil
}

const anchorRequestColumns = `request_id, adapter_id, encode(commitment_id,'hex'), encode(commitment_sha256,'hex'), chain_id::text,
	encode(registry_address,'hex'), encode(chain_commitment_sha256,'hex'), created_at, actor_issuer, actor_subject`

func (s *AuditAnchorStore) scanRequest(row interface{ Scan(...any) error }) (audit.AnchorRequest, error) {
	request := audit.AnchorRequest{Commitment: contracts.AuditCommitmentV1{SchemaVersion: contracts.AuditCommitmentV1Version}}
	var chainID, registry string
	if err := row.Scan(&request.RequestID, &request.AdapterID, &request.Commitment.CommitmentID, &request.Commitment.CommitmentSHA256,
		&chainID, &registry, &request.ChainCommitmentSHA256, &request.CreatedAt, &request.RequestedBy.Issuer, &request.RequestedBy.Subject); err != nil {
		return audit.AnchorRequest{}, err
	}
	request.CreatedAt = request.CreatedAt.UTC()
	// A row from another domain is never returned as this adapter's request.
	if chainID != new(big.Int).SetUint64(s.domain.ChainID).String() || "0x"+registry != s.domain.RegistryAddress {
		return audit.AnchorRequest{}, audit.ErrAnchorConflict
	}
	return request, nil
}

func (s *AuditAnchorStore) storedRequest(ctx context.Context, q dbQueryer, adapterID, commitmentID string) (audit.AnchorRequest, bool, error) {
	request, err := s.scanRequest(q.QueryRowContext(ctx, `SELECT `+anchorRequestColumns+` FROM audit_anchor_requests
		WHERE deployment_id=$1 AND adapter_id=$2 AND commitment_id=decode($3,'hex')`, s.repository.deploymentID, adapterID, commitmentID))
	if errors.Is(err, sql.ErrNoRows) {
		return audit.AnchorRequest{}, false, nil
	}
	if errors.Is(err, audit.ErrAnchorConflict) {
		return audit.AnchorRequest{}, false, err
	}
	if err != nil {
		return audit.AnchorRequest{}, false, repositoryUnavailable(err)
	}
	return request, true, nil
}

func (s *AuditAnchorStore) WithAdapterLock(ctx context.Context, adapterID string, fn func(audit.AnchorLedger) error) error {
	tx, err := s.repository.beginWrite(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`,
		"device-audit/anchor/"+s.repository.deploymentID+"/"+adapterID); err != nil {
		return repositoryUnavailable(err)
	}
	if err := fn(&anchorLedger{ctx: ctx, tx: tx, deploymentID: s.repository.deploymentID, adapterID: adapterID}); err != nil {
		return err
	}
	return repositoryCommit(tx)
}

type anchorLedger struct {
	ctx          context.Context
	tx           *sql.Tx
	deploymentID string
	adapterID    string
}

const anchorTransactionColumns = `transaction_reference, request_id, adapter_id, encode(writer_address,'hex'), nonce::text,
	encode(transaction_hash,'hex'), signed_transaction, reserved_fee_wei::text, created_at`

func scanAnchorTransaction(row interface{ Scan(...any) error }) (audit.AnchorTransaction, error) {
	var tx audit.AnchorTransaction
	var writer, nonce, hash, fee string
	if err := row.Scan(&tx.TransactionReference, &tx.RequestID, &tx.AdapterID, &writer, &nonce, &hash, &tx.Raw, &fee, &tx.CreatedAt); err != nil {
		return tx, err
	}
	n, ok := new(big.Int).SetString(nonce, 10)
	reserved, feeOK := new(big.Int).SetString(fee, 10)
	if !ok || !n.IsUint64() || !feeOK {
		return tx, errors.New("malformed stored anchor transaction")
	}
	tx.Writer, tx.Nonce, tx.Hash, tx.ReservedFeeWei, tx.CreatedAt = "0x"+writer, n.Uint64(), "0x"+hash, reserved, tx.CreatedAt.UTC()
	// The stored hash must still name the stored signed bytes.
	if audit.TransactionHash(tx.Raw) != tx.Hash {
		return tx, errors.New("stored anchor transaction does not match its hash")
	}
	return tx, nil
}

func (l *anchorLedger) RequestTransactions(requestID string) ([]audit.AnchorTransaction, error) {
	rows, err := l.tx.QueryContext(l.ctx, `SELECT `+anchorTransactionColumns+` FROM audit_anchor_transactions
		WHERE deployment_id=$1 AND request_id=$2 ORDER BY created_at, transaction_reference`, l.deploymentID, requestID)
	if err != nil {
		return nil, repositoryUnavailable(err)
	}
	defer rows.Close()
	var out []audit.AnchorTransaction
	for rows.Next() {
		tx, err := scanAnchorTransaction(rows)
		if err != nil {
			return nil, repositoryUnavailable(err)
		}
		out = append(out, tx)
	}
	if err := rows.Err(); err != nil {
		return nil, repositoryUnavailable(err)
	}
	return out, nil
}

func (l *anchorLedger) NextNonce(writer string) (uint64, bool, error) {
	var highest sql.NullString
	if err := l.tx.QueryRowContext(l.ctx, `SELECT max(nonce)::text FROM audit_anchor_transactions WHERE deployment_id=$1 AND adapter_id=$2 AND writer_address=$3`,
		l.deploymentID, l.adapterID, decodeHexAddress(writer)).Scan(&highest); err != nil {
		return 0, false, repositoryUnavailable(err)
	}
	if !highest.Valid {
		return 0, false, nil
	}
	n, ok := new(big.Int).SetString(highest.String, 10)
	if !ok || !n.IsUint64() || n.Uint64() == ^uint64(0) {
		return 0, false, repositoryUnavailable(errors.New("malformed stored nonce"))
	}
	return n.Uint64() + 1, true, nil
}

func (l *anchorLedger) ReservedFeesSince(adapterID string, since time.Time) (*big.Int, error) {
	var total string
	// The charge follows audit.ChargedFee: the reservation, or the settled fee
	// once a finalized or mined failed receipt is observed, or nothing once
	// the commitment is proven absent (CHAIN05 #126).
	if err := l.tx.QueryRowContext(l.ctx, `SELECT coalesce(sum(CASE
			WHEN r.state = 'reverted' AND r.reason = 'commitment_absent' THEN 0
			WHEN r.settled_fee_wei IS NOT NULL AND (r.state = 'finalized' OR r.reason = 'transaction_failed') THEN r.settled_fee_wei
			ELSE t.reserved_fee_wei END), 0)::text
		FROM audit_anchor_transactions t
		LEFT JOIN LATERAL (SELECT state, reason, settled_fee_wei FROM audit_anchor_receipts x
			WHERE x.deployment_id=t.deployment_id AND x.transaction_reference=t.transaction_reference
			ORDER BY x.observation_id DESC LIMIT 1) r ON true
		WHERE t.deployment_id=$1 AND t.adapter_id=$2 AND t.created_at >= $3`, l.deploymentID, adapterID, since.UTC()).Scan(&total); err != nil {
		return nil, repositoryUnavailable(err)
	}
	n, ok := new(big.Int).SetString(total, 10)
	if !ok {
		return nil, repositoryUnavailable(errors.New("malformed fee reservation"))
	}
	return n, nil
}

func (l *anchorLedger) InsertAnchorTransaction(tx audit.AnchorTransaction) error {
	if !audit.ValidAnchorTransactionReference(tx.TransactionReference) || tx.AdapterID != l.adapterID || audit.TransactionHash(tx.Raw) != tx.Hash || tx.ReservedFeeWei == nil {
		return errors.New("invalid anchor transaction")
	}
	hash, _ := hex.DecodeString(strings.TrimPrefix(tx.Hash, "0x"))
	if _, err := l.tx.ExecContext(l.ctx, `INSERT INTO audit_anchor_transactions (deployment_id, transaction_reference, request_id, adapter_id,
			writer_address, nonce, transaction_hash, signed_transaction, reserved_fee_wei, created_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, l.deploymentID, tx.TransactionReference, tx.RequestID, tx.AdapterID,
		decodeHexAddress(tx.Writer), new(big.Int).SetUint64(tx.Nonce).String(), hash, tx.Raw, tx.ReservedFeeWei.String(), tx.CreatedAt.UTC()); err != nil {
		return repositoryUnavailable(err)
	}
	return nil
}

func (s *AuditAnchorStore) RecordAnchorAttempt(ctx context.Context, attempt audit.AnchorAttempt) error {
	tx, err := s.repository.beginWrite(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit_anchor_attempts (deployment_id, request_id, transaction_reference, outcome, attempted_at)
		VALUES ($1,$2,$3,$4,$5)`, s.repository.deploymentID, attempt.RequestID, attempt.TransactionReference, string(attempt.Outcome), attempt.At.UTC()); err != nil {
		return repositoryUnavailable(err)
	}
	return repositoryCommit(tx)
}

func (s *AuditAnchorStore) UnbroadcastAnchorTransactions(ctx context.Context, adapterID string) ([]audit.AnchorTransaction, error) {
	rows, err := s.repository.db.QueryContext(ctx, `SELECT `+anchorTransactionColumns+` FROM audit_anchor_transactions t
		WHERE t.deployment_id=$1 AND t.adapter_id=$2 AND NOT EXISTS (SELECT 1 FROM audit_anchor_attempts a
			WHERE a.deployment_id=t.deployment_id AND a.transaction_reference=t.transaction_reference AND a.outcome='broadcast')
		ORDER BY t.nonce`, s.repository.deploymentID, adapterID)
	if err != nil {
		return nil, repositoryUnavailable(err)
	}
	defer rows.Close()
	var out []audit.AnchorTransaction
	for rows.Next() {
		tx, err := scanAnchorTransaction(rows)
		if err != nil {
			return nil, repositoryUnavailable(err)
		}
		out = append(out, tx)
	}
	if err := rows.Err(); err != nil {
		return nil, repositoryUnavailable(err)
	}
	return out, nil
}

func (s *AuditAnchorStore) AnchorRequestsWithoutTransaction(ctx context.Context, adapterID string) ([]audit.AnchorRequest, error) {
	retryable := []string{}
	for _, outcome := range []audit.AnchorOutcome{audit.AnchorOutcomeFeeCeilingExceeded, audit.AnchorOutcomeFeeBudgetExceeded, audit.AnchorOutcomeFeeUnavailable,
		audit.AnchorOutcomeSignerUnavailable, audit.AnchorOutcomeChainUnavailable} {
		retryable = append(retryable, string(outcome))
	}
	rows, err := s.repository.db.QueryContext(ctx, `SELECT `+anchorRequestColumns+` FROM audit_anchor_requests r
		WHERE r.deployment_id=$1 AND r.adapter_id=$2
		  AND NOT EXISTS (SELECT 1 FROM audit_anchor_transactions t WHERE t.deployment_id=r.deployment_id AND t.request_id=r.request_id)
		  AND coalesce((SELECT a.outcome FROM audit_anchor_attempts a WHERE a.deployment_id=r.deployment_id AND a.request_id=r.request_id
			ORDER BY a.attempt_id DESC LIMIT 1) = ANY($3), true)
		ORDER BY r.created_at, r.request_id`, s.repository.deploymentID, adapterID, retryable)
	if err != nil {
		return nil, repositoryUnavailable(err)
	}
	defer rows.Close()
	var out []audit.AnchorRequest
	for rows.Next() {
		request, err := s.scanRequest(rows)
		if err != nil {
			return nil, repositoryUnavailable(err)
		}
		out = append(out, request)
	}
	if err := rows.Err(); err != nil {
		return nil, repositoryUnavailable(err)
	}
	return out, nil
}

// AuditAnchorRecordV1 is the console view of one anchor request. It carries
// only opaque identifiers and submission outcomes, never the signed
// transaction, its hash, the manifest, nonce or evidence. anchor_state is
// finalized only when the newest receipt observation (CHAIN05 #126) is.
type AuditAnchorRecordV1 struct {
	SchemaVersion         string  `json:"schema_version"`
	ManifestID            string  `json:"manifest_id"`
	RequestID             string  `json:"request_id"`
	AdapterID             string  `json:"adapter_id"`
	EvidenceClass         string  `json:"evidence_class"`
	CommitmentID          string  `json:"commitment_id"`
	ChainCommitmentSHA256 string  `json:"chain_commitment_sha256"`
	TransactionReference  *string `json:"transaction_reference"`
	AnchorState           string  `json:"anchor_state"`
	// FinalityVerifiedAt is the local time finality was verified, never a block time.
	FinalityVerifiedAt *time.Time             `json:"finality_verified_at"`
	Receipts           []AuditAnchorReceiptV1 `json:"receipts"`
	LastOutcome        *string                `json:"last_outcome"`
	RequestedAt        time.Time              `json:"requested_at"`
	RequestedBy        contracts.ModelActorV1 `json:"requested_by"`
	Attempts           []AuditAnchorAttemptV1 `json:"attempts"`
}

type AuditAnchorAttemptV1 struct {
	Outcome              string    `json:"outcome"`
	TransactionReference *string   `json:"transaction_reference"`
	AttemptedAt          time.Time `json:"attempted_at"`
}

const AuditAnchorRecordV1Version = "device-audit.audit-anchor-record.v1"

// AuditAnchorRecord reads the stored request and attempts for a manifest.
func (s *AuditAnchorStore) AuditAnchorRecord(ctx context.Context, manifestID, adapterID, evidenceClass string) (AuditAnchorRecordV1, error) {
	r := s.repository
	if !repositoryIDPattern.MatchString(manifestID) {
		return AuditAnchorRecordV1{}, contracts.AuditManifestRejectionNotFound
	}
	var commitmentID string
	err := r.db.QueryRowContext(ctx, `SELECT encode(commitment_id,'hex') FROM audit_manifests WHERE deployment_id=$1 AND manifest_id=$2`,
		r.deploymentID, manifestID).Scan(&commitmentID)
	if errors.Is(err, sql.ErrNoRows) {
		return AuditAnchorRecordV1{}, contracts.AuditManifestRejectionNotFound
	}
	if err != nil {
		return AuditAnchorRecordV1{}, repositoryUnavailable(err)
	}
	request, found, err := s.storedRequest(ctx, r.db, adapterID, commitmentID)
	if err != nil {
		return AuditAnchorRecordV1{}, err
	}
	if !found {
		return AuditAnchorRecordV1{}, ErrRepositoryNotFound
	}
	record := AuditAnchorRecordV1{SchemaVersion: AuditAnchorRecordV1Version, ManifestID: manifestID, RequestID: request.RequestID,
		AdapterID: request.AdapterID, EvidenceClass: evidenceClass, CommitmentID: request.Commitment.CommitmentID,
		ChainCommitmentSHA256: request.ChainCommitmentSHA256, AnchorState: policy.AnchorUnverified, RequestedAt: request.CreatedAt,
		RequestedBy: contracts.ModelActorV1{Issuer: request.RequestedBy.Issuer, Subject: request.RequestedBy.Subject}, Attempts: []AuditAnchorAttemptV1{},
		Receipts: []AuditAnchorReceiptV1{}}
	var reference sql.NullString
	err = r.db.QueryRowContext(ctx, `SELECT transaction_reference FROM audit_anchor_transactions WHERE deployment_id=$1 AND request_id=$2`,
		r.deploymentID, request.RequestID).Scan(&reference)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return AuditAnchorRecordV1{}, repositoryUnavailable(err)
	}
	if reference.Valid {
		value := reference.String
		record.TransactionReference = &value
		history, err := s.receiptHistory(ctx, value)
		if err != nil {
			return AuditAnchorRecordV1{}, err
		}
		record.AnchorState, record.FinalityVerifiedAt = anchorStateFromReceipts(history)
		for _, o := range history {
			view := AuditAnchorReceiptV1{State: o.State, ObservedAt: o.ObservedAt}
			if o.Reason != "" {
				reason := o.Reason
				view.Reason = &reason
			}
			record.Receipts = append(record.Receipts, view)
		}
	}
	rows, err := r.db.QueryContext(ctx, `SELECT outcome, transaction_reference, attempted_at FROM audit_anchor_attempts
		WHERE deployment_id=$1 AND request_id=$2 ORDER BY attempt_id`, r.deploymentID, request.RequestID)
	if err != nil {
		return AuditAnchorRecordV1{}, repositoryUnavailable(err)
	}
	defer rows.Close()
	for rows.Next() {
		var attempt AuditAnchorAttemptV1
		var ref sql.NullString
		if err := rows.Scan(&attempt.Outcome, &ref, &attempt.AttemptedAt); err != nil {
			return AuditAnchorRecordV1{}, repositoryUnavailable(err)
		}
		if ref.Valid {
			value := ref.String
			attempt.TransactionReference = &value
		}
		attempt.AttemptedAt = attempt.AttemptedAt.UTC()
		record.Attempts = append(record.Attempts, attempt)
	}
	if err := rows.Err(); err != nil {
		return AuditAnchorRecordV1{}, repositoryUnavailable(err)
	}
	if n := len(record.Attempts); n > 0 {
		last := record.Attempts[n-1].Outcome
		record.LastOutcome = &last
	}
	return record, nil
}

// AuditAnchorService lets administrators submit a stored manifest's public
// commitment and read its anchor request. It holds no signing key: the chain
// writer key stays in the separate signing service behind the Anchorer.
type AuditAnchorService struct {
	repository *PostgresRepository
	store      *AuditAnchorStore
	anchorer   *audit.DurableAnchorer
	receipts   *audit.ReceiptTracker
	auditKey   ed25519.PublicKey
	auth       *auth.Service
	chainProbe func(context.Context) error
}

// UseReceiptTracker makes Run reconcile receipts after each resume (#126).
func (s *AuditAnchorService) UseReceiptTracker(tracker *audit.ReceiptTracker) { s.receipts = tracker }

// UseChainProbe sets the check OPS04 #135 reports as the chain dependency.
func (s *AuditAnchorService) UseChainProbe(probe func(context.Context) error) { s.chainProbe = probe }

// ChainProbe reports whether the chain node answers as the pinned deployment.
func (s *AuditAnchorService) ChainProbe(ctx context.Context) error {
	if s.chainProbe == nil {
		return errors.New("no chain probe configured")
	}
	return s.chainProbe(ctx)
}

func NewAuditAnchorService(repository *PostgresRepository, store *AuditAnchorStore, anchorer *audit.DurableAnchorer, consoleAuth *auth.Service) (*AuditAnchorService, error) {
	if repository == nil || store == nil || anchorer == nil || consoleAuth == nil {
		return nil, errors.New("audit anchoring requires a repository, an anchor store, an anchorer and administrator authentication")
	}
	return &AuditAnchorService{repository: repository, store: store, anchorer: anchorer, auth: consoleAuth}, nil
}

func (s *AuditAnchorService) Register(mux *http.ServeMux) {
	mux.Handle("POST /console/api/audit-manifests/{id}/anchor", s.auth.RequireFreshAdmin(http.HandlerFunc(s.submit)))
	mux.Handle("GET /console/api/audit-manifests/{id}/anchor", s.auth.RequireRole(auth.RoleAdmin, http.HandlerFunc(s.get)))
	mux.Handle("GET /console/api/audit-manifests/{id}/anchor/verification", s.auth.RequireRole(auth.RoleAdmin, http.HandlerFunc(s.verifyReceipt)))
}

// Run resumes stored work at start and then periodically, until ctx ends.
func (s *AuditAnchorService) Run(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if err := s.anchorer.Resume(ctx); err != nil && ctx.Err() == nil {
			slog.Warn("audit anchor resume incomplete; signed transactions and requests remain stored", "error", err)
		}
		if s.receipts != nil {
			if err := s.receipts.Reconcile(ctx); err != nil && ctx.Err() == nil {
				slog.Warn("audit anchor receipt reconciliation incomplete; stored observations are unchanged", "error", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *AuditAnchorService) checkQuery(w http.ResponseWriter, r *http.Request) bool {
	if _, err := parseScopedQuery(r, s.repository.deploymentID, false); err != nil {
		setNoStoreHeaders(w)
		if errors.Is(err, ErrDeviceStateScope) {
			http.Error(w, "selected deployment is not available", http.StatusForbidden)
			return false
		}
		http.Error(w, string(contracts.AuditManifestRejectionInvalidRequest), http.StatusBadRequest)
		return false
	}
	return true
}

func (s *AuditAnchorService) submit(w http.ResponseWriter, r *http.Request) {
	if !s.checkQuery(w, r) {
		return
	}
	if r.ContentLength > 0 {
		setNoStoreHeaders(w)
		http.Error(w, string(contracts.AuditManifestRejectionInvalidRequest), http.StatusBadRequest)
		return
	}
	actor, ok := sessionActor(w, r)
	if !ok {
		return
	}
	manifestID := r.PathValue("id")
	record, err := s.repository.AuditManifest(r.Context(), manifestID)
	if err != nil {
		status, text := auditManifestStatus(err)
		http.Error(w, text, status)
		return
	}
	_, submitErr := s.anchorer.Submit(r.Context(), record.Commitment, audit.AnchorActor{Issuer: actor.Issuer, Subject: actor.Subject})
	var refusal *audit.AnchorRefusal
	switch {
	case submitErr == nil, errors.As(submitErr, &refusal):
	case errors.Is(submitErr, audit.ErrAnchorConflict):
		http.Error(w, "anchor_conflict", http.StatusConflict)
		return
	case errors.Is(submitErr, ErrRepositoryUnavailable):
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	deployment := s.anchorer.Deployment()
	view, err := s.store.AuditAnchorRecord(r.Context(), manifestID, deployment.AdapterID, deployment.EvidenceClass)
	if err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	status := http.StatusAccepted
	switch {
	case refusal != nil && refusal.Outcome.Retryable():
		status = http.StatusServiceUnavailable
	case refusal != nil:
		status = http.StatusConflict
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, view)
}

func (s *AuditAnchorService) get(w http.ResponseWriter, r *http.Request) {
	if !s.checkQuery(w, r) {
		return
	}
	deployment := s.anchorer.Deployment()
	view, err := s.store.AuditAnchorRecord(r.Context(), r.PathValue("id"), deployment.AdapterID, deployment.EvidenceClass)
	if errors.Is(err, ErrRepositoryNotFound) {
		setNoStoreHeaders(w)
		http.Error(w, "anchor_not_requested", http.StatusNotFound)
		return
	}
	if err != nil {
		setNoStoreHeaders(w)
		status, text := auditManifestStatus(err)
		http.Error(w, text, status)
		return
	}
	writeJSON(w, http.StatusOK, view)
}

// Deployment reports the reviewed binding this service submits to.
func (s *AuditAnchorService) Deployment() audit.AnchorDeployment { return s.anchorer.Deployment() }
