package audit

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"regexp"
	"time"

	"github.com/i-got-this-faa/device-audit/contracts/policy"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// CHAIN03 #52: durable submission of canonical CHAIN07 commitments.
//
// One logical anchor request exists per adapter and CT09 commitment. Its
// request ID, every signed transaction and every attempt outcome are persisted
// before and after the network is touched, so fee refusals, duplicate requests
// and restarts converge on that one request. Submission never claims finality:
// receipt tracking and finality belong to #126, receipt verification to #127.

// AnchorDeployment is the reviewed deployment binding the adapter submits to.
// It comes only from an enabled CHAIN01 descriptor, never from a request.
type AnchorDeployment struct {
	AdapterID            string
	EvidenceClass        string
	Domain               contracts.ChainDomainV1
	RuntimeCodeKeccak256 string
	Writer               string
	MaxTotalFeeWei       *big.Int
	Rolling24hBudgetWei  *big.Int
}

// DeploymentFromDescriptor accepts only an enabled, valid descriptor.
func DeploymentFromDescriptor(d policy.Descriptor) (AnchorDeployment, error) {
	class, err := d.EvidenceClass()
	if err != nil {
		return AnchorDeployment{}, err
	}
	if !d.Enabled {
		return AnchorDeployment{}, errors.New("anchoring requires an enabled chain descriptor")
	}
	maxFee, ok := new(big.Int).SetString(d.MaxTotalFeeWei, 10)
	if !ok {
		return AnchorDeployment{}, errors.New("invalid fee ceiling")
	}
	budget, ok := new(big.Int).SetString(d.Rolling24hFeeBudgetWei, 10)
	if !ok {
		return AnchorDeployment{}, errors.New("invalid fee budget")
	}
	deployment := AnchorDeployment{AdapterID: d.AdapterID, EvidenceClass: class,
		Domain:               contracts.ChainDomainV1{ChainID: d.ChainID, RegistryAddress: *d.ContractAddress},
		RuntimeCodeKeccak256: *d.RuntimeCodeKeccak256, Writer: *d.WriterAddress, MaxTotalFeeWei: maxFee, Rolling24hBudgetWei: budget}
	return deployment, deployment.Validate()
}

func (d AnchorDeployment) Validate() error {
	if !opaqueAdapterID.MatchString(d.AdapterID) || d.Domain.Validate() != nil || !evmHash.MatchString(d.RuntimeCodeKeccak256) ||
		!evmAddress.MatchString(d.Writer) || d.Writer == d.Domain.RegistryAddress || d.MaxTotalFeeWei == nil || d.Rolling24hBudgetWei == nil ||
		d.MaxTotalFeeWei.Sign() < 0 || d.Rolling24hBudgetWei.Sign() < 0 || d.MaxTotalFeeWei.Cmp(d.Rolling24hBudgetWei) > 0 {
		return errors.New("invalid anchor deployment")
	}
	return nil
}

var (
	opaqueAdapterID = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
	evmAddress      = regexp.MustCompile(`^0x[0-9a-f]{40}$`)
	evmHash         = regexp.MustCompile(`^0x[0-9a-f]{64}$`)
	anchorRequestID = regexp.MustCompile(`^anchor-req:[0-9a-f]{32}$`)
	anchorTxRef     = regexp.MustCompile(`^evm-tx:[0-9a-f]{32}$`)
)

// AnchorRequest is the one logical request for a commitment on one adapter.
// Its fields are opaque: the CT09 ID and blinded digest, the domain-bound C
// and a random request ID. No manifest, nonce, evidence or device field.
type AnchorRequest struct {
	RequestID             string
	AdapterID             string
	Commitment            contracts.AuditCommitmentV1
	ChainCommitmentSHA256 string
	RequestedBy           AnchorActor
	CreatedAt             time.Time
}

// AnchorTransaction is one signed registry call, persisted before broadcast.
// The signed bytes are a public transaction, not signer key material.
type AnchorTransaction struct {
	TransactionReference string
	RequestID            string
	AdapterID            string
	Writer               string
	Nonce                uint64
	Hash                 string
	Raw                  []byte
	ReservedFeeWei       *big.Int
	CreatedAt            time.Time
}

// AnchorOutcome is the fixed vocabulary of submission attempts. A detail
// string never carries RPC text, signer output or private evidence.
type AnchorOutcome string

const (
	AnchorOutcomeSigned               AnchorOutcome = "signed"
	AnchorOutcomeBroadcast            AnchorOutcome = "broadcast"
	AnchorOutcomeBroadcastUnknown     AnchorOutcome = "broadcast_unknown"
	AnchorOutcomeFeeCeilingExceeded   AnchorOutcome = "fee_ceiling_exceeded"
	AnchorOutcomeFeeBudgetExceeded    AnchorOutcome = "fee_budget_exceeded"
	AnchorOutcomeFeeUnavailable       AnchorOutcome = "fee_unavailable"
	AnchorOutcomeSignerUnavailable    AnchorOutcome = "signer_unavailable"
	AnchorOutcomeSignerMismatch       AnchorOutcome = "signer_mismatch"
	AnchorOutcomeChainUnavailable     AnchorOutcome = "chain_unavailable"
	AnchorOutcomeDeploymentUnverified AnchorOutcome = "deployment_unverified"
	AnchorOutcomeAlreadyAnchored      AnchorOutcome = "already_anchored"
	AnchorOutcomeDigestConflict       AnchorOutcome = "digest_conflict"
)

// Retryable reports whether a later Submit or Resume may try again. Conflicts,
// signer mismatches and unverified deployments stop until an operator acts.
func (o AnchorOutcome) Retryable() bool {
	switch o {
	case AnchorOutcomeFeeCeilingExceeded, AnchorOutcomeFeeBudgetExceeded, AnchorOutcomeFeeUnavailable,
		AnchorOutcomeSignerUnavailable, AnchorOutcomeChainUnavailable, AnchorOutcomeBroadcastUnknown:
		return true
	}
	return false
}

// AnchorAttempt is one append-only attempt record.
type AnchorAttempt struct {
	RequestID            string
	TransactionReference *string
	Outcome              AnchorOutcome
	At                   time.Time
}

// AnchorRefusal stops one attempt with a recorded outcome and no transaction.
type AnchorRefusal struct{ Outcome AnchorOutcome }

func (r *AnchorRefusal) Error() string { return "anchor submission refused: " + string(r.Outcome) }

// ErrAnchorConflict is returned when a stored request for the same commitment
// ID names a different digest. Nothing is replaced.
var ErrAnchorConflict = errors.New("anchor request conflicts with a stored request")

// AnchorStore persists requests, signed transactions and attempts.
type AnchorStore interface {
	// EnsureAnchorRequest stores the request once per adapter and commitment ID
	// and returns the stored one. A different digest is ErrAnchorConflict.
	EnsureAnchorRequest(ctx context.Context, request AnchorRequest) (AnchorRequest, bool, error)
	// WithAdapterLock runs fn in one transaction holding the adapter's exclusive
	// submission lock, so nonces and fee reservations are allocated serially.
	// fn's ledger writes commit only if fn returns nil.
	WithAdapterLock(ctx context.Context, adapterID string, fn func(AnchorLedger) error) error
	RecordAnchorAttempt(ctx context.Context, attempt AnchorAttempt) error
	// UnbroadcastAnchorTransactions lists stored transactions with no accepted broadcast.
	UnbroadcastAnchorTransactions(ctx context.Context, adapterID string) ([]AnchorTransaction, error)
	// AnchorRequestsWithoutTransaction lists requests that never got a signed
	// transaction and whose last attempt is retryable (or absent).
	AnchorRequestsWithoutTransaction(ctx context.Context, adapterID string) ([]AnchorRequest, error)
}

// AnchorLedger is the locked view used to allocate one transaction.
type AnchorLedger interface {
	RequestTransactions(requestID string) ([]AnchorTransaction, error)
	// NextNonce is one above the highest stored nonce for writer, or false.
	NextNonce(writer string) (uint64, bool, error)
	// ReservedFeesSince sums worst-case reservations made at or after since.
	// Reservations are released only by receipt reconciliation (#126).
	ReservedFeesSince(adapterID string, since time.Time) (*big.Int, error)
	InsertAnchorTransaction(tx AnchorTransaction) error
}

// AnchorCall is the only call the signer is asked to sign.
type AnchorCall struct {
	ChainID              uint64
	From                 string
	To                   string
	Nonce                uint64
	GasLimit             uint64
	MaxFeePerGas         *big.Int
	MaxPriorityFeePerGas *big.Int
	Data                 []byte
}

// FeeQuote is a conservative bound for one registry call.
type FeeQuote struct {
	GasLimit             uint64
	MaxFeePerGas         *big.Int
	MaxPriorityFeePerGas *big.Int
	L1FeeUpperBoundWei   *big.Int
}

// WorstCaseWei includes L2 execution at the fee cap and the L1 data fee bound.
func (q FeeQuote) WorstCaseWei() *big.Int {
	total := new(big.Int).Mul(new(big.Int).SetUint64(q.GasLimit), q.MaxFeePerGas)
	if q.L1FeeUpperBoundWei != nil {
		total.Add(total, q.L1FeeUpperBoundWei)
	}
	return total
}

// AnchorChain is the read and broadcast surface of the release chain.
type AnchorChain interface {
	ChainID(ctx context.Context) (uint64, error)
	CodeKeccak256(ctx context.Context, address string) (string, error)
	WriterAuthorized(ctx context.Context, registry, writer string) (bool, error)
	// StoredAnchor returns the registry's version and C for id at latest.
	StoredAnchor(ctx context.Context, registry, id string) (uint8, string, error)
	PendingNonce(ctx context.Context, writer string) (uint64, error)
	QuoteFee(ctx context.Context, from, to string, data []byte) (FeeQuote, error)
	// SendRawTransaction returns the node's transaction hash. An error leaves
	// the outcome unknown; it is not proof that the transaction was dropped.
	SendRawTransaction(ctx context.Context, raw []byte) (string, error)
}

// TransactionSigner signs an approved call in a separate signing service.
// It returns the signed EIP-1559 bytes; this process never holds the key.
type TransactionSigner interface {
	SignAnchorCall(ctx context.Context, call AnchorCall) ([]byte, error)
}

// AnchorStatus is what a submission reports. AnchorState follows CT09 and is
// never finalized here: pending means a transaction was submitted.
type AnchorStatus struct {
	RequestID             string
	AdapterID             string
	EvidenceClass         string
	CommitmentID          string
	ChainCommitmentSHA256 string
	TransactionReference  *string
	AnchorState           string
	LastOutcome           AnchorOutcome
}

// DurableAnchorer submits commitments through store, chain and signer.
type DurableAnchorer struct {
	deployment AnchorDeployment
	store      AnchorStore
	chain      AnchorChain
	signer     TransactionSigner
	now        func() time.Time
	random     io.Reader
}

type DurableAnchorerOption func(*DurableAnchorer)

// WithAnchorClock replaces the wall clock, for tests.
func WithAnchorClock(now func() time.Time) DurableAnchorerOption {
	return func(a *DurableAnchorer) { a.now = now }
}

// WithAnchorRandom replaces the identifier source, for tests.
func WithAnchorRandom(r io.Reader) DurableAnchorerOption {
	return func(a *DurableAnchorer) { a.random = r }
}

func NewDurableAnchorer(deployment AnchorDeployment, store AnchorStore, chain AnchorChain, signer TransactionSigner, options ...DurableAnchorerOption) (*DurableAnchorer, error) {
	if err := deployment.Validate(); err != nil {
		return nil, err
	}
	if store == nil || chain == nil || signer == nil {
		return nil, errors.New("durable anchoring requires a store, a chain client and a signing service")
	}
	a := &DurableAnchorer{deployment: deployment, store: store, chain: chain, signer: signer, now: time.Now, random: rand.Reader}
	for _, option := range options {
		option(a)
	}
	return a, nil
}

func (a *DurableAnchorer) Deployment() AnchorDeployment { return a.deployment }

// Submit ensures the commitment's single logical request and, if it has no
// signed transaction yet, allocates and broadcasts one. A repeat returns the
// stored request and transaction; it never signs a second transaction.
func (a *DurableAnchorer) Submit(ctx context.Context, commitment contracts.AuditCommitmentV1, by AnchorActor) (AnchorStatus, error) {
	if !by.valid() {
		return AnchorStatus{}, errors.New("anchor requests require an authenticated actor")
	}
	c, err := contracts.ChainCommitmentSHA256V1(a.deployment.Domain, commitment)
	if err != nil {
		return AnchorStatus{}, err
	}
	requestID, err := a.identifier("anchor-req:")
	if err != nil {
		return AnchorStatus{}, err
	}
	request, _, err := a.store.EnsureAnchorRequest(ctx, AnchorRequest{RequestID: requestID, AdapterID: a.deployment.AdapterID,
		Commitment: commitment, ChainCommitmentSHA256: c, RequestedBy: by, CreatedAt: a.now().UTC()})
	if err != nil {
		return AnchorStatus{}, err
	}
	return a.process(ctx, request)
}

// Resume rebroadcasts signed transactions that were persisted but whose
// broadcast was never accepted (for example after a crash), then retries
// requests that were refused for a retryable reason. It is safe to repeat.
func (a *DurableAnchorer) Resume(ctx context.Context) error {
	pending, err := a.store.UnbroadcastAnchorTransactions(ctx, a.deployment.AdapterID)
	if err != nil {
		return err
	}
	var errs []error
	for _, tx := range pending {
		if _, err := a.broadcast(ctx, tx); err != nil {
			errs = append(errs, err)
		}
	}
	waiting, err := a.store.AnchorRequestsWithoutTransaction(ctx, a.deployment.AdapterID)
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	for _, request := range waiting {
		if _, err := a.process(ctx, request); err != nil {
			var refusal *AnchorRefusal
			if !errors.As(err, &refusal) {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

func (a *DurableAnchorer) status(request AnchorRequest, tx *AnchorTransaction, outcome AnchorOutcome) AnchorStatus {
	status := AnchorStatus{RequestID: request.RequestID, AdapterID: request.AdapterID, EvidenceClass: a.deployment.EvidenceClass,
		CommitmentID: request.Commitment.CommitmentID, ChainCommitmentSHA256: request.ChainCommitmentSHA256,
		AnchorState: policy.AnchorUnverified, LastOutcome: outcome}
	if tx != nil {
		reference := tx.TransactionReference
		status.TransactionReference = &reference
		status.AnchorState = policy.AnchorPending
	}
	return status
}

func (a *DurableAnchorer) process(ctx context.Context, request AnchorRequest) (AnchorStatus, error) {
	var allocated *AnchorTransaction
	var existing bool
	err := a.store.WithAdapterLock(ctx, a.deployment.AdapterID, func(ledger AnchorLedger) error {
		stored, err := ledger.RequestTransactions(request.RequestID)
		if err != nil {
			return err
		}
		if len(stored) > 0 {
			latest := stored[len(stored)-1]
			allocated, existing = &latest, true
			return nil
		}
		tx, err := a.allocate(ctx, ledger, request)
		if err != nil {
			return err
		}
		if err := ledger.InsertAnchorTransaction(tx); err != nil {
			return err
		}
		allocated = &tx
		return nil
	})
	if err != nil {
		var refusal *AnchorRefusal
		if errors.As(err, &refusal) {
			if recordErr := a.record(ctx, request.RequestID, nil, refusal.Outcome); recordErr != nil {
				return AnchorStatus{}, recordErr
			}
			return a.status(request, nil, refusal.Outcome), err
		}
		return AnchorStatus{}, err
	}
	if existing {
		// A repeat: the stored transaction stands; a missed broadcast is retried.
		return a.broadcastIfNeeded(ctx, request, *allocated)
	}
	reference := allocated.TransactionReference
	if err := a.record(ctx, request.RequestID, &reference, AnchorOutcomeSigned); err != nil {
		return AnchorStatus{}, err
	}
	outcome, err := a.broadcast(ctx, *allocated)
	return a.status(request, allocated, outcome), err
}

func (a *DurableAnchorer) broadcastIfNeeded(ctx context.Context, request AnchorRequest, tx AnchorTransaction) (AnchorStatus, error) {
	pending, err := a.store.UnbroadcastAnchorTransactions(ctx, a.deployment.AdapterID)
	if err != nil {
		return AnchorStatus{}, err
	}
	for _, candidate := range pending {
		if candidate.TransactionReference == tx.TransactionReference {
			outcome, err := a.broadcast(ctx, tx)
			return a.status(request, &tx, outcome), err
		}
	}
	return a.status(request, &tx, AnchorOutcomeBroadcast), nil
}

// allocate runs under the adapter lock. Every refusal happens before signing.
func (a *DurableAnchorer) allocate(ctx context.Context, ledger AnchorLedger, request AnchorRequest) (AnchorTransaction, error) {
	d := a.deployment
	chainID, err := a.chain.ChainID(ctx)
	if err != nil {
		return AnchorTransaction{}, &AnchorRefusal{AnchorOutcomeChainUnavailable}
	}
	code, err := a.chain.CodeKeccak256(ctx, d.Domain.RegistryAddress)
	if err != nil {
		return AnchorTransaction{}, &AnchorRefusal{AnchorOutcomeChainUnavailable}
	}
	authorized, err := a.chain.WriterAuthorized(ctx, d.Domain.RegistryAddress, d.Writer)
	if err != nil {
		return AnchorTransaction{}, &AnchorRefusal{AnchorOutcomeChainUnavailable}
	}
	if chainID != d.Domain.ChainID || code != d.RuntimeCodeKeccak256 || !authorized {
		return AnchorTransaction{}, &AnchorRefusal{AnchorOutcomeDeploymentUnverified}
	}
	// Query state before any transaction: the registry rejects every reused ID.
	version, stored, err := a.chain.StoredAnchor(ctx, d.Domain.RegistryAddress, request.Commitment.CommitmentID)
	if err != nil {
		return AnchorTransaction{}, &AnchorRefusal{AnchorOutcomeChainUnavailable}
	}
	if version != 0 {
		if version == 1 && stored == request.ChainCommitmentSHA256 {
			return AnchorTransaction{}, &AnchorRefusal{AnchorOutcomeAlreadyAnchored}
		}
		return AnchorTransaction{}, &AnchorRefusal{AnchorOutcomeDigestConflict}
	}

	data, err := AnchorCalldata(request.Commitment.CommitmentID, request.ChainCommitmentSHA256)
	if err != nil {
		return AnchorTransaction{}, err
	}
	nonce, err := a.chain.PendingNonce(ctx, d.Writer)
	if err != nil {
		return AnchorTransaction{}, &AnchorRefusal{AnchorOutcomeChainUnavailable}
	}
	if local, ok, err := ledger.NextNonce(d.Writer); err != nil {
		return AnchorTransaction{}, err
	} else if ok && local > nonce {
		nonce = local
	}
	quote, err := a.chain.QuoteFee(ctx, d.Writer, d.Domain.RegistryAddress, data)
	if err != nil || quote.GasLimit == 0 || quote.MaxFeePerGas == nil || quote.MaxPriorityFeePerGas == nil ||
		quote.MaxFeePerGas.Sign() <= 0 || quote.MaxPriorityFeePerGas.Sign() < 0 || quote.MaxPriorityFeePerGas.Cmp(quote.MaxFeePerGas) > 0 ||
		(quote.L1FeeUpperBoundWei != nil && quote.L1FeeUpperBoundWei.Sign() < 0) {
		return AnchorTransaction{}, &AnchorRefusal{AnchorOutcomeFeeUnavailable}
	}
	worst := quote.WorstCaseWei()
	if worst.Cmp(d.MaxTotalFeeWei) > 0 {
		return AnchorTransaction{}, &AnchorRefusal{AnchorOutcomeFeeCeilingExceeded}
	}
	now := a.now().UTC()
	reserved, err := ledger.ReservedFeesSince(d.AdapterID, now.Add(-24*time.Hour))
	if err != nil {
		return AnchorTransaction{}, err
	}
	if new(big.Int).Add(reserved, worst).Cmp(d.Rolling24hBudgetWei) > 0 {
		return AnchorTransaction{}, &AnchorRefusal{AnchorOutcomeFeeBudgetExceeded}
	}

	call := AnchorCall{ChainID: d.Domain.ChainID, From: d.Writer, To: d.Domain.RegistryAddress, Nonce: nonce, GasLimit: quote.GasLimit,
		MaxFeePerGas: quote.MaxFeePerGas, MaxPriorityFeePerGas: quote.MaxPriorityFeePerGas, Data: data}
	raw, err := a.signer.SignAnchorCall(ctx, call)
	if err != nil {
		return AnchorTransaction{}, &AnchorRefusal{AnchorOutcomeSignerUnavailable}
	}
	// The signer must have signed exactly the approved call, nothing else.
	if err := CheckSignedAnchorCall(raw, call); err != nil {
		return AnchorTransaction{}, &AnchorRefusal{AnchorOutcomeSignerMismatch}
	}
	reference, err := a.identifier("evm-tx:")
	if err != nil {
		return AnchorTransaction{}, err
	}
	return AnchorTransaction{TransactionReference: reference, RequestID: request.RequestID, AdapterID: d.AdapterID, Writer: d.Writer,
		Nonce: nonce, Hash: TransactionHash(raw), Raw: raw, ReservedFeeWei: worst, CreatedAt: now}, nil
}

func (a *DurableAnchorer) broadcast(ctx context.Context, tx AnchorTransaction) (AnchorOutcome, error) {
	reference := tx.TransactionReference
	hash, err := a.chain.SendRawTransaction(ctx, tx.Raw)
	if err != nil || hash != tx.Hash {
		if recordErr := a.record(ctx, tx.RequestID, &reference, AnchorOutcomeBroadcastUnknown); recordErr != nil {
			return AnchorOutcomeBroadcastUnknown, recordErr
		}
		if err == nil {
			err = errors.New("node returned a different transaction hash")
		}
		return AnchorOutcomeBroadcastUnknown, fmt.Errorf("broadcast outcome unknown, signed transaction retained: %w", err)
	}
	return AnchorOutcomeBroadcast, a.record(ctx, tx.RequestID, &reference, AnchorOutcomeBroadcast)
}

func (a *DurableAnchorer) record(ctx context.Context, requestID string, reference *string, outcome AnchorOutcome) error {
	return a.store.RecordAnchorAttempt(ctx, AnchorAttempt{RequestID: requestID, TransactionReference: reference, Outcome: outcome, At: a.now().UTC()})
}

func (a *DurableAnchorer) identifier(prefix string) (string, error) {
	var raw [16]byte
	if _, err := io.ReadFull(a.random, raw[:]); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(raw[:]), nil
}

// ValidAnchorRequestID and ValidAnchorTransactionReference check stored identifiers.
func ValidAnchorRequestID(id string) bool           { return anchorRequestID.MatchString(id) }
func ValidAnchorTransactionReference(r string) bool { return anchorTxRef.MatchString(r) }
