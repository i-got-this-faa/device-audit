package audit

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"strings"
	"time"

	"github.com/i-got-this-faa/device-audit/contracts/policy"
)

// CHAIN05 #126: receipt tracking for submitted anchor transactions.
//
// A ReceiptTracker observes every signed anchor transaction that has not
// reached a terminal receipt state and appends an observation whenever the
// observed state, reason or inclusion block changes. It applies the CHAIN01
// confirmation algorithm (contracts/release-policy.md): a transaction is
// finalized only when the trusted node shows a successful, canonical inclusion
// of exactly the intended registry call by a writer authorized at that block,
// at or below the node's finalized head, and an independent node agrees on the
// inclusion block and has finalized it too. Anything less is pending, reverted
// or unverified, none of which claims finality.

// Receipt reasons, beside the CHAIN01 revert reasons in contracts/policy.
const (
	ReceiptReasonNotIncluded            = "not_included"
	ReceiptReasonInclusionNotCanonical  = "inclusion_not_canonical"
	ReceiptReasonAboveFinalizedHead     = "above_finalized_head"
	ReceiptReasonFinalityUnavailable    = "finality_unavailable"
	ReceiptReasonIndependentUnavailable = "independent_source_unavailable"
	ReceiptReasonChainUnavailable       = "chain_unavailable"
	ReceiptReasonDeploymentUnverified   = "deployment_unverified"
	ReceiptReasonSourceDisagreement     = "source_disagreement"
	ReceiptReasonReceiptMismatch        = "receipt_mismatch"
	ReceiptReasonReceiptMissing         = "receipt_missing"
)

// ReceiptObservation is one appended receipt state of a signed transaction.
type ReceiptObservation struct {
	TransactionReference string
	// State is policy.AnchorPending, AnchorFinalized, AnchorReverted or AnchorUnverified.
	State string
	// Reason is empty exactly when State is finalized.
	Reason string
	// BlockNumber and BlockHash name the observed inclusion block, if any.
	BlockNumber *uint64
	BlockHash   *string
	// FinalizedHead is the trusted finalized head the inclusion was compared with.
	FinalizedHead *uint64
	// SettledFeeWei is the fee actually paid, for finalized and mined failed transactions.
	SettledFeeWei *big.Int
	ObservedAt    time.Time
}

// Same reports whether o records the same receipt state as p. The finalized
// head and observation time move on every poll and are not compared, so an
// unchanged state is not appended again.
func (o ReceiptObservation) Same(p ReceiptObservation) bool {
	eqU := func(a, b *uint64) bool { return (a == nil) == (b == nil) && (a == nil || *a == *b) }
	eqS := func(a, b *string) bool { return (a == nil) == (b == nil) && (a == nil || *a == *b) }
	return o.TransactionReference == p.TransactionReference && o.State == p.State && o.Reason == p.Reason &&
		eqU(o.BlockNumber, p.BlockNumber) && eqS(o.BlockHash, p.BlockHash)
}

// Terminal reports whether tracking stops: a finalized receipt, a mined
// failed transaction or a proven-absent commitment. Each needs an operator
// (or, for finalized, receipt verification #127) before anything else happens.
func (o ReceiptObservation) Terminal() bool {
	return o.State == policy.AnchorFinalized ||
		(o.State == policy.AnchorReverted && (o.Reason == policy.ReasonTransactionFailed || o.Reason == policy.ReasonCommitmentAbsent))
}

// Validate checks the observation rules that the database also enforces.
func (o ReceiptObservation) Validate() error {
	if !anchorTxRef.MatchString(o.TransactionReference) || o.ObservedAt.IsZero() || (o.BlockNumber == nil) != (o.BlockHash == nil) ||
		(o.BlockHash != nil && !evmHash.MatchString(*o.BlockHash)) || (o.SettledFeeWei != nil && o.SettledFeeWei.Sign() < 0) {
		return errors.New("invalid receipt observation")
	}
	switch o.State {
	case policy.AnchorFinalized:
		if o.Reason != "" || o.BlockNumber == nil || o.FinalizedHead == nil || *o.FinalizedHead < *o.BlockNumber {
			return errors.New("finalized receipt requires an inclusion block at or below the finalized head")
		}
	case policy.AnchorReverted:
		if o.Reason != policy.ReasonTransactionFailed && o.Reason != policy.ReasonReorganized && o.Reason != policy.ReasonCommitmentAbsent {
			return errors.New("reverted receipt requires a CHAIN01 revert reason")
		}
	case policy.AnchorPending, policy.AnchorUnverified:
		if o.Reason == "" {
			return errors.New("pending or unverified receipt requires a reason")
		}
	default:
		return errors.New("invalid receipt state")
	}
	if o.SettledFeeWei != nil && o.State != policy.AnchorFinalized && o.Reason != policy.ReasonTransactionFailed {
		return errors.New("only finalized or mined failed transactions settle a fee")
	}
	return nil
}

// TrackedTransaction is a signed transaction still being tracked.
type TrackedTransaction struct {
	Transaction           AnchorTransaction
	CommitmentID          string
	ChainCommitmentSHA256 string
	// Latest is the newest stored observation, or nil.
	Latest *ReceiptObservation
	// LastInclusionHash is the block hash of the newest stored observation
	// that named an inclusion block, or nil if none ever did.
	LastInclusionHash *string
}

// ReceiptStore persists receipt observations.
type ReceiptStore interface {
	// TrackedAnchorTransactions lists the adapter's signed transactions whose
	// newest observation is absent or not terminal, with their commitment.
	TrackedAnchorTransactions(ctx context.Context, adapterID string) ([]TrackedTransaction, error)
	// AppendReceiptObservation appends o unless the transaction's newest
	// stored observation is the Same, and reports whether it appended.
	AppendReceiptObservation(ctx context.Context, o ReceiptObservation) (bool, error)
}

// ChainLog is one receipt log.
type ChainLog struct {
	Address string
	Topics  []string
	Data    string
}

// ChainReceipt is a transaction receipt as a node reports it.
type ChainReceipt struct {
	TransactionHash   string
	Status            uint64
	BlockNumber       uint64
	BlockHash         string
	From              string
	To                string
	GasUsed           *big.Int
	EffectiveGasPrice *big.Int
	// L1Fee is the OP Stack L1 data fee, nil where the node reports none.
	L1Fee *big.Int
	Logs  []ChainLog
}

// SettledFee is gas used at the effective price plus the L1 data fee.
func (r ChainReceipt) SettledFee() *big.Int {
	if r.GasUsed == nil || r.EffectiveGasPrice == nil {
		return nil
	}
	fee := new(big.Int).Mul(r.GasUsed, r.EffectiveGasPrice)
	if r.L1Fee != nil {
		fee.Add(fee, r.L1Fee)
	}
	return fee
}

// ReceiptSource is the read surface of one node used for receipts.
type ReceiptSource interface {
	ChainID(ctx context.Context) (uint64, error)
	CodeKeccak256(ctx context.Context, address string) (string, error)
	// TransactionReceipt returns nil, nil when the node has no receipt.
	TransactionReceipt(ctx context.Context, hash string) (*ChainReceipt, error)
	// TransactionInput returns the call data of a known transaction.
	TransactionInput(ctx context.Context, hash string) ([]byte, error)
	// CanonicalBlockHash returns the hash at height, or false if the node has no such block.
	CanonicalBlockHash(ctx context.Context, number uint64) (string, bool, error)
	FinalizedBlockNumber(ctx context.Context) (uint64, error)
	WriterAuthorizedAt(ctx context.Context, registry, writer string, block uint64) (bool, error)
	// StoredAnchorAt is StoredAnchor at a block; nil means latest.
	StoredAnchorAt(ctx context.Context, registry, id string, block *uint64) (uint8, string, error)
	// LatestNonce is the writer's mined transaction count at latest.
	LatestNonce(ctx context.Context, writer string) (uint64, error)
}

// ReceiptTracker reconciles stored anchor transactions with the chain.
type ReceiptTracker struct {
	deployment  AnchorDeployment
	store       ReceiptStore
	trusted     ReceiptSource
	independent ReceiptSource
	now         func() time.Time
}

// NewReceiptTracker needs the trusted verifying node. Without an independent
// node no transaction can be finalized: it stays pending with
// independent_source_unavailable.
func NewReceiptTracker(deployment AnchorDeployment, store ReceiptStore, trusted, independent ReceiptSource, now func() time.Time) (*ReceiptTracker, error) {
	if err := deployment.Validate(); err != nil {
		return nil, err
	}
	if store == nil || trusted == nil {
		return nil, errors.New("receipt tracking requires a store and a trusted node")
	}
	if now == nil {
		now = time.Now
	}
	return &ReceiptTracker{deployment: deployment, store: store, trusted: trusted, independent: independent, now: now}, nil
}

// Deployment reports the pinned deployment the tracker checks against.
func (r *ReceiptTracker) Deployment() AnchorDeployment { return r.deployment }

// Reconcile observes every tracked transaction once and appends each changed
// state. It is safe to repeat and to run from several processes.
func (r *ReceiptTracker) Reconcile(ctx context.Context) error {
	tracked, err := r.store.TrackedAnchorTransactions(ctx, r.deployment.AdapterID)
	if err != nil {
		return err
	}
	var errs []error
	for _, t := range tracked {
		o := r.Observe(ctx, t)
		o.ObservedAt = r.now().UTC()
		appended, err := r.store.AppendReceiptObservation(ctx, o)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if appended && (o.State == policy.AnchorUnverified || o.State == policy.AnchorReverted) {
			slog.Warn("audit anchor receipt needs attention", "transaction_reference", o.TransactionReference, "state", o.State, "reason", o.Reason)
		}
	}
	return errors.Join(errs...)
}

// Observe applies the CHAIN01 confirmation algorithm to one transaction. It
// never returns finalized unless every check passed on both nodes.
func (r *ReceiptTracker) Observe(ctx context.Context, t TrackedTransaction) ReceiptObservation {
	d := r.deployment
	tx := t.Transaction
	o := ReceiptObservation{TransactionReference: tx.TransactionReference}
	set := func(state, reason string) ReceiptObservation {
		o.State, o.Reason = state, reason
		if state != policy.AnchorFinalized && reason != policy.ReasonTransactionFailed {
			o.SettledFeeWei = nil
		}
		return o
	}
	unverified := func(reason string) ReceiptObservation { return set(policy.AnchorUnverified, reason) }

	// 1. The trusted node must still be the configured deployment.
	chainID, err := r.trusted.ChainID(ctx)
	if err != nil {
		return unverified(ReceiptReasonChainUnavailable)
	}
	code, err := r.trusted.CodeKeccak256(ctx, d.Domain.RegistryAddress)
	if err != nil {
		return unverified(ReceiptReasonChainUnavailable)
	}
	if chainID != d.Domain.ChainID || code != d.RuntimeCodeKeccak256 {
		return unverified(ReceiptReasonDeploymentUnverified)
	}

	receipt, err := r.trusted.TransactionReceipt(ctx, tx.Hash)
	if err != nil {
		return unverified(ReceiptReasonChainUnavailable)
	}
	if receipt == nil {
		return r.withoutReceipt(ctx, t, set)
	}
	if strings.ToLower(receipt.TransactionHash) != tx.Hash || !evmHash.MatchString(receipt.BlockHash) {
		return unverified(ReceiptReasonReceiptMismatch)
	}
	number, hash := receipt.BlockNumber, receipt.BlockHash
	o.BlockNumber, o.BlockHash = &number, &hash

	// 2. The inclusion block must be the canonical block at its height.
	canonical, found, err := r.trusted.CanonicalBlockHash(ctx, number)
	if err != nil {
		return unverified(ReceiptReasonChainUnavailable)
	}
	if !found || canonical != hash {
		return set(policy.AnchorPending, ReceiptReasonInclusionNotCanonical)
	}
	if receipt.Status == 0 {
		o.SettledFeeWei = receipt.SettledFee()
		return set(policy.AnchorReverted, policy.ReasonTransactionFailed)
	}
	if receipt.Status != 1 {
		return unverified(ReceiptReasonReceiptMismatch)
	}
	// Exactly the intended registry call, its event and its stored state.
	if ok, err := r.intendedCall(ctx, t, *receipt); err != nil {
		return unverified(ReceiptReasonChainUnavailable)
	} else if !ok {
		return unverified(ReceiptReasonReceiptMismatch)
	}

	// 3. At or below the trusted finalized head.
	finalized, err := r.trusted.FinalizedBlockNumber(ctx)
	if err != nil {
		return set(policy.AnchorPending, ReceiptReasonFinalityUnavailable)
	}
	o.FinalizedHead = &finalized
	if number > finalized {
		return set(policy.AnchorPending, ReceiptReasonAboveFinalizedHead)
	}
	// ...and cross-checked on an independent node.
	if reason, state := r.crossCheck(ctx, tx.Hash, *receipt); reason != "" {
		return set(state, reason)
	}
	o.SettledFeeWei = receipt.SettledFee()
	return set(policy.AnchorFinalized, "")
}

// withoutReceipt decides a transaction the trusted node has no receipt for.
// Absence is not proof of a revert: only a consumed nonce with the commitment
// absent from canonical state shows the transaction can no longer land.
func (r *ReceiptTracker) withoutReceipt(ctx context.Context, t TrackedTransaction, set func(string, string) ReceiptObservation) ReceiptObservation {
	d := r.deployment
	nonce, err := r.trusted.LatestNonce(ctx, d.Writer)
	if err != nil {
		return set(policy.AnchorUnverified, ReceiptReasonChainUnavailable)
	}
	if nonce > t.Transaction.Nonce {
		version, stored, err := r.trusted.StoredAnchorAt(ctx, d.Domain.RegistryAddress, t.CommitmentID, nil)
		switch {
		case err != nil:
			return set(policy.AnchorUnverified, ReceiptReasonChainUnavailable)
		case version == 0:
			return set(policy.AnchorReverted, policy.ReasonCommitmentAbsent)
		case version == 1 && stored == t.ChainCommitmentSHA256:
			// Anchored, but not by a transaction this node can show.
			return set(policy.AnchorUnverified, ReceiptReasonReceiptMissing)
		default:
			return set(policy.AnchorUnverified, ReceiptReasonSourceDisagreement)
		}
	}
	if t.LastInclusionHash != nil {
		// It was included and that inclusion is no longer canonical.
		return set(policy.AnchorReverted, policy.ReasonReorganized)
	}
	return set(policy.AnchorPending, ReceiptReasonNotIncluded)
}

var anchoredTopic = Keccak256Hex([]byte("Anchored(uint8,bytes32,bytes32)"))

func (r *ReceiptTracker) intendedCall(ctx context.Context, t TrackedTransaction, receipt ChainReceipt) (bool, error) {
	d := r.deployment
	registry := d.Domain.RegistryAddress
	want, err := AnchorCalldata(t.CommitmentID, t.ChainCommitmentSHA256)
	if err != nil {
		return false, nil
	}
	data := fmt.Sprintf("0x%064x%s", 1, strings.TrimPrefix(t.ChainCommitmentSHA256, "0x"))
	if strings.ToLower(receipt.To) != registry || strings.ToLower(receipt.From) != t.Transaction.Writer || len(receipt.Logs) != 1 {
		return false, nil
	}
	l := receipt.Logs[0]
	if strings.ToLower(l.Address) != registry || len(l.Topics) != 2 || strings.ToLower(l.Topics[0]) != anchoredTopic ||
		strings.ToLower(l.Topics[1]) != "0x"+t.CommitmentID || strings.ToLower(l.Data) != data {
		return false, nil
	}
	input, err := r.trusted.TransactionInput(ctx, t.Transaction.Hash)
	if err != nil {
		return false, err
	}
	if hex.EncodeToString(input) != hex.EncodeToString(want) {
		return false, nil
	}
	block := receipt.BlockNumber
	authorized, err := r.trusted.WriterAuthorizedAt(ctx, registry, t.Transaction.Writer, block)
	if err != nil {
		return false, err
	}
	version, stored, err := r.trusted.StoredAnchorAt(ctx, registry, t.CommitmentID, &block)
	if err != nil {
		return false, err
	}
	return authorized && version == 1 && stored == t.ChainCommitmentSHA256, nil
}

// crossCheck returns an empty reason when the independent node agrees on the
// inclusion block and has finalized it. A node that cannot answer leaves the
// transaction pending; a node that answers differently makes it unverified.
func (r *ReceiptTracker) crossCheck(ctx context.Context, hash string, receipt ChainReceipt) (string, string) {
	src := r.independent
	if src == nil {
		return ReceiptReasonIndependentUnavailable, policy.AnchorPending
	}
	id, err := src.ChainID(ctx)
	if err != nil {
		return ReceiptReasonIndependentUnavailable, policy.AnchorPending
	}
	if id != r.deployment.Domain.ChainID {
		return ReceiptReasonSourceDisagreement, policy.AnchorUnverified
	}
	other, err := src.TransactionReceipt(ctx, hash)
	if err != nil {
		return ReceiptReasonIndependentUnavailable, policy.AnchorPending
	}
	if other == nil {
		// It may not have the block yet.
		return ReceiptReasonIndependentUnavailable, policy.AnchorPending
	}
	if other.BlockHash != receipt.BlockHash || other.BlockNumber != receipt.BlockNumber || other.Status != receipt.Status {
		return ReceiptReasonSourceDisagreement, policy.AnchorUnverified
	}
	canonical, found, err := src.CanonicalBlockHash(ctx, receipt.BlockNumber)
	if err != nil || !found {
		return ReceiptReasonIndependentUnavailable, policy.AnchorPending
	}
	if canonical != receipt.BlockHash {
		return ReceiptReasonSourceDisagreement, policy.AnchorUnverified
	}
	finalized, err := src.FinalizedBlockNumber(ctx)
	if err != nil {
		return ReceiptReasonFinalityUnavailable, policy.AnchorPending
	}
	if receipt.BlockNumber > finalized {
		return ReceiptReasonAboveFinalizedHead, policy.AnchorPending
	}
	return "", ""
}

// ChargedFee is what a transaction counts against the rolling fee budget:
// its worst-case reservation until reconciliation settles it. A finalized or
// mined failed transaction counts its settled fee, and a transaction proven
// never to land (commitment_absent) counts nothing. Every other state keeps
// the full reservation.
func ChargedFee(tx AnchorTransaction, latest *ReceiptObservation) *big.Int {
	if latest != nil {
		switch {
		case latest.State == policy.AnchorReverted && latest.Reason == policy.ReasonCommitmentAbsent:
			return new(big.Int)
		case latest.SettledFeeWei != nil && (latest.State == policy.AnchorFinalized || latest.Reason == policy.ReasonTransactionFailed):
			return new(big.Int).Set(latest.SettledFeeWei)
		}
	}
	return new(big.Int).Set(tx.ReservedFeeWei)
}
