// Package audittest holds test doubles for the audit anchoring boundary.
// Nothing here is a production store.
package audittest

import (
	"context"
	"errors"
	"math/big"
	"sync"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/audit"
)

// MemoryAnchorStore is a test double with the same contract as the
// PostgreSQL store: one request per adapter and commitment ID, an exclusive
// adapter lock and append-only attempts. It is not a production store.
type MemoryAnchorStore struct {
	mu       sync.Mutex
	lock     sync.Mutex
	requests map[string]audit.AnchorRequest // adapter/commitment ID
	txs      []audit.AnchorTransaction
	attempts []audit.AnchorAttempt
}

// NewMemoryAnchorStore returns an empty test store.
func NewMemoryAnchorStore() *MemoryAnchorStore {
	return &MemoryAnchorStore{requests: map[string]audit.AnchorRequest{}}
}

func (s *MemoryAnchorStore) EnsureAnchorRequest(_ context.Context, r audit.AnchorRequest) (audit.AnchorRequest, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := r.AdapterID + "/" + r.Commitment.CommitmentID
	if existing, ok := s.requests[key]; ok {
		if existing.Commitment != r.Commitment || existing.ChainCommitmentSHA256 != r.ChainCommitmentSHA256 {
			return audit.AnchorRequest{}, false, audit.ErrAnchorConflict
		}
		return existing, false, nil
	}
	s.requests[key] = r
	return r, true, nil
}

type memoryLedger struct {
	s       *MemoryAnchorStore
	pending []audit.AnchorTransaction
}

func (l *memoryLedger) all() []audit.AnchorTransaction {
	return append(append([]audit.AnchorTransaction{}, l.s.txs...), l.pending...)
}

func (l *memoryLedger) RequestTransactions(id string) ([]audit.AnchorTransaction, error) {
	var out []audit.AnchorTransaction
	for _, tx := range l.all() {
		if tx.RequestID == id {
			out = append(out, tx)
		}
	}
	return out, nil
}

func (l *memoryLedger) NextNonce(writer string) (uint64, bool, error) {
	var next uint64
	found := false
	for _, tx := range l.all() {
		if tx.Writer == writer && (!found || tx.Nonce+1 > next) {
			next, found = tx.Nonce+1, true
		}
	}
	return next, found, nil
}

func (l *memoryLedger) ReservedFeesSince(adapter string, since time.Time) (*big.Int, error) {
	total := new(big.Int)
	for _, tx := range l.all() {
		if tx.AdapterID == adapter && !tx.CreatedAt.Before(since) {
			total.Add(total, tx.ReservedFeeWei)
		}
	}
	return total, nil
}

func (l *memoryLedger) InsertAnchorTransaction(tx audit.AnchorTransaction) error {
	for _, existing := range l.all() {
		if existing.RequestID == tx.RequestID || existing.Nonce == tx.Nonce && existing.Writer == tx.Writer {
			return errors.New("duplicate transaction")
		}
	}
	l.pending = append(l.pending, tx)
	return nil
}

func (s *MemoryAnchorStore) WithAdapterLock(_ context.Context, _ string, fn func(audit.AnchorLedger) error) error {
	s.lock.Lock()
	defer s.lock.Unlock()
	s.mu.Lock()
	ledger := &memoryLedger{s: s}
	s.mu.Unlock()
	if err := fn(ledger); err != nil {
		return err
	}
	s.mu.Lock()
	s.txs = append(s.txs, ledger.pending...)
	s.mu.Unlock()
	return nil
}

func (s *MemoryAnchorStore) RecordAnchorAttempt(_ context.Context, a audit.AnchorAttempt) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.attempts = append(s.attempts, a)
	return nil
}

func (s *MemoryAnchorStore) UnbroadcastAnchorTransactions(_ context.Context, adapter string) ([]audit.AnchorTransaction, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []audit.AnchorTransaction
	for _, tx := range s.txs {
		accepted := false
		for _, a := range s.attempts {
			if a.TransactionReference != nil && *a.TransactionReference == tx.TransactionReference && a.Outcome == audit.AnchorOutcomeBroadcast {
				accepted = true
			}
		}
		if tx.AdapterID == adapter && !accepted {
			out = append(out, tx)
		}
	}
	return out, nil
}

func (s *MemoryAnchorStore) AnchorRequestsWithoutTransaction(_ context.Context, adapter string) ([]audit.AnchorRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []audit.AnchorRequest
	for _, r := range s.requests {
		if r.AdapterID != adapter {
			continue
		}
		has := false
		for _, tx := range s.txs {
			has = has || tx.RequestID == r.RequestID
		}
		var last *audit.AnchorAttempt
		for i := range s.attempts {
			if s.attempts[i].RequestID == r.RequestID {
				last = &s.attempts[i]
			}
		}
		if !has && (last == nil || last.Outcome.Retryable()) {
			out = append(out, r)
		}
	}
	return out, nil
}

// Outcomes lists the recorded attempt outcomes of one request, in order.
func (s *MemoryAnchorStore) Outcomes(requestID string) []audit.AnchorOutcome {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []audit.AnchorOutcome
	for _, a := range s.attempts {
		if a.RequestID == requestID {
			out = append(out, a.Outcome)
		}
	}
	return out
}

// Transactions returns a copy of the committed transactions.
func (s *MemoryAnchorStore) Transactions() []audit.AnchorTransaction {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]audit.AnchorTransaction{}, s.txs...)
}

var _ audit.AnchorStore = (*MemoryAnchorStore)(nil)
