package controller

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/contracts/policy"
	"github.com/i-got-this-faa/device-audit/packages/audit"
)

// receiptTestNode is a ReceiptSource test double whose state the test sets.
type receiptTestNode struct {
	mu        sync.Mutex
	down      bool
	receipts  map[string]*audit.ChainReceipt
	inputs    map[string][]byte
	canonical map[uint64]string
	anchors   map[string]string
	finalized uint64
	nonce     uint64
}

func newReceiptTestNode() *receiptTestNode {
	return &receiptTestNode{receipts: map[string]*audit.ChainReceipt{}, inputs: map[string][]byte{}, canonical: map[uint64]string{}, anchors: map[string]string{}}
}

func (n *receiptTestNode) err() error {
	if n.down {
		return errors.New("node unavailable")
	}
	return nil
}
func (n *receiptTestNode) ChainID(context.Context) (uint64, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return 31337, n.err()
}
func (n *receiptTestNode) CodeKeccak256(context.Context, string) (string, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return anchorTestCode, n.err()
}
func (n *receiptTestNode) TransactionReceipt(_ context.Context, hash string) (*audit.ChainReceipt, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if r, ok := n.receipts[hash]; ok {
		c := *r
		return &c, n.err()
	}
	return nil, n.err()
}
func (n *receiptTestNode) TransactionInput(_ context.Context, hash string) ([]byte, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.inputs[hash], n.err()
}
func (n *receiptTestNode) CanonicalBlockHash(_ context.Context, number uint64) (string, bool, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	h, ok := n.canonical[number]
	return h, ok, n.err()
}
func (n *receiptTestNode) FinalizedBlockNumber(context.Context) (uint64, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.finalized, n.err()
}
func (n *receiptTestNode) WriterAuthorizedAt(context.Context, string, string, uint64) (bool, error) {
	return true, n.err()
}
func (n *receiptTestNode) StoredAnchorAt(_ context.Context, _ string, id string, _ *uint64) (uint8, string, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if v, ok := n.anchors[id]; ok {
		return 1, v, n.err()
	}
	return 0, strings.Repeat("0", 64), n.err()
}
func (n *receiptTestNode) LatestNonce(context.Context, string) (uint64, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.nonce, n.err()
}

func (n *receiptTestNode) include(tx audit.AnchorTransaction, id, c string, number, status uint64) {
	n.mu.Lock()
	defer n.mu.Unlock()
	d := anchorTestDeployment()
	hash := fmt.Sprintf("0x%064x", number*100+status+1)
	r := &audit.ChainReceipt{TransactionHash: tx.Hash, Status: status, BlockNumber: number, BlockHash: hash, From: tx.Writer,
		To: d.Domain.RegistryAddress, GasUsed: big.NewInt(70_000), EffectiveGasPrice: big.NewInt(2), Logs: []audit.ChainLog{}}
	if status == 1 {
		r.Logs = []audit.ChainLog{{Address: d.Domain.RegistryAddress, Topics: []string{audit.Keccak256Hex([]byte("Anchored(uint8,bytes32,bytes32)")), "0x" + id},
			Data: fmt.Sprintf("0x%064x%s", 1, c)}}
		n.anchors[id] = c
	}
	n.receipts[tx.Hash], n.canonical[number] = r, hash
	n.inputs[tx.Hash], _ = audit.AnchorCalldata(id, c)
	n.nonce = max(n.nonce, tx.Nonce+1)
}

// CHAIN05 #126 against PostgreSQL: transitions are appended once, survive a
// restart, converge after an outage, and only a finalized observation shows
// as finalized; settled fees replace reservations.
func TestAuditAnchorReceiptsConvergeAcrossDelayOutageRevertAndRestart(t *testing.T) {
	b := newAnchorTestBed(t)
	ctx := context.Background()
	a, store := b.anchorer(t)
	first, err := a.Submit(ctx, b.first.Commitment, anchorActor)
	if err != nil {
		t.Fatal(err)
	}
	second, err := a.Submit(ctx, b.second.Commitment, anchorActor)
	if err != nil {
		t.Fatal(err)
	}
	trusted, independent := newReceiptTestNode(), newReceiptTestNode()
	tracker := func(s *AuditAnchorStore) *audit.ReceiptTracker {
		t.Helper()
		tr, err := audit.NewReceiptTracker(anchorTestDeployment(), s, trusted, independent, b.clock.Now)
		if err != nil {
			t.Fatal(err)
		}
		return tr
	}
	reconcile := func(tr *audit.ReceiptTracker) {
		t.Helper()
		b.clock.Advance(time.Minute)
		if err := tr.Reconcile(ctx); err != nil {
			t.Fatal(err)
		}
	}
	view := func(manifest string) AuditAnchorRecordV1 {
		t.Helper()
		r, err := store.AuditAnchorRecord(ctx, manifest, policy.LocalAdapterID, policy.EvidenceLocalTest)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	history := func(r AuditAnchorRecordV1) string {
		var out []string
		for _, o := range r.Receipts {
			reason := ""
			if o.Reason != nil {
				reason = *o.Reason
			}
			out = append(out, o.State+"/"+reason)
		}
		return strings.Join(out, " ")
	}
	var txFirst, txSecond audit.AnchorTransaction
	tracked, err := store.TrackedAnchorTransactions(ctx, policy.LocalAdapterID)
	if err != nil || len(tracked) != 2 {
		t.Fatalf("tracked %+v err=%v", tracked, err)
	}
	for _, tt := range tracked {
		if tt.Transaction.TransactionReference == *first.TransactionReference {
			txFirst = tt.Transaction
		} else {
			txSecond = tt.Transaction
		}
	}

	tr := tracker(store)
	reconcile(tr)
	reconcile(tr)
	if got := view("manifest:anchor:1"); got.AnchorState != policy.AnchorPending || history(got) != "pending/not_included" || got.FinalityVerifiedAt != nil {
		t.Fatalf("not included: %s %s", got.AnchorState, history(got))
	}

	// Delayed confirmation: included above the finalized head; the second fails.
	trusted.include(txFirst, first.CommitmentID, first.ChainCommitmentSHA256, 40, 1)
	trusted.include(txSecond, second.CommitmentID, second.ChainCommitmentSHA256, 41, 0)
	trusted.finalized = 39
	reconcile(tr)
	if got := view("manifest:anchor:1"); got.AnchorState != policy.AnchorPending {
		t.Fatalf("above finalized head reported %s", got.AnchorState)
	}
	if got := view("manifest:anchor:2"); got.AnchorState != policy.AnchorReverted || history(got) != "pending/not_included reverted/transaction_failed" {
		t.Fatalf("failed execution: %s %s", got.AnchorState, history(got))
	}

	// Outage, then a restarted controller with a new store and tracker.
	trusted.down = true
	reconcile(tr)
	if got := view("manifest:anchor:1"); got.AnchorState != policy.AnchorUnverified {
		t.Fatalf("outage reported %s", got.AnchorState)
	}
	trusted.down = false
	trusted.finalized = 45
	_, restartedStore := b.anchorer(t)
	restarted := tracker(restartedStore)
	reconcile(restarted)
	if got := view("manifest:anchor:1"); got.AnchorState != policy.AnchorPending {
		t.Fatalf("independent node without the block reported %s", got.AnchorState)
	}
	independent.include(txFirst, first.CommitmentID, first.ChainCommitmentSHA256, 40, 1)
	independent.finalized = 45
	reconcile(restarted)
	reconcile(restarted)
	got := view("manifest:anchor:1")
	if got.AnchorState != policy.AnchorFinalized || got.FinalityVerifiedAt == nil ||
		history(got) != "pending/not_included pending/above_finalized_head unverified/chain_unavailable pending/independent_source_unavailable finalized/" {
		t.Fatalf("finalized: %s %s", got.AnchorState, history(got))
	}
	if tracked, _ := restartedStore.TrackedAnchorTransactions(ctx, policy.LocalAdapterID); len(tracked) != 0 {
		t.Fatalf("terminal transactions still tracked: %d", len(tracked))
	}

	// Both settled at 70,000 gas * 2 wei instead of their worst-case reservation.
	var charged *big.Int
	if err := store.WithAdapterLock(ctx, policy.LocalAdapterID, func(l audit.AnchorLedger) error {
		var err error
		charged, err = l.ReservedFeesSince(policy.LocalAdapterID, b.clock.Now().Add(-24*time.Hour))
		return err
	}); err != nil || charged.Int64() != 2*140_000 {
		t.Fatalf("charged %v err=%v (reserved %v each)", charged, err, txFirst.ReservedFeeWei)
	}

	// Observations are immutable, and the schema refuses finality without a block.
	if _, err := b.repo.db.Exec(`DELETE FROM audit_anchor_receipts`); err == nil {
		t.Fatal("receipt observations were deletable")
	}
	if _, err := b.repo.db.Exec(`INSERT INTO audit_anchor_receipts (deployment_id, transaction_reference, state, observed_at) VALUES ($1,$2,'finalized',now())`,
		b.repo.deploymentID, txFirst.TransactionReference); err == nil {
		t.Fatal("finalized receipt without an inclusion block accepted")
	}
	if _, err := b.repo.db.Exec(`INSERT INTO audit_anchor_receipts (deployment_id, transaction_reference, state, reason, observed_at) VALUES ($1,$2,'reverted','chain_unavailable',now())`,
		b.repo.deploymentID, txFirst.TransactionReference); err == nil {
		t.Fatal("reverted receipt with a non-revert reason accepted")
	}
}
