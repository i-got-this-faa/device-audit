package audit_test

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
	. "github.com/i-got-this-faa/device-audit/packages/audit"
	"github.com/i-got-this-faa/device-audit/packages/audit/audittest"
)

// fakeNode is a ReceiptSource whose chain state the test sets directly.
type fakeNode struct {
	mu         sync.Mutex
	down       bool
	chainID    uint64
	code       string
	receipts   map[string]*ChainReceipt
	inputs     map[string][]byte
	canonical  map[uint64]string
	finalized  uint64
	authorized bool
	anchors    map[string]string
	nonce      uint64
}

func newFakeNode() *fakeNode {
	return &fakeNode{chainID: 31337, code: testCode, receipts: map[string]*ChainReceipt{}, inputs: map[string][]byte{},
		canonical: map[uint64]string{}, authorized: true, anchors: map[string]string{}}
}

var errDown = errors.New("node unavailable")

func (n *fakeNode) check() error {
	if n.down {
		return errDown
	}
	return nil
}

func (n *fakeNode) ChainID(context.Context) (uint64, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.chainID, n.check()
}
func (n *fakeNode) CodeKeccak256(context.Context, string) (string, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.code, n.check()
}
func (n *fakeNode) TransactionReceipt(_ context.Context, hash string) (*ChainReceipt, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if err := n.check(); err != nil {
		return nil, err
	}
	if r, ok := n.receipts[hash]; ok {
		copy := *r
		return &copy, nil
	}
	return nil, nil
}
func (n *fakeNode) TransactionInput(_ context.Context, hash string) ([]byte, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.inputs[hash], n.check()
}
func (n *fakeNode) CanonicalBlockHash(_ context.Context, number uint64) (string, bool, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	hash, ok := n.canonical[number]
	return hash, ok, n.check()
}
func (n *fakeNode) FinalizedBlockNumber(context.Context) (uint64, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.finalized, n.check()
}
func (n *fakeNode) WriterAuthorizedAt(context.Context, string, string, uint64) (bool, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.authorized, n.check()
}
func (n *fakeNode) StoredAnchorAt(_ context.Context, _ string, id string, _ *uint64) (uint8, string, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if v, ok := n.anchors[id]; ok {
		return 1, v, n.check()
	}
	return 0, strings.Repeat("0", 64), n.check()
}
func (n *fakeNode) LatestNonce(context.Context, string) (uint64, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.nonce, n.check()
}

// include mines tx into block number with a successful anchor receipt.
func (n *fakeNode) include(tx AnchorTransaction, id, c string, number uint64, status uint64) {
	n.mu.Lock()
	defer n.mu.Unlock()
	hash := fmt.Sprintf("0x%064x", number*1000+uint64(len(n.receipts))+1)
	d := testDeployment()
	r := &ChainReceipt{TransactionHash: tx.Hash, Status: status, BlockNumber: number, BlockHash: hash, From: tx.Writer,
		To: d.Domain.RegistryAddress, GasUsed: big.NewInt(70_000), EffectiveGasPrice: big.NewInt(3), L1Fee: big.NewInt(11), Logs: []ChainLog{}}
	if status == 1 {
		r.Logs = []ChainLog{{Address: d.Domain.RegistryAddress, Topics: []string{Keccak256Hex([]byte("Anchored(uint8,bytes32,bytes32)")), "0x" + id},
			Data: fmt.Sprintf("0x%064x%s", 1, c)}}
		n.anchors[id] = c
	}
	n.receipts[tx.Hash] = r
	n.inputs[tx.Hash], _ = AnchorCalldata(id, c)
	n.canonical[number] = hash
	if n.nonce <= tx.Nonce {
		n.nonce = tx.Nonce + 1
	}
}

// reorg drops every receipt and anchor at or above number.
func (n *fakeNode) reorg(number uint64) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for hash, r := range n.receipts {
		if r.BlockNumber >= number {
			delete(n.receipts, hash)
		}
	}
	for k := range n.canonical {
		if k >= number {
			n.canonical[k] = fmt.Sprintf("0x%064x", k*7777)
		}
	}
	n.anchors = map[string]string{}
}

// mirror copies chain state into another node, as an independent node that agrees.
func (n *fakeNode) mirror(to *fakeNode) {
	n.mu.Lock()
	defer n.mu.Unlock()
	to.mu.Lock()
	defer to.mu.Unlock()
	to.receipts, to.canonical, to.finalized = map[string]*ChainReceipt{}, map[uint64]string{}, n.finalized
	for k, v := range n.receipts {
		to.receipts[k] = v
	}
	for k, v := range n.canonical {
		to.canonical[k] = v
	}
}

type receiptBed struct {
	*anchorBed
	trusted, independent *fakeNode
	tracker              *ReceiptTracker
	tx                   AnchorTransaction
	id, c                string
}

func newReceiptBed(t *testing.T) *receiptBed {
	t.Helper()
	b := &receiptBed{anchorBed: newAnchorBed(), trusted: newFakeNode(), independent: newFakeNode()}
	status, err := b.anchorer(t).Submit(context.Background(), testCommitment(0x30), testActor)
	if err != nil {
		t.Fatal(err)
	}
	b.tx = b.store.Transactions()[0]
	b.id, b.c = status.CommitmentID, status.ChainCommitmentSHA256
	b.tracker = b.newTracker(t, b.independent)
	return b
}

func (b *receiptBed) newTracker(t *testing.T, independent ReceiptSource) *ReceiptTracker {
	t.Helper()
	tracker, err := NewReceiptTracker(testDeployment(), b.store, b.trusted, independent, func() time.Time { return b.now })
	if err != nil {
		t.Fatal(err)
	}
	return tracker
}

// step reconciles once and returns the newest observation.
func (b *receiptBed) step(t *testing.T, tracker *ReceiptTracker) ReceiptObservation {
	t.Helper()
	b.now = b.now.Add(time.Minute)
	if err := tracker.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	all := b.store.Receipts(b.tx.TransactionReference)
	if len(all) == 0 {
		t.Fatal("no observation appended")
	}
	return all[len(all)-1]
}

func want(t *testing.T, o ReceiptObservation, state, reason string) {
	t.Helper()
	if o.State != state || o.Reason != reason {
		t.Fatalf("observation (%s, %s), want (%s, %s)", o.State, o.Reason, state, reason)
	}
}

func (b *receiptBed) states() string {
	var out []string
	for _, o := range b.store.Receipts(b.tx.TransactionReference) {
		out = append(out, o.State+"/"+o.Reason)
	}
	return strings.Join(out, " ")
}

// Delayed confirmation: pending until included, still pending above the
// finalized head, finalized only once both nodes finalized the block; a
// restarted tracker then stops tracking it.
func TestReceiptTrackerDelayedConfirmationReachesFinality(t *testing.T) {
	b := newReceiptBed(t)
	want(t, b.step(t, b.tracker), policy.AnchorPending, ReceiptReasonNotIncluded)
	b.step(t, b.tracker) // unchanged: nothing appended
	if n := len(b.store.Receipts(b.tx.TransactionReference)); n != 1 {
		t.Fatalf("an unchanged state was appended again: %d rows", n)
	}

	b.trusted.include(b.tx, b.id, b.c, 40, 1)
	b.trusted.finalized = 39
	b.trusted.mirror(b.independent)
	want(t, b.step(t, b.tracker), policy.AnchorPending, ReceiptReasonAboveFinalizedHead)

	// The trusted node finalized it, the independent one has not yet.
	b.trusted.finalized = 44
	want(t, b.step(t, b.tracker), policy.AnchorPending, ReceiptReasonAboveFinalizedHead)
	b.independent.finalized = 44
	final := b.step(t, b.tracker)
	want(t, final, policy.AnchorFinalized, "")
	if *final.BlockNumber != 40 || *final.FinalizedHead != 44 || final.SettledFeeWei.Int64() != 70_000*3+11 {
		t.Fatalf("finalized observation %+v", final)
	}

	restarted := b.newTracker(t, b.independent)
	if tracked, _ := b.store.TrackedAnchorTransactions(context.Background(), testDeployment().AdapterID); len(tracked) != 0 {
		t.Fatalf("finalized transaction still tracked: %+v", tracked)
	}
	b.step(t, restarted)
	if got := b.states(); got != "pending/not_included pending/above_finalized_head finalized/" {
		t.Fatalf("history %s", got)
	}
}

// Without an independent node nothing is ever finalized.
func TestReceiptTrackerNeverFinalizesWithoutIndependentNode(t *testing.T) {
	b := newReceiptBed(t)
	tracker := b.newTracker(t, nil)
	b.trusted.include(b.tx, b.id, b.c, 40, 1)
	b.trusted.finalized = 100
	want(t, b.step(t, tracker), policy.AnchorPending, ReceiptReasonIndependentUnavailable)

	// An independent node that is down leaves it pending; one that disagrees makes it unverified.
	b.independent.down = true
	want(t, b.step(t, b.tracker), policy.AnchorPending, ReceiptReasonIndependentUnavailable)
	b.independent.down = false
	b.trusted.mirror(b.independent)
	b.independent.canonical[40] = fmt.Sprintf("0x%064x", 99)
	want(t, b.step(t, b.tracker), policy.AnchorUnverified, ReceiptReasonSourceDisagreement)
	b.trusted.mirror(b.independent)
	want(t, b.step(t, b.tracker), policy.AnchorFinalized, "")
}

// Chain outage: unverified once, never a revert, then convergence.
func TestReceiptTrackerChainOutageIsNotARevert(t *testing.T) {
	b := newReceiptBed(t)
	b.trusted.include(b.tx, b.id, b.c, 40, 1)
	b.trusted.down = true
	want(t, b.step(t, b.tracker), policy.AnchorUnverified, ReceiptReasonChainUnavailable)
	b.step(t, b.tracker)
	b.trusted.down = false
	b.trusted.finalized = 50
	b.trusted.mirror(b.independent)
	want(t, b.step(t, b.tracker), policy.AnchorFinalized, "")
	if got := b.states(); got != "unverified/chain_unavailable finalized/" {
		t.Fatalf("history %s", got)
	}
	// Wrong code at the registry stops finality claims.
	b2 := newReceiptBed(t)
	b2.trusted.include(b2.tx, b2.id, b2.c, 40, 1)
	b2.trusted.finalized = 50
	b2.trusted.mirror(b2.independent)
	b2.trusted.code = "0x" + strings.Repeat("cd", 32)
	want(t, b2.step(t, b2.tracker), policy.AnchorUnverified, ReceiptReasonDeploymentUnverified)
}

// A mined failed transaction is reverted with its fee settled, and stops.
func TestReceiptTrackerFailedExecutionIsReverted(t *testing.T) {
	b := newReceiptBed(t)
	b.trusted.include(b.tx, b.id, b.c, 40, 0)
	b.trusted.finalized = 50
	o := b.step(t, b.tracker)
	want(t, o, policy.AnchorReverted, policy.ReasonTransactionFailed)
	if o.SettledFeeWei.Int64() != 70_000*3+11 || !o.Terminal() {
		t.Fatalf("failed observation %+v", o)
	}
	if tracked, _ := b.store.TrackedAnchorTransactions(context.Background(), testDeployment().AdapterID); len(tracked) != 0 {
		t.Fatal("a failed transaction is still tracked")
	}
}

// Lost canonical inclusion: reverted/reorganized, then pending again on
// re-inclusion; a consumed nonce with the commitment absent is commitment_absent.
func TestReceiptTrackerReorganizationAndAbsentCommitment(t *testing.T) {
	b := newReceiptBed(t)
	b.trusted.include(b.tx, b.id, b.c, 40, 1)
	b.trusted.finalized = 39
	b.trusted.mirror(b.independent)
	want(t, b.step(t, b.tracker), policy.AnchorPending, ReceiptReasonAboveFinalizedHead)

	b.trusted.reorg(40)
	b.trusted.nonce = b.tx.Nonce // back in the mempool
	want(t, b.step(t, b.tracker), policy.AnchorReverted, policy.ReasonReorganized)
	b.step(t, b.tracker)

	// Re-included in another block, then finalized there.
	b.trusted.include(b.tx, b.id, b.c, 41, 1)
	b.trusted.finalized = 45
	b.trusted.mirror(b.independent)
	want(t, b.step(t, b.tracker), policy.AnchorFinalized, "")
	if got := b.states(); got != "pending/above_finalized_head reverted/reorganized finalized/" {
		t.Fatalf("history %s", got)
	}

	// Another transaction took the nonce and the commitment is absent.
	c := newReceiptBed(t)
	c.trusted.include(c.tx, c.id, c.c, 40, 1)
	c.trusted.finalized = 39
	want(t, c.step(t, c.tracker), policy.AnchorPending, ReceiptReasonAboveFinalizedHead)
	c.trusted.reorg(40)
	c.trusted.nonce = c.tx.Nonce + 1
	o := c.step(t, c.tracker)
	want(t, o, policy.AnchorReverted, policy.ReasonCommitmentAbsent)
	if !o.Terminal() || ChargedFee(c.tx, &o).Sign() != 0 {
		t.Fatalf("absent commitment %+v", o)
	}
}

// Anything that is not exactly the intended call is unverified, never final.
func TestReceiptTrackerRejectsUnintendedReceipts(t *testing.T) {
	cases := map[string]func(*receiptBed){
		"other recipient": func(b *receiptBed) { b.trusted.receipts[b.tx.Hash].To = "0x" + strings.Repeat("cc", 20) },
		"other sender":    func(b *receiptBed) { b.trusted.receipts[b.tx.Hash].From = "0x" + strings.Repeat("cc", 20) },
		"no event":        func(b *receiptBed) { b.trusted.receipts[b.tx.Hash].Logs = nil },
		"other digest event": func(b *receiptBed) {
			b.trusted.receipts[b.tx.Hash].Logs[0].Data = fmt.Sprintf("0x%064x%s", 1, strings.Repeat("9", 64))
		},
		"other input":    func(b *receiptBed) { b.trusted.inputs[b.tx.Hash] = []byte{1, 2, 3} },
		"writer revoked": func(b *receiptBed) { b.trusted.authorized = false },
		"state differs":  func(b *receiptBed) { b.trusted.anchors[b.id] = strings.Repeat("9", 64) },
	}
	for name, mutate := range cases {
		b := newReceiptBed(t)
		b.trusted.include(b.tx, b.id, b.c, 40, 1)
		b.trusted.finalized = 50
		b.trusted.mirror(b.independent)
		mutate(b)
		o := b.step(t, b.tracker)
		if o.State != policy.AnchorUnverified || o.Reason != ReceiptReasonReceiptMismatch {
			t.Fatalf("%s: (%s, %s)", name, o.State, o.Reason)
		}
	}
	// A receipt in a block that is not canonical stays pending.
	b := newReceiptBed(t)
	b.trusted.include(b.tx, b.id, b.c, 40, 1)
	b.trusted.canonical[40] = fmt.Sprintf("0x%064x", 5)
	want(t, b.step(t, b.tracker), policy.AnchorPending, ReceiptReasonInclusionNotCanonical)
}

// Settled and absent transactions release their worst-case reservation.
func TestReceiptReconciliationReleasesFeeReservations(t *testing.T) {
	b := newReceiptBed(t)
	ctx := context.Background()
	reserved := func() int64 {
		var total *big.Int
		err := b.store.WithAdapterLock(ctx, testDeployment().AdapterID, func(l AnchorLedger) error {
			var err error
			total, err = l.ReservedFeesSince(testDeployment().AdapterID, b.now.Add(-24*time.Hour))
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return total.Int64()
	}
	if got := reserved(); got != b.tx.ReservedFeeWei.Int64() {
		t.Fatalf("pending reservation %d", got)
	}
	b.trusted.include(b.tx, b.id, b.c, 40, 1)
	b.trusted.finalized = 50
	b.trusted.mirror(b.independent)
	b.step(t, b.tracker)
	if got := reserved(); got != 70_000*3+11 {
		t.Fatalf("settled charge %d", got)
	}
}

func TestReceiptObservationValidate(t *testing.T) {
	n, h := uint64(5), "0x"+strings.Repeat("ab", 32)
	head := uint64(4)
	base := ReceiptObservation{TransactionReference: "evm-tx:" + strings.Repeat("0", 32), ObservedAt: time.Now()}
	bad := []ReceiptObservation{
		func() ReceiptObservation { o := base; o.State = policy.AnchorFinalized; return o }(),
		func() ReceiptObservation {
			o := base
			o.State, o.BlockNumber, o.BlockHash, o.FinalizedHead = policy.AnchorFinalized, &n, &h, &head
			return o
		}(),
		func() ReceiptObservation { o := base; o.State, o.Reason = policy.AnchorReverted, "x"; return o }(),
		func() ReceiptObservation { o := base; o.State = policy.AnchorPending; return o }(),
		func() ReceiptObservation {
			o := base
			o.State, o.Reason, o.SettledFeeWei = policy.AnchorPending, ReceiptReasonNotIncluded, big.NewInt(1)
			return o
		}(),
	}
	for i, o := range bad {
		if o.Validate() == nil {
			t.Fatalf("case %d accepted: %+v", i, o)
		}
	}
	_ = audittest.NewMemoryAnchorStore
}
