package controller

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/contracts/policy"
	"github.com/i-got-this-faa/device-audit/internal/controller/auth"
	"github.com/i-got-this-faa/device-audit/packages/audit"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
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

// CHAIN06 #127 against PostgreSQL: the verdict is recomputed from the stored
// manifest, evidence and signed transaction plus the chain, never from the
// stored anchor_state or receipt rows.
func TestAuditReceiptVerificationRecomputesFromStoredEvidenceAndChain(t *testing.T) {
	b := newAnchorTestBed(t)
	ctx := context.Background()
	a, store := b.anchorer(t)
	first, err := a.Submit(ctx, b.first.Commitment, anchorActor)
	if err != nil {
		t.Fatal(err)
	}
	auditKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x5a}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	trusted, independent := newReceiptTestNode(), newReceiptTestNode()
	tracker, err := audit.NewReceiptTracker(anchorTestDeployment(), store, trusted, independent, b.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	verify := func(manifest string, tr *audit.ReceiptTracker) contracts.AuditReceiptVerificationV1 {
		t.Helper()
		report, err := store.VerifyAuditReceipt(ctx, manifest, auditKey, tr)
		if err != nil {
			t.Fatal(err)
		}
		if report.Scope != contracts.AuditVerificationScopeV1 || report.Truthfulness != contracts.AuditTruthfulnessV1 {
			t.Fatalf("claimed more than integrity: %+v", report)
		}
		return report
	}
	want := func(r contracts.AuditReceiptVerificationV1, verdict contracts.AuditReceiptVerdictV1, reason string) {
		t.Helper()
		if r.Verdict != verdict || r.Reason != reason {
			t.Fatalf("verdict (%s, %s), want (%s, %s): %+v", r.Verdict, r.Reason, verdict, reason, r)
		}
	}
	var tx audit.AnchorTransaction
	tracked, err := store.TrackedAnchorTransactions(ctx, policy.LocalAdapterID)
	if err != nil || len(tracked) != 1 {
		t.Fatalf("tracked %+v err=%v", tracked, err)
	}
	tx = tracked[0].Transaction

	// Not yet on chain.
	want(verify("manifest:anchor:1", tracker), contracts.AuditReceiptPending, audit.ReceiptReasonNotIncluded)
	// A manifest that was never anchored.
	want(verify("manifest:anchor:2", tracker), contracts.AuditReceiptUnverified, audit.VerifyReasonNoAnchorRequest)
	if _, err := store.VerifyAuditReceipt(ctx, "manifest:absent", auditKey, tracker); !errors.Is(err, contracts.AuditManifestRejectionNotFound) {
		t.Fatalf("unknown manifest: %v", err)
	}

	// Finalized on both nodes, but only the chain makes it verified: the stored rows say nothing yet.
	trusted.include(tx, first.CommitmentID, first.ChainCommitmentSHA256, 40, 1)
	trusted.finalized = 50
	independent.include(tx, first.CommitmentID, first.ChainCommitmentSHA256, 40, 1)
	independent.finalized = 50
	if n := b.count(t, "audit_anchor_receipts"); n != 0 {
		t.Fatalf("%d stored observations before verification", n)
	}
	got := verify("manifest:anchor:1", tracker)
	want(got, contracts.AuditReceiptVerified, "")
	if got.FinalityVerifiedAt == nil || !got.FinalityVerifiedAt.Equal(b.clock.Now().UTC()) || got.AnchorState != policy.AnchorFinalized ||
		got.TransactionReference == nil || *got.TransactionReference != tx.TransactionReference {
		t.Fatalf("verified report %+v", got)
	}
	if n := b.count(t, "audit_anchor_receipts"); n != 0 {
		t.Fatalf("verification wrote %d observations", n)
	}

	// Another registry deployment is a different chain domain.
	other := anchorTestDeployment()
	other.Domain.RegistryAddress = "0x" + strings.Repeat("dd", 20)
	otherTracker, err := audit.NewReceiptTracker(other, store, trusted, independent, b.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	want(verify("manifest:anchor:1", otherTracker), contracts.AuditReceiptWrongChain, audit.VerifyReasonRequestDomain)

	// A stored success flag does not rescue a chain that holds another commitment.
	trusted.anchors[first.CommitmentID] = strings.Repeat("9", 64)
	trusted.receipts[tx.Hash].Logs[0].Data = fmt.Sprintf("0x%064x%s", 1, strings.Repeat("9", 64))
	want(verify("manifest:anchor:1", tracker), contracts.AuditReceiptWrongDigest, audit.VerifyReasonChainDigest)
	trusted.anchors[first.CommitmentID] = first.ChainCommitmentSHA256
	trusted.receipts[tx.Hash].Logs[0].Data = fmt.Sprintf("0x%064x%s", 1, first.ChainCommitmentSHA256)
	want(verify("manifest:anchor:1", tracker), contracts.AuditReceiptVerified, "")

	// The stored chain commitment edited in the database is caught by recomputing it.
	if _, err := b.repo.db.Exec(`ALTER TABLE audit_anchor_requests DISABLE TRIGGER USER`); err != nil {
		t.Fatal(err)
	}
	if _, err := b.repo.db.Exec(`UPDATE audit_anchor_requests SET chain_commitment_sha256=decode($1,'hex')`, strings.Repeat("ee", 32)); err != nil {
		t.Fatal(err)
	}
	want(verify("manifest:anchor:1", tracker), contracts.AuditReceiptWrongDigest, audit.VerifyReasonRecordedDigest)
	if _, err := b.repo.db.Exec(`UPDATE audit_anchor_requests SET chain_commitment_sha256=decode($1,'hex')`, first.ChainCommitmentSHA256); err != nil {
		t.Fatal(err)
	}
	if _, err := b.repo.db.Exec(`ALTER TABLE audit_anchor_requests ENABLE TRIGGER USER`); err != nil {
		t.Fatal(err)
	}

	// A failed execution is reverted, whatever was stored before.
	trusted.receipts[tx.Hash].Status = 0
	want(verify("manifest:anchor:1", tracker), contracts.AuditReceiptReverted, policy.ReasonTransactionFailed)
	trusted.receipts[tx.Hash].Status = 1

	// Retention ended: the evidence can no longer be recomputed, so nothing is verified.
	b.clock.Advance(100 * 24 * time.Hour)
	want(verify("manifest:anchor:1", tracker), contracts.AuditReceiptEvidenceExpired, audit.VerifyReasonEvidenceNotVerified)
}

// The verification route is administrator-only, read-only and unavailable
// until the receipt tracker and audit key are configured.
func TestAuditReceiptVerificationRouteRequiresAdminAndConfiguration(t *testing.T) {
	b := newAnchorTestBed(t)
	a, store := b.anchorer(t)
	service, err := NewAuditAnchorService(b.repo, store, a, b.admin)
	if err != nil {
		t.Fatal(err)
	}
	handler := NewAPI(Config{MaxDevices: 1, Auth: b.admin, AuditAnchors: service}).Handler()
	admin, _ := b.addSession(t, "admin:verify-route", auth.RoleAdmin, 0)
	viewer, _ := b.addSession(t, "viewer:verify-route", auth.RoleViewer, 0)
	call := func(path, cookie string, want int) []byte {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, path, nil)
		if cookie != "" {
			r.AddCookie(&http.Cookie{Name: "__Host-device-audit-session", Value: cookie})
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("GET %s: %d want %d: %s", path, w.Code, want, w.Body.String())
		}
		return w.Body.Bytes()
	}
	const path = "/console/api/audit-manifests/manifest:anchor:1/anchor/verification"
	call(path, "", http.StatusUnauthorized)
	call(path, viewer, http.StatusForbidden)
	call(path, admin, http.StatusServiceUnavailable) // no tracker or audit key yet

	tracker, err := audit.NewReceiptTracker(anchorTestDeployment(), store, newReceiptTestNode(), nil, b.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	service.UseReceiptTracker(tracker)
	service.UseAuditKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x5a}, ed25519.SeedSize)).Public().(ed25519.PublicKey))
	call(path+"?x=1", admin, http.StatusBadRequest)
	call("/console/api/audit-manifests/manifest:absent/anchor/verification", admin, http.StatusNotFound)
	var report contracts.AuditReceiptVerificationV1
	if err := json.Unmarshal(call(path, admin, http.StatusOK), &report); err != nil || report.Verdict != contracts.AuditReceiptUnverified ||
		report.Reason != audit.VerifyReasonNoAnchorRequest || report.Truthfulness != contracts.AuditTruthfulnessV1 {
		t.Fatalf("report %+v err=%v", report, err)
	}
}
