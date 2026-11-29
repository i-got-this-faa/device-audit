//go:build chain_integration

package integration

import (
	"context"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/contracts/policy"
	"github.com/i-got-this-faa/device-audit/packages/audit"
	"github.com/i-got-this-faa/device-audit/packages/audit/audittest"
)

// CHAIN05 #126: the receipt tracker against a disposable Anvil chain with the
// production JSON-RPC client. The trusted and independent sources are two
// clients of the same local node: this proves the RPC parsing and the
// finalized-head rule, not independence between two real providers.
func TestReceiptTrackerFollowsAnvilFromPendingToFinalizedAndReorg(t *testing.T) {
	node, endpoint := startHTTPChain(t, 31337)
	registry := node.deploy(t)
	node.setWriter(t, registry, node.writer, true)
	commitment := fixtureCommitment(t)

	newRPC := func() *audit.EVMChain {
		c, err := audit.NewJSONRPC(endpoint, nil)
		if err != nil {
			t.Fatal(err)
		}
		return audit.NewEVMChain(c, node.id)
	}
	trusted, independent := newRPC(), newRPC()
	signerRPC, err := audit.NewJSONRPC(endpoint, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	code, err := trusted.CodeKeccak256(ctx, registry)
	if err != nil {
		t.Fatal(err)
	}
	deployment, err := audit.DeploymentFromDescriptor(localDescriptor(t, registry, code, node.admin, node.writer))
	if err != nil {
		t.Fatal(err)
	}
	store := audittest.NewMemoryAnchorStore()
	anchorer, err := audit.NewDurableAnchorer(deployment, store, trusted, audit.NewRPCSigner(signerRPC))
	if err != nil {
		t.Fatal(err)
	}
	status, err := anchorer.Submit(ctx, commitment, audit.AnchorActor{Issuer: "https://id.example.test", Subject: "admin:chain"})
	if err != nil {
		t.Fatal(err)
	}
	tracker, err := audit.NewReceiptTracker(deployment, store, trusted, independent, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	latest := func() audit.ReceiptObservation {
		t.Helper()
		if err := tracker.Reconcile(ctx); err != nil {
			t.Fatal(err)
		}
		all := store.Receipts(*status.TransactionReference)
		if len(all) == 0 {
			t.Fatal("no observation")
		}
		return all[len(all)-1]
	}

	// Broadcast but not mined (Anvil is in no-mining mode).
	if o := latest(); o.State != policy.AnchorPending || o.Reason != audit.ReceiptReasonNotIncluded {
		t.Fatalf("unmined: %+v", o)
	}
	snapshot := rpc[string](t, node, "evm_snapshot")
	rpc[any](t, node, "anvil_mine", "0x1")
	if o := latest(); o.State != policy.AnchorPending || o.Reason != audit.ReceiptReasonAboveFinalizedHead || o.BlockNumber == nil {
		t.Fatalf("included above the finalized head: %+v", o)
	}

	// Lost canonical inclusion before finality.
	if !rpc[bool](t, node, "evm_revert", snapshot) {
		t.Fatal("snapshot revert failed")
	}
	rpc[any](t, node, "anvil_mine", "0x1")
	if o := latest(); o.State != policy.AnchorReverted || o.Reason != policy.ReasonReorganized {
		t.Fatalf("after reorg: %+v", o)
	}

	// An operator rebroadcasts the retained signed bytes (the controller does
	// not do this automatically after a reorganization) and it finalizes.
	if _, err := trusted.SendRawTransaction(ctx, store.Transactions()[0].Raw); err != nil {
		t.Fatal(err)
	}
	rpc[any](t, node, "anvil_mine", "0x1")
	included := rpc[*receipt](t, node, "eth_getTransactionReceipt", store.Transactions()[0].Hash)
	if included == nil {
		t.Fatal("the stored transaction was not mined again")
	}
	node.mineThroughFinalized(t, *included)
	o := latest()
	if o.State != policy.AnchorFinalized || o.Reason != "" || o.SettledFeeWei == nil || o.SettledFeeWei.Sign() <= 0 || *o.FinalizedHead < *o.BlockNumber {
		t.Fatalf("finalized: %+v", o)
	}
	if tracked, _ := store.TrackedAnchorTransactions(ctx, deployment.AdapterID); len(tracked) != 0 {
		t.Fatal("finalized transaction still tracked")
	}
}
