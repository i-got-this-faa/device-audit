//go:build chain_integration

package integration

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/contracts/policy"
	"github.com/i-got-this-faa/device-audit/packages/audit"
	"github.com/i-got-this-faa/device-audit/packages/audit/audittest"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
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

// CHAIN06 #127: receipt verification against a real, signed manifest anchored
// on a disposable Anvil chain. Every verdict is recomputed from the manifest,
// its evidence and the node; no stored flag is consulted.
func TestReceiptVerificationRecomputesCommitmentAgainstAnvil(t *testing.T) {
	node, endpoint := startHTTPChain(t, 31337)
	registry := node.deploy(t)
	node.setWriter(t, registry, node.writer, true)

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

	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	created := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	probability, horizon := 0.4, uint32(168)
	content, err := json.Marshal(contracts.PredictionV2{SchemaVersion: contracts.PredictionV2Version, DeviceID: "device:one",
		Model:       &contracts.ModelReferenceV2{Version: "model.v1", SHA256: strings.Repeat("a", 64)},
		Evidence:    &contracts.EvidenceV2{Digest: strings.Repeat("b", 64), TelemetrySchemaVersion: contracts.TelemetryV2Version},
		GeneratedAt: created.Add(-time.Hour), ExpiresAt: created.Add(24 * time.Hour),
		Health:    contracts.HealthV2{Status: "healthy", Probability: &probability, ProbabilityUnit: "probability", HorizonHours: &horizon},
		Forecasts: []contracts.FaultForecastV2{}})
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(content)
	build := func(id, commitmentID string) (contracts.AuditManifestV1, contracts.AuditCommitmentV1) {
		m, c, err := audit.BuildManifest(audit.ManifestSpec{DeploymentID: "deployment:audit", ManifestID: id, CommitmentID: commitmentID,
			BlindingNonce: strings.Repeat("b2", 32), PolicyVersion: contracts.AuditManifestPolicyV1, CreatedAt: created, ExpiresAt: created.Add(7 * 24 * time.Hour),
			Evidence: []contracts.AuditEvidenceReferenceV1{{ReferenceID: "evidence:prediction:1", SchemaVersion: contracts.PredictionV2Version,
				SHA256: hex.EncodeToString(sum[:]), SizeBytes: uint32(len(content)), ExpiresAt: created.Add(30 * 24 * time.Hour).Format(time.RFC3339)}}}, key)
		if err != nil {
			t.Fatal(err)
		}
		return m, c
	}
	manifest, commitment := build("manifest:v", strings.Repeat("a1", 32))
	otherManifest, otherCommitment := build("manifest:other", strings.Repeat("c3", 32))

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
	tx := store.Transactions()[0]
	request := audit.AnchorRequest{RequestID: status.RequestID, AdapterID: status.AdapterID, Commitment: commitment, ChainCommitmentSHA256: status.ChainCommitmentSHA256}
	input := func(m contracts.AuditManifestV1, c contracts.AuditCommitmentV1, evidence []byte) audit.ReceiptVerifyInput {
		r, t2 := request, tx
		return audit.ReceiptVerifyInput{Request: &r, Transaction: &t2, RecordedDomain: deployment.Domain,
			Evidence: audit.VerifyInput{Manifest: &m, Commitment: c, AuditKey: key.Public().(ed25519.PublicKey), Now: time.Now().UTC(),
				Evidence: map[string]audit.Evidence{"evidence:prediction:1": {Found: true, SchemaVersion: contracts.PredictionV2Version,
					RetentionEndsAt: created.Add(30 * 24 * time.Hour), Content: evidence}}}}
	}
	verify := func(in audit.ReceiptVerifyInput) contracts.AuditReceiptVerificationV1 {
		t.Helper()
		got, err := tracker.VerifyReceipt(ctx, in)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	want := func(got contracts.AuditReceiptVerificationV1, verdict contracts.AuditReceiptVerdictV1, reason string) {
		t.Helper()
		if got.Verdict != verdict || got.Reason != reason {
			t.Fatalf("verdict (%s, %s), want (%s, %s)", got.Verdict, got.Reason, verdict, reason)
		}
	}

	// Broadcast but not mined.
	want(verify(input(manifest, commitment, content)), contracts.AuditReceiptPending, audit.ReceiptReasonNotIncluded)

	snapshot := rpc[string](t, node, "evm_snapshot")
	rpc[any](t, node, "anvil_mine", "0x1")
	want(verify(input(manifest, commitment, content)), contracts.AuditReceiptPending, audit.ReceiptReasonAboveFinalizedHead)

	// Reorganized away: reverted once an earlier inclusion block is known.
	if !rpc[bool](t, node, "evm_revert", snapshot) {
		t.Fatal("snapshot revert failed")
	}
	rpc[any](t, node, "anvil_mine", "0x1")
	hash := "0x" + strings.Repeat("ab", 32)
	in := input(manifest, commitment, content)
	in.LastInclusionHash = &hash
	want(verify(in), contracts.AuditReceiptReverted, policy.ReasonReorganized)

	// Rebroadcast, mined and finalized: verified from recomputed values.
	if _, err := trusted.SendRawTransaction(ctx, tx.Raw); err != nil {
		t.Fatal(err)
	}
	rpc[any](t, node, "anvil_mine", "0x1")
	included := rpc[*receipt](t, node, "eth_getTransactionReceipt", tx.Hash)
	if included == nil {
		t.Fatal("the stored transaction was not mined again")
	}
	node.mineThroughFinalized(t, *included)
	got := verify(input(manifest, commitment, content))
	want(got, contracts.AuditReceiptVerified, "")
	if got.Scope != contracts.AuditVerificationScopeV1 || got.Truthfulness != contracts.AuditTruthfulnessV1 || got.FinalityVerifiedAt == nil {
		t.Fatalf("verified report %+v", got)
	}

	// Another manifest's commitment does not verify against this transaction.
	want(verify(input(otherManifest, otherCommitment, content)), contracts.AuditReceiptWrongDigest, audit.VerifyReasonRequestIdentity)
	// Edited evidence fails before the chain is consulted.
	edited := append([]byte(nil), content...)
	edited[len(edited)-2] ^= 1
	want(verify(input(manifest, commitment, edited)), contracts.AuditReceiptWrongDigest, "evidence_digest_differs")
	// The request was stored for another registry.
	in = input(manifest, commitment, content)
	in.RecordedDomain.RegistryAddress = "0x" + strings.Repeat("dd", 20)
	want(verify(in), contracts.AuditReceiptWrongChain, audit.VerifyReasonRequestDomain)
	// The registry itself holds the recomputed commitment under the ID.
	version, stored, err := trusted.StoredAnchorAt(ctx, registry, status.CommitmentID, nil)
	if err != nil || version != 1 || stored != status.ChainCommitmentSHA256 {
		t.Fatalf("registry holds (%d, %s) err=%v", version, stored, err)
	}
}
