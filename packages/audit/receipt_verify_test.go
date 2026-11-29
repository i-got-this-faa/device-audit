package audit_test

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
	. "github.com/i-got-this-faa/device-audit/packages/audit"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// verifyBed anchors a real, signed manifest's commitment on fake nodes.
type verifyBed struct {
	*receiptBed
	key      ed25519.PublicKey
	manifest contracts.AuditManifestV1
	commit   contracts.AuditCommitmentV1
	content  []byte
	created  time.Time
	request  AnchorRequest
	status   AnchorStatus
}

func newVerifyBed(t *testing.T) *verifyBed {
	t.Helper()
	privateKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	created := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	probability, horizon := 0.4, uint32(168)
	content, err := json.Marshal(contracts.PredictionV2{SchemaVersion: contracts.PredictionV2Version, DeviceID: "device:one",
		Model:       &contracts.ModelReferenceV2{Version: "model.v1", SHA256: strings.Repeat("a", 64)},
		Evidence:    &contracts.EvidenceV2{Digest: strings.Repeat("b", 64), TelemetrySchemaVersion: contracts.TelemetryV2Version},
		GeneratedAt: created.Add(-time.Hour), ExpiresAt: created.Add(time.Hour),
		Health:    contracts.HealthV2{Status: "healthy", Probability: &probability, ProbabilityUnit: "probability", HorizonHours: &horizon},
		Forecasts: []contracts.FaultForecastV2{}})
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(content)
	manifest, commitment, err := BuildManifest(ManifestSpec{DeploymentID: "deployment:audit", ManifestID: "manifest:v", CommitmentID: strings.Repeat("a1", 32),
		BlindingNonce: strings.Repeat("b2", 32), PolicyVersion: contracts.AuditManifestPolicyV1, CreatedAt: created, ExpiresAt: created.Add(7 * 24 * time.Hour),
		Evidence: []contracts.AuditEvidenceReferenceV1{{ReferenceID: "evidence:prediction:1", SchemaVersion: contracts.PredictionV2Version,
			SHA256: hex.EncodeToString(sum[:]), SizeBytes: uint32(len(content)), ExpiresAt: created.Add(30 * 24 * time.Hour).Format(time.RFC3339)}}}, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	b := &verifyBed{receiptBed: &receiptBed{anchorBed: newAnchorBed(), trusted: newFakeNode(), independent: newFakeNode()},
		key: privateKey.Public().(ed25519.PublicKey), manifest: manifest, commit: commitment, content: content, created: created}
	b.now = created.Add(2 * time.Hour)
	status, err := b.anchorer(t).Submit(context.Background(), commitment, testActor)
	if err != nil {
		t.Fatal(err)
	}
	b.status, b.tx = status, b.store.Transactions()[0]
	b.id, b.c = status.CommitmentID, status.ChainCommitmentSHA256
	b.tracker = b.newTracker(t, b.independent)
	b.request = AnchorRequest{RequestID: status.RequestID, AdapterID: status.AdapterID, Commitment: commitment, ChainCommitmentSHA256: status.ChainCommitmentSHA256}
	return b
}

// finalize mines the transaction on both nodes below their finalized heads.
func (b *verifyBed) finalize() {
	b.trusted.include(b.tx, b.id, b.c, 40, 1)
	b.trusted.finalized = 50
	b.trusted.mirror(b.independent)
}

func (b *verifyBed) input() ReceiptVerifyInput {
	manifest := b.manifest
	manifest.Evidence = append([]contracts.AuditEvidenceReferenceV1(nil), b.manifest.Evidence...)
	request, tx := b.request, b.tx
	return ReceiptVerifyInput{RecordedDomain: testDeployment().Domain, Request: &request, Transaction: &tx,
		Evidence: VerifyInput{Manifest: &manifest, Commitment: b.commit, AuditKey: b.key, Now: b.now,
			Evidence: map[string]Evidence{"evidence:prediction:1": {Found: true, SchemaVersion: contracts.PredictionV2Version,
				RetentionEndsAt: b.created.Add(30 * 24 * time.Hour), Content: b.content}}}}
}

func (b *verifyBed) verify(t *testing.T, in ReceiptVerifyInput) contracts.AuditReceiptVerificationV1 {
	t.Helper()
	got, err := b.tracker.VerifyReceipt(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if got.Scope != contracts.AuditVerificationScopeV1 || got.Truthfulness != contracts.AuditTruthfulnessV1 {
		t.Fatalf("verification claimed more than integrity: %+v", got)
	}
	return got
}

func wantVerdict(t *testing.T, got contracts.AuditReceiptVerificationV1, verdict contracts.AuditReceiptVerdictV1, reason string) {
	t.Helper()
	if got.Verdict != verdict || got.Reason != reason {
		t.Fatalf("verdict (%s, %s), want (%s, %s): %+v", got.Verdict, got.Reason, verdict, reason, got)
	}
	if (got.Verdict == contracts.AuditReceiptVerified) != (got.FinalityVerifiedAt != nil) {
		t.Fatalf("finality time inconsistent with verdict: %+v", got)
	}
}

// A finalized anchor of intact evidence verifies from recomputed values alone.
func TestVerifyReceiptRecomputesCommitmentAndVerifiesFinalizedAnchor(t *testing.T) {
	b := newVerifyBed(t)
	b.finalize()
	got := b.verify(t, b.input())
	wantVerdict(t, got, contracts.AuditReceiptVerified, "")
	want, _ := contracts.ChainCommitmentSHA256V1(testDeployment().Domain, b.commit)
	if got.ChainCommitmentSHA256 == nil || *got.ChainCommitmentSHA256 != want || got.AnchorState != policy.AnchorFinalized ||
		got.FinalityVerifiedAt == nil || !got.FinalityVerifiedAt.Equal(b.now) {
		t.Fatalf("verified report %+v", got)
	}
	// No stored observation was consulted or written.
	if n := len(b.store.Receipts(b.tx.TransactionReference)); n != 0 {
		t.Fatalf("verification wrote %d observations", n)
	}
}

// A stored "finalized" flag does not make an unfinalized chain verified.
func TestVerifyReceiptIgnoresStoredFinalizedObservation(t *testing.T) {
	b := newVerifyBed(t)
	// The database would say finalized; the chain shows nothing.
	n, head, hash := uint64(40), uint64(50), "0x"+strings.Repeat("ab", 32)
	if _, err := b.store.AppendReceiptObservation(context.Background(), ReceiptObservation{TransactionReference: b.tx.TransactionReference,
		State: policy.AnchorFinalized, BlockNumber: &n, BlockHash: &hash, FinalizedHead: &head, ObservedAt: b.now}); err != nil {
		t.Fatal(err)
	}
	wantVerdict(t, b.verify(t, b.input()), contracts.AuditReceiptPending, ReceiptReasonNotIncluded)
}

func TestVerifyReceiptReportsWrongDigest(t *testing.T) {
	// The recorded chain commitment is not what the pinned domain yields.
	b := newVerifyBed(t)
	b.finalize()
	in := b.input()
	in.Request.ChainCommitmentSHA256 = strings.Repeat("9", 64)
	wantVerdict(t, b.verify(t, in), contracts.AuditReceiptWrongDigest, VerifyReasonRecordedDigest)

	// The recorded request is for another commitment ID.
	in = b.input()
	in.Request.Commitment.CommitmentID = strings.Repeat("7", 64)
	wantVerdict(t, b.verify(t, in), contracts.AuditReceiptWrongDigest, VerifyReasonRequestIdentity)

	// The registry holds another commitment for this ID.
	other := newVerifyBed(t)
	other.trusted.include(other.tx, other.id, strings.Repeat("9", 64), 40, 1)
	other.trusted.finalized = 50
	other.trusted.mirror(other.independent)
	wantVerdict(t, other.verify(t, other.input()), contracts.AuditReceiptWrongDigest, VerifyReasonChainDigest)

	// Edited evidence or a tampered stored commitment fails before any chain read.
	in = b.input()
	edited := append([]byte(nil), b.content...)
	edited[len(edited)-2] ^= 1
	in.Evidence.Evidence["evidence:prediction:1"] = Evidence{Found: true, SchemaVersion: contracts.PredictionV2Version,
		RetentionEndsAt: b.created.Add(30 * 24 * time.Hour), Content: edited}
	wantVerdict(t, b.verify(t, in), contracts.AuditReceiptWrongDigest, "evidence_digest_differs")
	in = b.input()
	in.Evidence.Commitment.CommitmentSHA256 = strings.Repeat("5", 64)
	wantVerdict(t, b.verify(t, in), contracts.AuditReceiptWrongDigest, "evidence_digest_differs")
}

func TestVerifyReceiptReportsWrongChain(t *testing.T) {
	b := newVerifyBed(t)
	b.finalize()
	// The request was stored for another chain or registry.
	in := b.input()
	in.RecordedDomain.ChainID = 8453
	wantVerdict(t, b.verify(t, in), contracts.AuditReceiptWrongChain, VerifyReasonRequestDomain)
	in = b.input()
	in.RecordedDomain.RegistryAddress = "0x" + strings.Repeat("cc", 20)
	wantVerdict(t, b.verify(t, in), contracts.AuditReceiptWrongChain, VerifyReasonRequestDomain)

	// The trusted node is another chain or serves other registry code.
	b.trusted.chainID = 1
	wantVerdict(t, b.verify(t, b.input()), contracts.AuditReceiptWrongChain, ReceiptReasonDeploymentUnverified)
	b.trusted.chainID = 31337
	b.trusted.code = "0x" + strings.Repeat("cd", 32)
	wantVerdict(t, b.verify(t, b.input()), contracts.AuditReceiptWrongChain, ReceiptReasonDeploymentUnverified)

	// A different adapter, writer, or mismatched request ID cannot verify an indirect receipt.
	wrongAdapter := b.input()
	wrongAdapter.Request.AdapterID = "other-adapter"
	wantVerdict(t, b.verify(t, wrongAdapter), contracts.AuditReceiptWrongChain, VerifyReasonRequestDomain)
	wrongWriter := b.input()
	wrongWriter.Transaction.Writer = "0x" + strings.Repeat("aa", 20)
	wantVerdict(t, b.verify(t, wrongWriter), contracts.AuditReceiptWrongChain, VerifyReasonRequestDomain)
	wrongTxReq := b.input()
	wrongTxReq.Transaction.RequestID = "anchor-req:" + strings.Repeat("00", 16)
	wantVerdict(t, b.verify(t, wrongTxReq), contracts.AuditReceiptWrongDigest, VerifyReasonRequestIdentity)
}

func TestVerifyReceiptReportsRevertedReceipts(t *testing.T) {
	b := newVerifyBed(t)
	b.trusted.include(b.tx, b.id, b.c, 40, 0)
	b.trusted.finalized = 50
	wantVerdict(t, b.verify(t, b.input()), contracts.AuditReceiptReverted, policy.ReasonTransactionFailed)

	// Lost its block after being included, per the last stored inclusion.
	c := newVerifyBed(t)
	c.finalize()
	c.trusted.reorg(40)
	c.trusted.nonce = c.tx.Nonce
	hash := "0x" + strings.Repeat("ab", 32)
	in := c.input()
	in.LastInclusionHash = &hash
	wantVerdict(t, c.verify(t, in), contracts.AuditReceiptReverted, policy.ReasonReorganized)

	// Nonce consumed elsewhere and the registry has no entry.
	d := newVerifyBed(t)
	d.trusted.nonce = d.tx.Nonce + 1
	wantVerdict(t, d.verify(t, d.input()), contracts.AuditReceiptReverted, policy.ReasonCommitmentAbsent)
}

func TestVerifyReceiptReportsUnavailableAndExpiredEvidence(t *testing.T) {
	b := newVerifyBed(t)
	b.finalize()
	in := b.input()
	delete(in.Evidence.Evidence, "evidence:prediction:1")
	wantVerdict(t, b.verify(t, in), contracts.AuditReceiptEvidenceMissing, VerifyReasonEvidenceNotVerified)

	in = b.input()
	in.Evidence.Manifest = nil
	wantVerdict(t, b.verify(t, in), contracts.AuditReceiptEvidenceMissing, VerifyReasonEvidenceNotVerified)

	in = b.input()
	stored := in.Evidence.Evidence["evidence:prediction:1"]
	stored.RetentionEndsAt = b.created.Add(time.Hour) // tombstoned before now
	in.Evidence.Evidence["evidence:prediction:1"] = stored
	wantVerdict(t, b.verify(t, in), contracts.AuditReceiptEvidenceExpired, VerifyReasonEvidenceNotVerified)

	in = b.input()
	in.Evidence.Now = b.created.Add(8 * 24 * time.Hour)
	wantVerdict(t, b.verify(t, in), contracts.AuditReceiptEvidenceExpired, VerifyReasonEvidenceNotVerified)

	in = b.input()
	in.Evidence.AuditKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	wantVerdict(t, b.verify(t, in), contracts.AuditReceiptEvidenceInvalid, VerifyReasonEvidenceNotVerified)
}

// Outages, a missing second node and absent requests are never a verdict of integrity.
func TestVerifyReceiptNeverVerifiesWithoutChainAgreement(t *testing.T) {
	b := newVerifyBed(t)
	b.finalize()
	b.trusted.down = true
	wantVerdict(t, b.verify(t, b.input()), contracts.AuditReceiptUnverified, ReceiptReasonChainUnavailable)
	b.trusted.down = false

	b.independent.down = true
	wantVerdict(t, b.verify(t, b.input()), contracts.AuditReceiptPending, ReceiptReasonIndependentUnavailable)
	b.independent.down = false
	b.independent.canonical[40] = "0x" + strings.Repeat("11", 32)
	wantVerdict(t, b.verify(t, b.input()), contracts.AuditReceiptUnverified, ReceiptReasonSourceDisagreement)
	b.trusted.mirror(b.independent)

	b.trusted.finalized = 39
	wantVerdict(t, b.verify(t, b.input()), contracts.AuditReceiptPending, ReceiptReasonAboveFinalizedHead)

	in := b.input()
	in.Request, in.Transaction = nil, nil
	wantVerdict(t, b.verify(t, in), contracts.AuditReceiptUnverified, VerifyReasonNoAnchorRequest)
	in = b.input()
	in.Transaction = nil
	wantVerdict(t, b.verify(t, in), contracts.AuditReceiptUnverified, VerifyReasonNoTransaction)
}
