package controller

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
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

const anchorTestCode = "0x" + "ab12000000000000000000000000000000000000000000000000000000000000"

func anchorTestDeployment() audit.AnchorDeployment {
	return audit.AnchorDeployment{AdapterID: policy.LocalAdapterID, EvidenceClass: policy.EvidenceLocalTest,
		Domain:               contracts.ChainDomainV1{ChainID: 31337, RegistryAddress: "0x" + strings.Repeat("aa", 20)},
		RuntimeCodeKeccak256: anchorTestCode, Writer: "0x" + strings.Repeat("bb", 20),
		MaxTotalFeeWei: big.NewInt(1_000_000), Rolling24hBudgetWei: big.NewInt(2_500_000)}
}

// anchorTestChain and anchorTestSigner stand in for the node and the external
// signing service. They are test doubles, not a chain or a signer.
type anchorTestChain struct {
	mu      sync.Mutex
	maxFee  int64
	sendErr error
	sent    [][]byte
}

func (c *anchorTestChain) ChainID(context.Context) (uint64, error) { return 31337, nil }
func (c *anchorTestChain) CodeKeccak256(context.Context, string) (string, error) {
	return anchorTestCode, nil
}
func (c *anchorTestChain) WriterAuthorized(context.Context, string, string) (bool, error) {
	return true, nil
}
func (c *anchorTestChain) StoredAnchor(context.Context, string, string) (uint8, string, error) {
	return 0, strings.Repeat("0", 64), nil
}
func (c *anchorTestChain) PendingNonce(context.Context, string) (uint64, error) { return 7, nil }
func (c *anchorTestChain) QuoteFee(context.Context, string, string, []byte) (audit.FeeQuote, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return audit.FeeQuote{GasLimit: 1000, MaxFeePerGas: big.NewInt(c.maxFee), MaxPriorityFeePerGas: big.NewInt(1), L1FeeUpperBoundWei: big.NewInt(0)}, nil
}
func (c *anchorTestChain) SendRawTransaction(_ context.Context, raw []byte) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sendErr != nil {
		return "", c.sendErr
	}
	c.sent = append(c.sent, append([]byte{}, raw...))
	return audit.TransactionHash(raw), nil
}

func testRLP(item any) []byte {
	header := func(base byte, n int) []byte {
		if n <= 55 {
			return []byte{base + byte(n)}
		}
		length := big.NewInt(int64(n)).Bytes()
		return append([]byte{base + 55 + byte(len(length))}, length...)
	}
	switch v := item.(type) {
	case []byte:
		if len(v) == 1 && v[0] < 0x80 {
			return v
		}
		return append(header(0x80, len(v)), v...)
	case []any:
		var body []byte
		for _, child := range v {
			body = append(body, testRLP(child)...)
		}
		return append(header(0xc0, len(body)), body...)
	}
	panic("unsupported")
}

type anchorTestSigner struct {
	mu    sync.Mutex
	calls int
}

func (s *anchorTestSigner) SignAnchorCall(_ context.Context, call audit.AnchorCall) ([]byte, error) {
	s.mu.Lock()
	s.calls++
	s.mu.Unlock()
	to, _ := hex.DecodeString(strings.TrimPrefix(call.To, "0x"))
	fields := []any{new(big.Int).SetUint64(call.ChainID).Bytes(), new(big.Int).SetUint64(call.Nonce).Bytes(), call.MaxPriorityFeePerGas.Bytes(),
		call.MaxFeePerGas.Bytes(), new(big.Int).SetUint64(call.GasLimit).Bytes(), to, []byte{}, call.Data, []any{}, []byte{},
		bytes.Repeat([]byte{0x33}, 32), bytes.Repeat([]byte{0x44}, 32)}
	return append([]byte{0x02}, testRLP(fields)...), nil
}

type anchorBed struct {
	*forecastDiagnosticBed
	chain  *anchorTestChain
	signer *anchorTestSigner
	first  contracts.AuditManifestRecordV1
	second contracts.AuditManifestRecordV1
	device string
}

func newAnchorTestBed(t *testing.T) *anchorBed {
	t.Helper()
	const device = "device:anchor-a"
	b := newForecastDiagnosticBed(t, device)
	ctx := context.Background()
	auditKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x5a}, ed25519.SeedSize))
	actor := contracts.ModelActorV1{Issuer: "https://id.example.test", Subject: "admin:anchor"}
	if _, _, err := b.repo.StoreAuditEvidence(ctx, contracts.AuditEvidenceStoreRequestV1{SchemaVersion: contracts.AuditEvidenceStoreV1Version, EvidenceID: "evidence:anchor:1",
		Kind: contracts.AuditEvidenceTelemetry, DeviceID: device, Sequence: 29, RetentionExpiresAt: b.clock.Now().Add(90 * 24 * time.Hour)}, actor); err != nil {
		t.Fatal(err)
	}
	manifest := func(id string) contracts.AuditManifestRecordV1 {
		record, _, err := b.repo.CreateAuditManifest(ctx, contracts.AuditManifestRequestV1{SchemaVersion: contracts.AuditManifestRequestV1Version, ManifestID: id,
			PolicyVersion: contracts.AuditManifestPolicyV1, ExpiresAt: b.clock.Now().Add(30 * 24 * time.Hour).UTC().Truncate(time.Second),
			EvidenceIDs: []string{"evidence:anchor:1"}}, auditKey, actor)
		if err != nil {
			t.Fatal(err)
		}
		return record
	}
	return &anchorBed{forecastDiagnosticBed: b, chain: &anchorTestChain{maxFee: 900}, signer: &anchorTestSigner{},
		first: manifest("manifest:anchor:1"), second: manifest("manifest:anchor:2"), device: device}
}

// anchorer builds a fresh store and adapter over the same database, as a
// restarted or second controller process would.
func (b *anchorBed) anchorer(t *testing.T) (*audit.DurableAnchorer, *AuditAnchorStore) {
	t.Helper()
	store, err := NewAuditAnchorStore(b.repo, anchorTestDeployment().Domain)
	if err != nil {
		t.Fatal(err)
	}
	a, err := audit.NewDurableAnchorer(anchorTestDeployment(), store, b.chain, b.signer, audit.WithAnchorClock(b.clock.Now))
	if err != nil {
		t.Fatal(err)
	}
	return a, store
}

func (b *anchorBed) count(t *testing.T, table string) int {
	t.Helper()
	var n int
	if err := b.repo.db.QueryRow(`SELECT count(*) FROM `+table+` WHERE deployment_id=$1`, b.repo.deploymentID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

var anchorActor = audit.AnchorActor{Issuer: "https://id.example.test", Subject: "admin:anchor"}

func TestAuditAnchorStorePersistsOneLogicalRequestAcrossFeeFailureAndRestart(t *testing.T) {
	b := newAnchorTestBed(t)
	ctx := context.Background()

	// A fee above the ceiling stores the request and the refusal, nothing else.
	b.chain.maxFee = 1001
	a, store := b.anchorer(t)
	refused, err := a.Submit(ctx, b.first.Commitment, anchorActor)
	var refusal *audit.AnchorRefusal
	if !errors.As(err, &refusal) || refusal.Outcome != audit.AnchorOutcomeFeeCeilingExceeded || refused.TransactionReference != nil {
		t.Fatalf("fee refusal: %+v err=%v", refused, err)
	}
	if b.count(t, "audit_anchor_transactions") != 0 || b.signer.calls != 0 {
		t.Fatal("a fee refusal stored or signed a transaction")
	}
	// The fee falls but the node drops the connection on broadcast.
	b.chain.maxFee = 900
	b.chain.sendErr = errors.New("connection reset")
	if err := a.Resume(ctx); err == nil {
		t.Fatal("unknown broadcast reported as success")
	}
	if b.count(t, "audit_anchor_transactions") != 1 || len(b.chain.sent) != 0 {
		t.Fatal("signed transaction was not persisted before broadcast")
	}
	// A restarted controller rebroadcasts the stored bytes; it never re-signs.
	b.chain.sendErr = nil
	restarted, _ := b.anchorer(t)
	if err := restarted.Resume(ctx); err != nil {
		t.Fatal(err)
	}
	repeat, err := restarted.Submit(ctx, b.first.Commitment, anchorActor)
	if err != nil || repeat.RequestID != refused.RequestID || repeat.TransactionReference == nil || repeat.AnchorState != policy.AnchorPending {
		t.Fatalf("repeat after restart: %+v err=%v", repeat, err)
	}
	if b.signer.calls != 1 || len(b.chain.sent) != 1 || b.count(t, "audit_anchor_requests") != 1 || b.count(t, "audit_anchor_transactions") != 1 {
		t.Fatalf("signed=%d sent=%d", b.signer.calls, len(b.chain.sent))
	}
	record, err := store.AuditAnchorRecord(ctx, "manifest:anchor:1", policy.LocalAdapterID, policy.EvidenceLocalTest)
	if err != nil {
		t.Fatal(err)
	}
	var outcomes []string
	for _, attempt := range record.Attempts {
		outcomes = append(outcomes, attempt.Outcome)
	}
	if strings.Join(outcomes, ",") != "fee_ceiling_exceeded,signed,broadcast_unknown,broadcast" || record.AnchorState != policy.AnchorPending ||
		*record.TransactionReference != *repeat.TransactionReference || record.RequestedBy.Subject != "admin:anchor" {
		t.Fatalf("record %+v outcomes=%v", record, outcomes)
	}
	var nonce string
	var raw []byte
	if err := b.repo.db.QueryRow(`SELECT nonce::text, signed_transaction FROM audit_anchor_transactions WHERE deployment_id=$1`, b.repo.deploymentID).Scan(&nonce, &raw); err != nil ||
		nonce != "7" || !bytes.Equal(raw, b.chain.sent[0]) {
		t.Fatalf("stored nonce=%s err=%v", nonce, err)
	}

	// Stored rows are immutable and carry no manifest nonce, device or evidence.
	for _, table := range []string{"audit_anchor_requests", "audit_anchor_transactions", "audit_anchor_attempts"} {
		if _, err := b.repo.db.Exec(`DELETE FROM ` + table); err == nil {
			t.Fatalf("%s rows were deletable", table)
		}
		var dump string
		if err := b.repo.db.QueryRow(`SELECT coalesce(string_agg(row_to_json(t)::text, ''), '') FROM ` + table + ` t`).Scan(&dump); err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{b.first.Manifest.BlindingNonce, b.device, "evidence:anchor:1", b.first.ManifestSHA256} {
			if strings.Contains(dump, secret) || strings.Contains(dump, hex.EncodeToString([]byte(secret))) {
				t.Fatalf("%s stores private value %q", table, secret)
			}
		}
	}
	if _, err := b.repo.db.Exec(`UPDATE audit_anchor_requests SET created_at = created_at`); err == nil {
		t.Fatal("anchor request was updatable")
	}
}

func TestAuditAnchorStoreSerializesDuplicatesAcrossProcessesAndRejectsUnknownCommitments(t *testing.T) {
	b := newAnchorTestBed(t)
	ctx := context.Background()
	var wg sync.WaitGroup
	statuses := make([]audit.AnchorStatus, 6)
	for i := range statuses {
		a, _ := b.anchorer(t) // separate adapters share only the database
		wg.Add(1)
		go func() {
			defer wg.Done()
			var err error
			if statuses[i], err = a.Submit(ctx, b.first.Commitment, anchorActor); err != nil {
				t.Errorf("submit %d: %v", i, err)
			}
		}()
	}
	wg.Wait()
	for _, s := range statuses {
		if s.RequestID != statuses[0].RequestID || s.TransactionReference == nil || *s.TransactionReference != *statuses[0].TransactionReference {
			t.Fatalf("divergent duplicate results: %+v", statuses)
		}
	}
	if b.signer.calls != 1 || b.count(t, "audit_anchor_transactions") != 1 {
		t.Fatalf("duplicates signed %d transactions", b.signer.calls)
	}
	// A second commitment takes the next nonce from the ledger.
	a, _ := b.anchorer(t)
	if _, err := a.Submit(ctx, b.second.Commitment, anchorActor); err != nil {
		t.Fatal(err)
	}
	var nonces string
	if err := b.repo.db.QueryRow(`SELECT string_agg(nonce::text, ',' ORDER BY nonce) FROM audit_anchor_transactions`).Scan(&nonces); err != nil || nonces != "7,8" {
		t.Fatalf("nonces=%s err=%v", nonces, err)
	}
	// Only stored manifest commitments can be anchored, with their exact digest.
	unknown := contracts.AuditCommitmentV1{SchemaVersion: contracts.AuditCommitmentV1Version, CommitmentID: strings.Repeat("ab", 32), CommitmentSHA256: strings.Repeat("cd", 32)}
	if _, err := a.Submit(ctx, unknown, anchorActor); !errors.Is(err, contracts.AuditManifestRejectionNotFound) {
		t.Fatalf("unknown commitment: %v", err)
	}
	altered := b.first.Commitment
	altered.CommitmentSHA256 = strings.Repeat("ef", 32)
	if _, err := a.Submit(ctx, altered, anchorActor); !errors.Is(err, audit.ErrAnchorConflict) {
		t.Fatalf("altered digest: %v", err)
	}
	// A store bound to another registry does not adopt this domain's request.
	other, _ := NewAuditAnchorStore(b.repo, contracts.ChainDomainV1{ChainID: 31337, RegistryAddress: "0x" + strings.Repeat("dd", 20)})
	if _, _, err := other.EnsureAnchorRequest(ctx, audit.AnchorRequest{RequestID: "anchor-req:" + strings.Repeat("0", 32), AdapterID: policy.LocalAdapterID,
		Commitment: b.first.Commitment, ChainCommitmentSHA256: strings.Repeat("11", 32), RequestedBy: anchorActor, CreatedAt: b.clock.Now()}); !errors.Is(err, audit.ErrAnchorConflict) {
		t.Fatalf("cross-domain request: %v", err)
	}
}

func TestAuditAnchorRoutesRequireFreshAdminAndExposeOnlyOpaqueIdentifiers(t *testing.T) {
	b := newAnchorTestBed(t)
	a, store := b.anchorer(t)
	service, err := NewAuditAnchorService(b.repo, store, a, b.admin)
	if err != nil {
		t.Fatal(err)
	}
	handler := NewAPI(Config{MaxDevices: 1, Auth: b.admin, AuditAnchors: service}).Handler()
	hz := httptest.NewRecorder()
	handler.ServeHTTP(hz, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	var health map[string]any
	if json.Unmarshal(hz.Body.Bytes(), &health) != nil || health["audit_anchoring"] != policy.EvidenceLocalTest {
		t.Fatalf("healthz: %s", hz.Body.String())
	}
	admin, csrf := b.addSession(t, "admin:anchor-route", auth.RoleAdmin, 0)
	viewer, viewerCSRF := b.addSession(t, "viewer:anchor-route", auth.RoleViewer, 0)
	call := func(method, path, cookie, token string, want int) []byte {
		t.Helper()
		r := httptest.NewRequest(method, path, nil)
		if cookie != "" {
			r.AddCookie(&http.Cookie{Name: "__Host-device-audit-session", Value: cookie})
		}
		if token != "" {
			r.Header.Set("Origin", "https://console.example.test")
			r.Header.Set("X-CSRF-Token", token)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s: %d want %d: %s", method, path, w.Code, want, w.Body.String())
		}
		return w.Body.Bytes()
	}
	const path = "/console/api/audit-manifests/manifest:anchor:1/anchor"
	call(http.MethodPost, path, "", "", http.StatusUnauthorized)
	call(http.MethodPost, path, viewer, viewerCSRF, http.StatusForbidden)
	call(http.MethodGet, path, viewer, "", http.StatusForbidden)
	call(http.MethodGet, path, admin, "", http.StatusNotFound)
	call(http.MethodPost, "/console/api/audit-manifests/manifest:absent/anchor", admin, csrf, http.StatusNotFound)
	call(http.MethodPost, path+"?x=1", admin, csrf, http.StatusBadRequest)

	// A retryable refusal is an explicit 503 with the unverified request.
	b.chain.maxFee = 1001
	var refused AuditAnchorRecordV1
	if err := json.Unmarshal(call(http.MethodPost, path, admin, csrf, http.StatusServiceUnavailable), &refused); err != nil ||
		refused.AnchorState != policy.AnchorUnverified || refused.TransactionReference != nil || *refused.LastOutcome != "fee_ceiling_exceeded" {
		t.Fatalf("refused: %+v err=%v", refused, err)
	}
	b.chain.maxFee = 900
	body := call(http.MethodPost, path, admin, csrf, http.StatusAccepted)
	var accepted AuditAnchorRecordV1
	if err := json.Unmarshal(body, &accepted); err != nil || accepted.RequestID != refused.RequestID || accepted.AnchorState != policy.AnchorPending ||
		accepted.TransactionReference == nil || accepted.EvidenceClass != policy.EvidenceLocalTest || accepted.CommitmentID != b.first.Commitment.CommitmentID {
		t.Fatalf("accepted: %+v err=%v", accepted, err)
	}
	served := call(http.MethodGet, path, admin, "", http.StatusOK)
	hash := audit.TransactionHash(b.chain.sent[0])
	for _, private := range []string{b.first.Manifest.BlindingNonce, b.device, strings.TrimPrefix(hash, "0x"), hex.EncodeToString(b.chain.sent[0][:16]), "finalized"} {
		if bytes.Contains(served, []byte(private)) || bytes.Contains(body, []byte(private)) {
			t.Fatalf("anchor view exposes %q: %s", private, served)
		}
	}
	call(http.MethodPost, path, admin, csrf, http.StatusAccepted)
	if b.signer.calls != 1 {
		t.Fatalf("repeat POST signed again: %d", b.signer.calls)
	}
}
