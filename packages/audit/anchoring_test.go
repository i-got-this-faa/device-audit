package audit_test

import (
	"bytes"
	"context"
	"encoding/hex"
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
	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

type fakeChain struct {
	mu         sync.Mutex
	chainID    uint64
	code       string
	authorized bool
	anchors    map[string]string
	nonce      uint64
	quote      FeeQuote
	sendErr    error
	sent       [][]byte
	unavail    bool
}

func (c *fakeChain) ChainID(context.Context) (uint64, error) {
	if c.unavail {
		return 0, errors.New("down")
	}
	return c.chainID, nil
}
func (c *fakeChain) CodeKeccak256(context.Context, string) (string, error) { return c.code, nil }
func (c *fakeChain) WriterAuthorized(context.Context, string, string) (bool, error) {
	return c.authorized, nil
}
func (c *fakeChain) StoredAnchor(_ context.Context, _ string, id string) (uint8, string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if value, ok := c.anchors[id]; ok {
		return 1, value, nil
	}
	return 0, strings.Repeat("0", 64), nil
}
func (c *fakeChain) PendingNonce(context.Context, string) (uint64, error) { return c.nonce, nil }
func (c *fakeChain) QuoteFee(context.Context, string, string, []byte) (FeeQuote, error) {
	return c.quote, nil
}
func (c *fakeChain) SendRawTransaction(_ context.Context, raw []byte) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sendErr != nil {
		return "", c.sendErr
	}
	c.sent = append(c.sent, append([]byte{}, raw...))
	return TransactionHash(raw), nil
}

// rlpEncode is a test encoder for byte strings and nested lists.
func rlpEncode(item any) []byte {
	header := func(base byte, n int) []byte {
		if n <= 55 {
			return []byte{base + byte(n)}
		}
		length := new(big.Int).SetInt64(int64(n)).Bytes()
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
			body = append(body, rlpEncode(child)...)
		}
		return append(header(0xc0, len(body)), body...)
	}
	panic("unsupported RLP item")
}

func signedTransaction(call AnchorCall, mutate func([]any)) []byte {
	to, _ := hex.DecodeString(strings.TrimPrefix(call.To, "0x"))
	fields := []any{
		new(big.Int).SetUint64(call.ChainID).Bytes(), new(big.Int).SetUint64(call.Nonce).Bytes(),
		call.MaxPriorityFeePerGas.Bytes(), call.MaxFeePerGas.Bytes(), new(big.Int).SetUint64(call.GasLimit).Bytes(),
		to, []byte{}, call.Data, []any{}, []byte{1}, bytes.Repeat([]byte{0x11}, 32), bytes.Repeat([]byte{0x22}, 32),
	}
	if mutate != nil {
		mutate(fields)
	}
	return append([]byte{0x02}, rlpEncode(fields)...)
}

type fakeSigner struct {
	mu     sync.Mutex
	calls  []AnchorCall
	err    error
	mutate func([]any)
}

func (s *fakeSigner) SignAnchorCall(_ context.Context, call AnchorCall) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, call)
	if s.err != nil {
		return nil, s.err
	}
	return signedTransaction(call, s.mutate), nil
}

var testActor = AnchorActor{Issuer: "https://id.example.test", Subject: "admin:anchor"}

const testCode = "0x" + "ab12000000000000000000000000000000000000000000000000000000000000"

func testDeployment() AnchorDeployment {
	return AnchorDeployment{AdapterID: policy.LocalAdapterID, EvidenceClass: policy.EvidenceLocalTest,
		Domain:               contracts.ChainDomainV1{ChainID: 31337, RegistryAddress: "0x" + strings.Repeat("aa", 20)},
		RuntimeCodeKeccak256: testCode, Writer: "0x" + strings.Repeat("bb", 20),
		MaxTotalFeeWei: big.NewInt(1_000_000), Rolling24hBudgetWei: big.NewInt(2_500_000)}
}

func testCommitment(fill byte) contracts.AuditCommitmentV1 {
	return contracts.AuditCommitmentV1{SchemaVersion: contracts.AuditCommitmentV1Version,
		CommitmentID: strings.Repeat(fmt.Sprintf("%02x", fill), 32), CommitmentSHA256: strings.Repeat(fmt.Sprintf("%02x", fill+1), 32)}
}

type anchorBed struct {
	store  *audittest.MemoryAnchorStore
	chain  *fakeChain
	signer *fakeSigner
	now    time.Time
}

func newAnchorBed() *anchorBed {
	return &anchorBed{store: audittest.NewMemoryAnchorStore(), signer: &fakeSigner{}, now: time.Date(2026, 11, 29, 6, 0, 0, 0, time.UTC),
		chain: &fakeChain{chainID: 31337, code: testCode, authorized: true, anchors: map[string]string{}, nonce: 4,
			quote: FeeQuote{GasLimit: 1000, MaxFeePerGas: big.NewInt(900), MaxPriorityFeePerGas: big.NewInt(10), L1FeeUpperBoundWei: big.NewInt(50)}}}
}

func (b *anchorBed) anchorer(t *testing.T) *DurableAnchorer {
	t.Helper()
	a, err := NewDurableAnchorer(testDeployment(), b.store, b.chain, b.signer, WithAnchorClock(func() time.Time { return b.now }))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestDurableAnchorerSubmitsOnceAndRepeatsReturnTheSameRequest(t *testing.T) {
	b := newAnchorBed()
	a := b.anchorer(t)
	ctx := context.Background()
	commitment := testCommitment(0x10)
	first, err := a.Submit(ctx, commitment, testActor)
	if err != nil {
		t.Fatal(err)
	}
	wantC, _ := contracts.ChainCommitmentSHA256V1(testDeployment().Domain, commitment)
	if first.AnchorState != policy.AnchorPending || first.TransactionReference == nil || !ValidAnchorRequestID(first.RequestID) ||
		!ValidAnchorTransactionReference(*first.TransactionReference) || first.ChainCommitmentSHA256 != wantC || first.LastOutcome != AnchorOutcomeBroadcast {
		t.Fatalf("first submission = %+v", first)
	}
	if len(b.signer.calls) != 1 || b.signer.calls[0].Nonce != 4 || len(b.chain.sent) != 1 {
		t.Fatalf("signer calls=%+v sent=%d", b.signer.calls, len(b.chain.sent))
	}
	wantData, _ := AnchorCalldata(commitment.CommitmentID, wantC)
	if !bytes.Equal(b.signer.calls[0].Data, wantData) || b.signer.calls[0].To != testDeployment().Domain.RegistryAddress {
		t.Fatalf("signer asked for an unapproved call: %+v", b.signer.calls[0])
	}
	if tx := b.store.Transactions()[0]; tx.ReservedFeeWei.Int64() != 1000*900+50 || tx.Hash != TransactionHash(b.chain.sent[0]) {
		t.Fatalf("stored transaction %+v", tx)
	}

	// A repeat, and a restarted adapter, return the same identifiers and never sign again.
	for _, again := range []*DurableAnchorer{a, b.anchorer(t)} {
		repeat, err := again.Submit(ctx, commitment, testActor)
		if err != nil || repeat.RequestID != first.RequestID || *repeat.TransactionReference != *first.TransactionReference || repeat.AnchorState != policy.AnchorPending {
			t.Fatalf("repeat = %+v err=%v", repeat, err)
		}
	}
	if len(b.signer.calls) != 1 || len(b.chain.sent) != 1 || len(b.store.Transactions()) != 1 {
		t.Fatalf("repeat signed or broadcast again: calls=%d sent=%d txs=%d", len(b.signer.calls), len(b.chain.sent), len(b.store.Transactions()))
	}
	if got := b.store.Outcomes(first.RequestID); fmt.Sprint(got) != "[signed broadcast]" {
		t.Fatalf("attempts = %v", got)
	}
	if _, err := a.Submit(ctx, commitment, AnchorActor{}); err == nil {
		t.Fatal("anonymous request accepted")
	}
}

func TestDurableAnchorerFeeRefusalsKeepOneLogicalRequest(t *testing.T) {
	b := newAnchorBed()
	a := b.anchorer(t)
	ctx := context.Background()
	commitment := testCommitment(0x20)

	b.chain.quote.MaxFeePerGas = big.NewInt(1001) // 1000*1001+50 exceeds the 1,000,000 ceiling
	refused, err := a.Submit(ctx, commitment, testActor)
	var refusal *AnchorRefusal
	if !errors.As(err, &refusal) || refusal.Outcome != AnchorOutcomeFeeCeilingExceeded || refused.AnchorState != policy.AnchorUnverified || refused.TransactionReference != nil {
		t.Fatalf("ceiling: %+v err=%v", refused, err)
	}
	if len(b.signer.calls) != 0 || len(b.store.Transactions()) != 0 {
		t.Fatal("a fee refusal reached the signer or stored a transaction")
	}
	// The fee falls; a resumed adapter submits the same request once.
	b.chain.quote.MaxFeePerGas = big.NewInt(900)
	if err := b.anchorer(t).Resume(ctx); err != nil {
		t.Fatal(err)
	}
	if len(b.store.Transactions()) != 1 || b.store.Transactions()[0].RequestID != refused.RequestID {
		t.Fatalf("resumed transactions %+v", b.store.Transactions())
	}
	if got := b.store.Outcomes(refused.RequestID); fmt.Sprint(got) != "[fee_ceiling_exceeded signed broadcast]" {
		t.Fatalf("attempts = %v", got)
	}

	// Two more reservations of 900,050 exceed the 2,500,000 rolling budget.
	second, err := a.Submit(ctx, testCommitment(0x30), testActor)
	if err != nil || second.TransactionReference == nil {
		t.Fatalf("second: %+v err=%v", second, err)
	}
	third, err := a.Submit(ctx, testCommitment(0x40), testActor)
	if !errors.As(err, &refusal) || refusal.Outcome != AnchorOutcomeFeeBudgetExceeded || third.TransactionReference != nil {
		t.Fatalf("budget: %+v err=%v", third, err)
	}
	// After 24 hours the reservations fall out of the rolling window.
	b.now = b.now.Add(24*time.Hour + time.Second)
	again, err := a.Submit(ctx, testCommitment(0x40), testActor)
	if err != nil || again.RequestID != third.RequestID || again.TransactionReference == nil {
		t.Fatalf("after window: %+v err=%v", again, err)
	}
	// Nonces follow the stored ledger even when the node's pending count lags.
	if n := []uint64{b.store.Transactions()[0].Nonce, b.store.Transactions()[1].Nonce, b.store.Transactions()[2].Nonce}; fmt.Sprint(n) != "[4 5 6]" {
		t.Fatalf("nonces = %v", n)
	}
}

func TestDurableAnchorerRestartRebroadcastsTheStoredTransaction(t *testing.T) {
	b := newAnchorBed()
	ctx := context.Background()
	commitment := testCommitment(0x50)
	b.chain.sendErr = errors.New("connection reset")
	status, err := b.anchorer(t).Submit(ctx, commitment, testActor)
	if err == nil || status.AnchorState != policy.AnchorPending || status.LastOutcome != AnchorOutcomeBroadcastUnknown || status.TransactionReference == nil {
		t.Fatalf("unknown broadcast: %+v err=%v", status, err)
	}
	stored := b.store.Transactions()[0]
	b.chain.sendErr = nil
	// A new process resumes from the store alone.
	if err := b.anchorer(t).Resume(ctx); err != nil {
		t.Fatal(err)
	}
	if len(b.chain.sent) != 1 || !bytes.Equal(b.chain.sent[0], stored.Raw) || len(b.signer.calls) != 1 || len(b.store.Transactions()) != 1 {
		t.Fatalf("resume signed again or sent different bytes: sent=%d calls=%d", len(b.chain.sent), len(b.signer.calls))
	}
	if err := b.anchorer(t).Resume(ctx); err != nil || len(b.chain.sent) != 1 {
		t.Fatalf("an accepted broadcast was repeated: err=%v sent=%d", err, len(b.chain.sent))
	}
	if got := b.store.Outcomes(status.RequestID); fmt.Sprint(got) != "[signed broadcast_unknown broadcast]" {
		t.Fatalf("attempts = %v", got)
	}
}

func TestDurableAnchorerConcurrentDuplicatesSignOneTransaction(t *testing.T) {
	b := newAnchorBed()
	a := b.anchorer(t)
	commitment := testCommitment(0x60)
	var wg sync.WaitGroup
	results := make([]AnchorStatus, 8)
	for i := range results {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i], _ = a.Submit(context.Background(), commitment, testActor)
		}()
	}
	wg.Wait()
	for _, r := range results {
		if r.RequestID != results[0].RequestID || r.TransactionReference == nil || *r.TransactionReference != *results[0].TransactionReference {
			t.Fatalf("divergent results %+v", results)
		}
	}
	if len(b.signer.calls) != 1 || len(b.store.Transactions()) != 1 {
		t.Fatalf("signed %d, stored %d", len(b.signer.calls), len(b.store.Transactions()))
	}
}

func TestDurableAnchorerStopsBeforeSigningOnUnsafeState(t *testing.T) {
	commitment := testCommitment(0x70)
	c, _ := contracts.ChainCommitmentSHA256V1(testDeployment().Domain, commitment)
	cases := []struct {
		name  string
		setup func(*anchorBed)
		want  AnchorOutcome
	}{
		{"wrong chain", func(b *anchorBed) { b.chain.chainID = 31338 }, AnchorOutcomeDeploymentUnverified},
		{"wrong code", func(b *anchorBed) { b.chain.code = "0x" + strings.Repeat("cd", 32) }, AnchorOutcomeDeploymentUnverified},
		{"revoked writer", func(b *anchorBed) { b.chain.authorized = false }, AnchorOutcomeDeploymentUnverified},
		{"chain down", func(b *anchorBed) { b.chain.unavail = true }, AnchorOutcomeChainUnavailable},
		{"already anchored", func(b *anchorBed) { b.chain.anchors[commitment.CommitmentID] = c }, AnchorOutcomeAlreadyAnchored},
		{"digest conflict", func(b *anchorBed) { b.chain.anchors[commitment.CommitmentID] = strings.Repeat("ee", 32) }, AnchorOutcomeDigestConflict},
		{"zero fee cap", func(b *anchorBed) { b.chain.quote.MaxFeePerGas = big.NewInt(0) }, AnchorOutcomeFeeUnavailable},
		{"signer down", func(b *anchorBed) { b.signer.err = errors.New("hsm locked") }, AnchorOutcomeSignerUnavailable},
		{"signer changed calldata", func(b *anchorBed) { b.signer.mutate = func(f []any) { f[7] = []byte{1, 2, 3} } }, AnchorOutcomeSignerMismatch},
		{"signer changed recipient", func(b *anchorBed) { b.signer.mutate = func(f []any) { f[5] = bytes.Repeat([]byte{0xcc}, 20) } }, AnchorOutcomeSignerMismatch},
		{"signer added value", func(b *anchorBed) { b.signer.mutate = func(f []any) { f[6] = []byte{1} } }, AnchorOutcomeSignerMismatch},
		{"signer raised fee", func(b *anchorBed) { b.signer.mutate = func(f []any) { f[3] = big.NewInt(901).Bytes() } }, AnchorOutcomeSignerMismatch},
		{"signer access list", func(b *anchorBed) { b.signer.mutate = func(f []any) { f[8] = []any{[]byte{1}} } }, AnchorOutcomeSignerMismatch},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := newAnchorBed()
			tc.setup(b)
			status, err := b.anchorer(t).Submit(context.Background(), commitment, testActor)
			var refusal *AnchorRefusal
			if !errors.As(err, &refusal) || refusal.Outcome != tc.want || status.AnchorState != policy.AnchorUnverified || len(b.store.Transactions()) != 0 || len(b.chain.sent) != 0 {
				t.Fatalf("status=%+v err=%v txs=%d sent=%d", status, err, len(b.store.Transactions()), len(b.chain.sent))
			}
			if got := b.store.Outcomes(status.RequestID); len(got) != 1 || got[0] != tc.want {
				t.Fatalf("attempts = %v", got)
			}
			// Non-retryable refusals are not picked up again by Resume.
			pending, _ := b.store.AnchorRequestsWithoutTransaction(context.Background(), policy.LocalAdapterID)
			if (len(pending) == 1) != tc.want.Retryable() {
				t.Fatalf("resume eligibility %d for %s", len(pending), tc.want)
			}
		})
	}
}

func TestDurableAnchorerRejectsConflictingRequestsAndInvalidDeployments(t *testing.T) {
	b := newAnchorBed()
	a := b.anchorer(t)
	ctx := context.Background()
	commitment := testCommitment(0x80)
	if _, err := a.Submit(ctx, commitment, testActor); err != nil {
		t.Fatal(err)
	}
	altered := commitment
	altered.CommitmentSHA256 = strings.Repeat("99", 32)
	if _, err := a.Submit(ctx, altered, testActor); !errors.Is(err, ErrAnchorConflict) {
		t.Fatalf("altered digest for a stored ID = %v", err)
	}
	if len(b.signer.calls) != 1 {
		t.Fatal("a conflicting request reached the signer")
	}
	bad := testDeployment()
	bad.Writer = bad.Domain.RegistryAddress
	if _, err := NewDurableAnchorer(bad, b.store, b.chain, b.signer); err == nil {
		t.Fatal("writer equal to registry accepted")
	}
	bad = testDeployment()
	bad.MaxTotalFeeWei = big.NewInt(3_000_000)
	if _, err := NewDurableAnchorer(bad, b.store, b.chain, b.signer); err == nil {
		t.Fatal("per-transaction ceiling above the daily budget accepted")
	}
	if _, err := DeploymentFromDescriptor(mustDescriptor(t, false)); err == nil {
		t.Fatal("disabled descriptor accepted for anchoring")
	}
	d, err := DeploymentFromDescriptor(mustDescriptor(t, true))
	if err != nil || d.AdapterID != policy.LocalAdapterID || d.EvidenceClass != policy.EvidenceLocalTest || d.MaxTotalFeeWei.String() != policy.MaxTransactionFeeWei {
		t.Fatalf("enabled descriptor: %+v err=%v", d, err)
	}
}

func mustDescriptor(t *testing.T, enabled bool) policy.Descriptor {
	t.Helper()
	d := policy.Descriptor{PolicyVersion: policy.PolicyVersion, AdapterID: policy.LocalAdapterID, Environment: "local", ChainID: 31337,
		AdministratorThreshold: policy.AdministratorThreshold, AdministratorOwnerCount: policy.AdministratorOwners, Finality: policy.FinalityRule,
		MaxTotalFeeWei: policy.MaxTransactionFeeWei, Rolling24hFeeBudgetWei: policy.MaxDailyFeeWei}
	if enabled {
		str := func(s string) *string { return &s }
		d.Enabled = true
		d.ContractAddress, d.AdministratorMultisig, d.WriterAddress = str("0x"+strings.Repeat("aa", 20)), str("0x"+strings.Repeat("cc", 20)), str("0x"+strings.Repeat("bb", 20))
		d.RuntimeCodeKeccak256, d.DeploymentTransactionHash, d.DeploymentBlockHash = str(testCode), str("0x"+strings.Repeat("01", 32)), str("0x"+strings.Repeat("02", 32))
		d.SignerServiceReference, d.TrustedVerifierReference, d.IndependentRPCReference = str("signer:local-anvil"), str("verifier:local-anvil"), str("rpc:local-anvil")
	}
	if err := d.Validate(); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestCheckSignedAnchorCallRejectsNoncanonicalEnvelopes(t *testing.T) {
	data, _ := AnchorCalldata(strings.Repeat("01", 32), strings.Repeat("02", 32))
	call := AnchorCall{ChainID: 8453, From: "0x" + strings.Repeat("bb", 20), To: "0x" + strings.Repeat("aa", 20), Nonce: 0, GasLimit: 60000,
		MaxFeePerGas: big.NewInt(2_000_000), MaxPriorityFeePerGas: big.NewInt(1000), Data: data}
	good := signedTransaction(call, nil)
	if err := CheckSignedAnchorCall(good, call); err != nil {
		t.Fatalf("canonical transaction rejected: %v", err)
	}
	for name, raw := range map[string][]byte{
		"legacy type":     append([]byte{0x01}, good[1:]...),
		"trailing byte":   append(append([]byte{}, good...), 0),
		"truncated":       good[:len(good)-1],
		"leading zero":    signedTransaction(call, func(f []any) { f[1] = []byte{0} }),
		"bad parity":      signedTransaction(call, func(f []any) { f[9] = []byte{2} }),
		"missing r":       signedTransaction(call, func(f []any) { f[10] = []byte{} }),
		"other chain":     signedTransaction(call, func(f []any) { f[0] = big.NewInt(84532).Bytes() }),
		"other nonce":     signedTransaction(call, func(f []any) { f[1] = []byte{1} }),
		"other gas limit": signedTransaction(call, func(f []any) { f[4] = big.NewInt(60001).Bytes() }),
	} {
		if CheckSignedAnchorCall(raw, call) == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if got := hex.EncodeToString(data[:4]); got != Keccak256Hex([]byte("anchor(uint8,bytes32,bytes32)"))[2:10] || len(data) != 100 {
		t.Fatalf("calldata %x", data)
	}
	if _, err := AnchorCalldata(strings.ToUpper(strings.Repeat("ab", 32)), strings.Repeat("02", 32)); err == nil {
		t.Fatal("uppercase ID accepted")
	}
}
