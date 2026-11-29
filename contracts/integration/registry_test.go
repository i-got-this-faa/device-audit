//go:build chain_integration

package integration

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/contracts/policy"
	wire "github.com/i-got-this-faa/device-audit/packages/contracts"
	"golang.org/x/crypto/sha3"
)

type chain struct {
	socket    string
	id        uint64
	admin     string
	writer    string
	newWriter string
}

type receipt struct {
	TransactionHash string
	Status          string
	BlockHash       string
	BlockNumber     string
	From            string
	To              string
	ContractAddress string
	Logs            []struct {
		Address string
		Topics  []string
		Data    string
	}
}

type block struct {
	Hash   string
	Number string
}

func TestReplayAndWriterChanges(t *testing.T) {
	node := startChain(t, 31337)
	registry := node.deploy(t)
	commitment := fixtureCommitment(t)
	digest := chainDigest(t, node.id, registry, commitment)

	node.setWriter(t, registry, node.writer, true)
	original := node.anchor(t, registry, node.writer, commitment.CommitmentID, digest)
	requireObservation(t, node, registry, commitment, original, policy.AnchorPending, "")
	requireAnchor(t, node, registry, commitment.CommitmentID, "latest", anchorValue(digest))

	repeated := node.anchor(t, registry, node.writer, commitment.CommitmentID, digest)
	altered := node.anchor(t, registry, node.writer, commitment.CommitmentID, strings.Repeat("c3", 32))
	for _, failed := range []receipt{repeated, altered} {
		requireFailed(t, failed)
		requireAnchor(t, node, registry, commitment.CommitmentID, failed.BlockNumber, anchorValue(digest))
	}
	safe := rpc[block](t, node, "eth_getBlockByNumber", "safe", false)
	if height(t, safe.Number) < height(t, original.BlockNumber) {
		t.Fatalf("safe head %s is behind original inclusion %s", safe.Number, original.BlockNumber)
	}
	requireObservation(t, node, registry, commitment, original, policy.AnchorPending, "")

	node.setWriter(t, registry, node.writer, false)
	fresh := commitment
	fresh.CommitmentID = strings.Repeat("e4", 32)
	freshDigest := chainDigest(t, node.id, registry, fresh)
	revoked := node.anchor(t, registry, node.writer, fresh.CommitmentID, freshDigest)
	requireFailed(t, revoked)
	requireAnchor(t, node, registry, fresh.CommitmentID, revoked.BlockNumber, emptyAnchor())

	node.setWriter(t, registry, node.newWriter, true)
	rotatedReplay := node.anchor(t, registry, node.newWriter, commitment.CommitmentID, digest)
	requireFailed(t, rotatedReplay)
	retry := node.anchor(t, registry, node.newWriter, fresh.CommitmentID, freshDigest)
	if retry.TransactionHash == revoked.TransactionHash {
		t.Fatal("retry reused the reverted transaction reference")
	}
	requireObservation(t, node, registry, fresh, retry, policy.AnchorPending, "")

	node.mineThroughFinalized(t, retry)
	requireObservation(t, node, registry, commitment, original, policy.AnchorFinalized, "")
	requireObservation(t, node, registry, fresh, retry, policy.AnchorFinalized, "")
	for _, failed := range []receipt{repeated, altered, rotatedReplay} {
		requireObservation(t, node, registry, commitment, failed, policy.AnchorReverted, policy.ReasonTransactionFailed)
	}
	requireObservation(t, node, registry, fresh, revoked, policy.AnchorReverted, policy.ReasonTransactionFailed)
	requireAnchor(t, node, registry, commitment.CommitmentID, "latest", anchorValue(digest))
	requireAnchor(t, node, registry, fresh.CommitmentID, "latest", anchorValue(freshDigest))
}

func TestDomainIsolation(t *testing.T) {
	source := startChain(t, 31337)
	otherChain := startChain(t, 31338)
	registry := source.deploy(t)
	sameAddress := otherChain.deploy(t)
	if registry != sameAddress {
		t.Fatal("expected matching registry addresses to isolate the chain ID")
	}
	otherRegistry := source.deploy(t)
	if registry == otherRegistry {
		t.Fatal("expected distinct addresses to isolate the registry domain")
	}

	commitment := fixtureCommitment(t)
	digest := chainDigest(t, source.id, registry, commitment)
	source.setWriter(t, registry, source.writer, true)
	original := source.anchor(t, registry, source.writer, commitment.CommitmentID, digest)

	otherChain.setWriter(t, sameAddress, otherChain.writer, true)
	raw := rpc[string](t, source, "eth_getRawTransactionByHash", original.TransactionHash)
	var hash string
	err := otherChain.request("eth_sendRawTransaction", &hash, raw)
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "chain id") {
		t.Fatalf("expected signed source transaction to be rejected for chain ID, got hash %q and error %v", hash, err)
	}
	if found := rpc[*receipt](t, otherChain, "eth_getTransactionReceipt", original.TransactionHash); found != nil {
		t.Fatalf("foreign signed transaction has a destination receipt: %+v", found)
	}
	requireAnchor(t, otherChain, sameAddress, commitment.CommitmentID, "latest", emptyAnchor())

	source.setWriter(t, otherRegistry, source.writer, true)
	for _, target := range []struct {
		name     string
		node     chain
		registry string
	}{
		{"different registry", source, otherRegistry},
		{"different chain", otherChain, sameAddress},
	} {
		t.Run(target.name, func(t *testing.T) {
			expected := chainDigest(t, target.node.id, target.registry, commitment)
			if expected == digest {
				t.Fatal("foreign digest matches the pinned destination domain")
			}
			local := target.node.anchor(t, target.registry, target.node.writer, commitment.CommitmentID, expected)
			replay := target.node.anchor(t, target.registry, target.node.writer, commitment.CommitmentID, digest)
			requireFailed(t, replay)
			requireAnchor(t, target.node, target.registry, commitment.CommitmentID, replay.BlockNumber, anchorValue(expected))

			// An authorized writer can store an opaque digest under a fresh ID.
			fresh := commitment
			fresh.CommitmentID = strings.Repeat("f5", 32)
			foreignDigest := chainDigest(t, source.id, registry, fresh)
			foreign := target.node.anchor(t, target.registry, target.node.writer, fresh.CommitmentID, foreignDigest)
			if foreign.Status != "0x1" || len(foreign.Logs) != 1 || foreign.Logs[0].Data != anchorValue(foreignDigest) {
				t.Fatalf("expected a successful on-chain write of the foreign-domain digest: %+v", foreign)
			}
			target.node.mineThroughFinalized(t, foreign)
			requireObservation(t, target.node, target.registry, commitment, local, policy.AnchorFinalized, "")
			requireObservation(t, target.node, target.registry, commitment, replay, policy.AnchorReverted, policy.ReasonTransactionFailed)
			requireAnchor(t, target.node, target.registry, fresh.CommitmentID, "latest", anchorValue(foreignDigest))
			// The policy's digest conflict assigns no receipt state.
			requireObservation(t, target.node, target.registry, fresh, foreign, "", "")
		})
	}
	requireObservation(t, source, registry, commitment, original, policy.AnchorFinalized, "")
	requireAnchor(t, source, registry, commitment.CommitmentID, "latest", anchorValue(digest))
}

func TestLostCanonicalInclusion(t *testing.T) {
	node := startChain(t, 31337)
	registry := node.deploy(t)
	commitment := fixtureCommitment(t)
	digest := chainDigest(t, node.id, registry, commitment)
	node.setWriter(t, registry, node.writer, true)
	snapshot := rpc[string](t, node, "evm_snapshot")

	original := node.anchor(t, registry, node.writer, commitment.CommitmentID, digest)
	node.mineThroughFinalized(t, original)
	requireObservation(t, node, registry, commitment, original, policy.AnchorFinalized, "")

	if !rpc[bool](t, node, "evm_revert", snapshot) {
		t.Fatal("Anvil failed to restore the pre-inclusion snapshot")
	}
	// Replace the inclusion block with an empty block and advance the local head.
	rpc[any](t, node, "anvil_mine", "0x1")
	node.mineThroughFinalized(t, original)
	if found := rpc[*receipt](t, node, "eth_getTransactionReceipt", original.TransactionHash); found != nil {
		t.Fatalf("orphaned transaction still has a canonical receipt: %+v", found)
	}
	requireAnchor(t, node, registry, commitment.CommitmentID, "latest", emptyAnchor())
	requireObservation(t, node, registry, commitment, original, policy.AnchorReverted, policy.ReasonReorganized)
}

// observeReceipt exercises the CHAIN01/CHAIN07 receipt checks against one local
// node. Anvil's finalized tag supplies a controlled head for this test.
func observeReceipt(t *testing.T, node chain, registry string, commitment wire.AuditCommitmentV1, r receipt) (string, string) {
	t.Helper()
	canonical := rpc[block](t, node, "eth_getBlockByNumber", r.BlockNumber, false)
	if canonical.Hash == "" {
		return policy.AnchorUnverified, ""
	}
	if canonical.Hash != r.BlockHash {
		return policy.AnchorReverted, policy.ReasonReorganized
	}
	if r.Status == "0x0" {
		return policy.AnchorReverted, policy.ReasonTransactionFailed
	}

	digest := chainDigest(t, node.id, registry, commitment)
	event := signatureHash("Anchored(uint8,bytes32,bytes32)")
	if r.Status != "0x1" || r.To != registry || len(r.Logs) != 1 ||
		r.Logs[0].Address != registry || len(r.Logs[0].Topics) != 2 ||
		r.Logs[0].Topics[0] != event || r.Logs[0].Topics[1] != "0x"+commitment.CommitmentID {
		return policy.AnchorUnverified, ""
	}
	authData := selector("authorizedWriters(address)") + addressWord(r.From)
	if node.call(t, registry, authData, r.BlockNumber) != fmt.Sprintf("0x%064x", 1) {
		return policy.AnchorUnverified, ""
	}
	stored := node.call(t, registry, selector("anchors(bytes32)")+commitment.CommitmentID, r.BlockNumber)
	if stored != emptyAnchor() && stored != anchorValue(digest) {
		return "", ""
	}
	tx := rpc[struct{ Input string }](t, node, "eth_getTransactionByHash", r.TransactionHash)
	if stored != anchorValue(digest) || r.Logs[0].Data != anchorValue(digest) ||
		tx.Input != anchorCalldata(commitment.CommitmentID, digest) {
		return policy.AnchorUnverified, ""
	}
	finalized := rpc[block](t, node, "eth_getBlockByNumber", "finalized", false)
	if height(t, r.BlockNumber) > height(t, finalized.Number) {
		return policy.AnchorPending, ""
	}
	return policy.AnchorFinalized, ""
}

func requireObservation(t *testing.T, node chain, registry string, commitment wire.AuditCommitmentV1, r receipt, want, wantReason string) {
	t.Helper()
	got, reason := observeReceipt(t, node, registry, commitment, r)
	if got != want || reason != wantReason {
		t.Fatalf("transaction %s observation = (%s, %s), want (%s, %s)", r.TransactionHash, got, reason, want, wantReason)
	}
}

func requireFailed(t *testing.T, r receipt) {
	t.Helper()
	if r.Status != "0x0" || len(r.Logs) != 0 {
		t.Fatalf("expected a mined revert without logs, got %+v", r)
	}
}

func requireAnchor(t *testing.T, node chain, registry, id, at, want string) {
	t.Helper()
	if got := node.call(t, registry, selector("anchors(bytes32)")+id, at); got != want {
		t.Fatalf("anchors(%s) at %s = %s, want %s", id, at, got, want)
	}
}

func fixtureCommitment(t *testing.T) wire.AuditCommitmentV1 {
	t.Helper()
	data, err := os.ReadFile("../fixtures/commitment/v1-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		ID      string `json:"commitment_id"`
		Blinded string `json:"blinded_sha256"`
	}
	if err := json.Unmarshal(data, &vectors); err != nil || len(vectors) == 0 {
		t.Fatalf("read commitment vectors: %v", err)
	}
	return wire.AuditCommitmentV1{
		SchemaVersion:    wire.AuditCommitmentV1Version,
		CommitmentID:     vectors[0].ID,
		CommitmentSHA256: vectors[0].Blinded,
	}
}

func chainDigest(t *testing.T, chainID uint64, registry string, commitment wire.AuditCommitmentV1) string {
	t.Helper()
	digest, err := wire.ChainCommitmentSHA256V1(wire.ChainDomainV1{ChainID: chainID, RegistryAddress: registry}, commitment)
	if err != nil {
		t.Fatal(err)
	}
	return digest
}

func anchorValue(digest string) string {
	return fmt.Sprintf("0x%064x%s", 1, digest)
}

func emptyAnchor() string {
	return "0x" + strings.Repeat("0", 128)
}

func selector(signature string) string {
	return signatureHash(signature)[:10]
}

func signatureHash(signature string) string {
	h := sha3.NewLegacyKeccak256()
	h.Write([]byte(signature))
	return fmt.Sprintf("0x%x", h.Sum(nil))
}

func addressWord(address string) string {
	return strings.Repeat("0", 24) + strings.TrimPrefix(address, "0x")
}

func height(t *testing.T, hex string) uint64 {
	t.Helper()
	n, err := strconv.ParseUint(hex, 0, 64)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func startChain(t *testing.T, id uint64) chain {
	t.Helper()
	socket := filepath.Join(t.TempDir(), "node.ipc")
	cmd := exec.Command("anvil", "--host", "127.0.0.1", "--port", "0", "--ipc", socket,
		"--chain-id", strconv.FormatUint(id, 10), "--hardfork", "cancun", "--accounts", "3",
		"--slots-in-an-epoch", "2", "--no-mining", "--quiet")
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	node := chain{socket: socket, id: id}
	var actualID string
	for deadline := time.Now().Add(5 * time.Second); ; {
		err := node.request("eth_chainId", &actualID)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Anvil did not start: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if height(t, actualID) != id {
		t.Fatalf("Anvil chain ID = %s, want %d", actualID, id)
	}
	accounts := rpc[[]string](t, node, "eth_accounts")
	if len(accounts) != 3 {
		t.Fatalf("Anvil returned %d accounts, want 3", len(accounts))
	}
	node.admin, node.writer, node.newWriter = accounts[0], accounts[1], accounts[2]
	return node
}

func (node chain) deploy(t *testing.T) string {
	t.Helper()
	cmd := exec.Command("forge", "inspect", "AuditCommitmentRegistry", "bytecode")
	cmd.Dir = ".."
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("inspect registry bytecode: %v\n%s", err, out)
	}
	r := node.send(t, node.admin, "", strings.TrimSpace(string(out))+addressWord(node.admin))
	if r.Status != "0x1" || r.ContractAddress == "" {
		t.Fatalf("registry deployment failed: %+v", r)
	}
	return r.ContractAddress
}

func (node chain) setWriter(t *testing.T, registry, writer string, authorized bool) {
	t.Helper()
	flag := 0
	if authorized {
		flag = 1
	}
	data := selector("setWriter(address,bool)") + addressWord(writer) + fmt.Sprintf("%064x", flag)
	if r := node.send(t, node.admin, registry, data); r.Status != "0x1" {
		t.Fatalf("setWriter failed: %+v", r)
	}
}

func (node chain) anchor(t *testing.T, registry, writer, id, digest string) receipt {
	t.Helper()
	return node.send(t, writer, registry, anchorCalldata(id, digest))
}

func anchorCalldata(id, digest string) string {
	return selector("anchor(uint8,bytes32,bytes32)") + fmt.Sprintf("%064x", 1) + id + digest
}

func (node chain) send(t *testing.T, from, to, data string) receipt {
	t.Helper()
	// Explicit gas lets reverting transactions reach the chain without estimation.
	tx := map[string]string{"from": from, "data": data, "gas": "0x200000"}
	if to != "" {
		tx["to"] = to
	}
	hash := rpc[string](t, node, "eth_sendTransaction", tx)
	rpc[any](t, node, "anvil_mine", "0x1")
	r := rpc[*receipt](t, node, "eth_getTransactionReceipt", hash)
	if r == nil || r.TransactionHash != hash || r.BlockHash == "" || r.From != from || r.To != to {
		t.Fatalf("missing or mismatched mined receipt for %s: %+v", hash, r)
	}
	return *r
}

func (node chain) call(t *testing.T, registry, data, at string) string {
	t.Helper()
	return rpc[string](t, node, "eth_call", map[string]string{"to": registry, "data": data}, at)
}

func (node chain) mineThroughFinalized(t *testing.T, r receipt) {
	t.Helper()
	// With two slots per epoch, Anvil finalizes a block four blocks later.
	rpc[any](t, node, "anvil_mine", "0x4")
	finalized := rpc[block](t, node, "eth_getBlockByNumber", "finalized", false)
	if finalized.Number != r.BlockNumber {
		t.Fatalf("finalized head %s, want %s at the inclusion boundary", finalized.Number, r.BlockNumber)
	}
}

func rpc[T any](t *testing.T, node chain, method string, params ...any) T {
	t.Helper()
	var result T
	if err := node.request(method, &result, params...); err != nil {
		t.Fatalf("%s: %v", method, err)
	}
	return result
}

func (node chain) request(method string, result any, params ...any) error {
	conn, err := net.DialTimeout("unix", node.socket, time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	if params == nil {
		params = []any{}
	}
	request := map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
	if err := json.NewEncoder(conn).Encode(request); err != nil {
		return err
	}
	var response struct {
		Result json.RawMessage
		Error  *struct{ Message string }
	}
	if err := json.NewDecoder(conn).Decode(&response); err != nil {
		return err
	}
	if response.Error != nil {
		return fmt.Errorf("RPC error: %s", response.Error.Message)
	}
	return json.Unmarshal(response.Result, result)
}
