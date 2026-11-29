//go:build chain_integration

package integration

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/contracts/policy"
	"github.com/i-got-this-faa/device-audit/packages/audit"
	"github.com/i-got-this-faa/device-audit/packages/audit/audittest"
)

// CHAIN03 #52: the durable Anchorer against a disposable Anvil chain, using
// the production JSON-RPC chain client and the eth_signTransaction signer.
// Anvil holds the writer key here, standing in for the signing service.
func TestDurableAnchorerSubmitsThroughRPCAndSigner(t *testing.T) {
	node, endpoint := startHTTPChain(t, 31337)
	registry := node.deploy(t)
	node.setWriter(t, registry, node.writer, true)
	commitment := fixtureCommitment(t)

	rpcClient, err := audit.NewJSONRPC(endpoint, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	chainClient := audit.NewEVMChain(rpcClient, node.id)
	code, err := chainClient.CodeKeccak256(ctx, registry)
	if err != nil {
		t.Fatal(err)
	}
	descriptor := localDescriptor(t, registry, code, node.admin, node.writer)
	deployment, err := audit.DeploymentFromDescriptor(descriptor)
	if err != nil {
		t.Fatal(err)
	}
	store := audittest.NewMemoryAnchorStore()
	actor := audit.AnchorActor{Issuer: "https://id.example.test", Subject: "admin:chain"}
	newAnchorer := func(chain audit.AnchorChain, signer audit.TransactionSigner) *audit.DurableAnchorer {
		t.Helper()
		a, err := audit.NewDurableAnchorer(deployment, store, chain, signer)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	signer := audit.NewRPCSigner(rpcClient)

	// 1. A fee ceiling below the real quote refuses before signing.
	low := deployment
	low.MaxTotalFeeWei = big.NewInt(1)
	lowAnchorer, err := audit.NewDurableAnchorer(low, store, chainClient, signer)
	if err != nil {
		t.Fatal(err)
	}
	refused, err := lowAnchorer.Submit(ctx, commitment, actor)
	var refusal *audit.AnchorRefusal
	if !errors.As(err, &refusal) || refusal.Outcome != audit.AnchorOutcomeFeeCeilingExceeded || refused.TransactionReference != nil {
		t.Fatalf("fee refusal: %+v err=%v", refused, err)
	}
	if pending := rpc[string](t, node, "eth_getTransactionCount", node.writer, "pending"); pending != "0x0" {
		t.Fatalf("a refused request reached the chain, writer nonce %s", pending)
	}

	// 2. The broadcast is lost after signing; the signed bytes are retained.
	lost := newAnchorer(droppingChain{chainClient}, signer)
	status, err := lost.Submit(ctx, commitment, actor)
	if err == nil || status.RequestID != refused.RequestID || status.TransactionReference == nil || status.LastOutcome != audit.AnchorOutcomeBroadcastUnknown {
		t.Fatalf("lost broadcast: %+v err=%v", status, err)
	}
	stored := store.Transactions()
	if len(stored) != 1 || stored[0].Nonce != 0 {
		t.Fatalf("stored transactions %+v", stored)
	}

	// 3. A restarted adapter rebroadcasts exactly those bytes; it never re-signs.
	restarted := newAnchorer(chainClient, failingSigner{})
	if err := restarted.Resume(ctx); err != nil {
		t.Fatal(err)
	}
	rpc[any](t, node, "anvil_mine", "0x1")
	r := rpc[*receipt](t, node, "eth_getTransactionReceipt", stored[0].Hash)
	if r == nil || r.Status != "0x1" || r.From != node.writer || r.To != registry || len(r.Logs) != 1 {
		t.Fatalf("anchor receipt %+v", r)
	}
	c := chainDigest(t, node.id, registry, commitment)
	if got := r.Logs[0]; got.Topics[0] != signatureHash("Anchored(uint8,bytes32,bytes32)") || got.Topics[1] != "0x"+commitment.CommitmentID ||
		got.Data != "0x"+fmt.Sprintf("%064x", 1)+c {
		t.Fatalf("Anchored event %+v", got)
	}
	requireAnchor(t, node, registry, commitment.CommitmentID, "latest", anchorValue(c))
	used := rpc[struct{ GasUsed, EffectiveGasPrice string }](t, node, "eth_getTransactionReceipt", stored[0].Hash)
	t.Logf("local Anvil anchor: gas used %d, effective gas price %d wei, reserved worst case %s wei, signed size %d bytes",
		height(t, used.GasUsed), height(t, used.EffectiveGasPrice), stored[0].ReservedFeeWei, len(stored[0].Raw))

	// 4. A duplicate request returns the same identifiers and sends nothing.
	repeat, err := restarted.Submit(ctx, commitment, actor)
	if err != nil || repeat.RequestID != refused.RequestID || *repeat.TransactionReference != stored[0].TransactionReference || repeat.AnchorState != policy.AnchorPending {
		t.Fatalf("repeat: %+v err=%v", repeat, err)
	}
	if n := rpc[string](t, node, "eth_getTransactionCount", node.writer, "pending"); n != "0x1" {
		t.Fatalf("duplicate spent another nonce: %s", n)
	}
	if got := strings.Join(outcomeNames(store.Outcomes(refused.RequestID)), ","); got != "fee_ceiling_exceeded,signed,broadcast_unknown,broadcast" {
		t.Fatalf("attempts %s", got)
	}

	// 5. A fresh request for an ID that is already on-chain is refused before signing.
	fresh := audittest.NewMemoryAnchorStore()
	other, err := audit.NewDurableAnchorer(deployment, fresh, chainClient, failingSigner{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Submit(ctx, commitment, actor); !errors.As(err, &refusal) || refusal.Outcome != audit.AnchorOutcomeAlreadyAnchored {
		t.Fatalf("already anchored: %v", err)
	}

	// 6. A revoked writer stops submission before signing.
	node.setWriter(t, registry, node.writer, false)
	second := commitment
	second.CommitmentID = strings.Repeat("e4", 32)
	if _, err := newAnchorer(chainClient, failingSigner{}).Submit(ctx, second, actor); !errors.As(err, &refusal) || refusal.Outcome != audit.AnchorOutcomeDeploymentUnverified {
		t.Fatalf("revoked writer: %v", err)
	}
}

func outcomeNames(outcomes []audit.AnchorOutcome) []string {
	names := make([]string, len(outcomes))
	for i, o := range outcomes {
		names[i] = string(o)
	}
	return names
}

type droppingChain struct{ audit.AnchorChain }

func (droppingChain) SendRawTransaction(context.Context, []byte) (string, error) {
	return "", errors.New("connection reset")
}

type failingSigner struct{}

func (failingSigner) SignAnchorCall(context.Context, audit.AnchorCall) ([]byte, error) {
	return nil, errors.New("a resumed or refused request must not be signed")
}

func localDescriptor(t *testing.T, registry, code, admin, writer string) policy.Descriptor {
	t.Helper()
	str := func(s string) *string { return &s }
	d := policy.Descriptor{PolicyVersion: policy.PolicyVersion, AdapterID: policy.LocalAdapterID, Environment: "local", ChainID: 31337, Enabled: true,
		ContractAddress: str(registry), RuntimeCodeKeccak256: str(code), DeploymentTransactionHash: str("0x" + strings.Repeat("01", 32)),
		DeploymentBlockHash: str("0x" + strings.Repeat("02", 32)), AdministratorMultisig: str(admin), AdministratorThreshold: policy.AdministratorThreshold,
		AdministratorOwnerCount: policy.AdministratorOwners, WriterAddress: str(writer), SignerServiceReference: str("signer:local-anvil"),
		TrustedVerifierReference: str("verifier:local-anvil"), IndependentRPCReference: str("rpc:local-anvil"), Finality: policy.FinalityRule,
		MaxTotalFeeWei: policy.MaxTransactionFeeWei, Rolling24hFeeBudgetWei: policy.MaxDailyFeeWei}
	if err := d.Validate(); err != nil {
		t.Fatal(err)
	}
	return d
}

// startHTTPChain is startChain with a known loopback HTTP port, so the
// production JSON-RPC client can reach the node.
func startHTTPChain(t *testing.T, id uint64) (chain, string) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	socket := filepath.Join(t.TempDir(), "node.ipc")
	cmd := exec.Command("anvil", "--host", "127.0.0.1", "--port", strconv.Itoa(port), "--ipc", socket,
		"--chain-id", strconv.FormatUint(id, 10), "--hardfork", "cancun", "--accounts", "3",
		"--slots-in-an-epoch", "2", "--no-mining", "--quiet",
		// A Base-like L2 base fee keeps the real quote under the selected ceiling.
		"--base-fee", "1000000")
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
		if err := node.request("eth_chainId", &actualID); err == nil {
			break
		} else if time.Now().After(deadline) {
			t.Fatalf("Anvil did not start: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	accounts := rpc[[]string](t, node, "eth_accounts")
	if len(accounts) != 3 {
		t.Fatalf("Anvil returned %d accounts", len(accounts))
	}
	node.admin, node.writer, node.newWriter = accounts[0], accounts[1], accounts[2]
	return node, fmt.Sprintf("http://127.0.0.1:%d", port)
}
