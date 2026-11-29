// These independent fixed-layout contract-side fixtures are not an EVM runtime.
package encoding_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	wire "github.com/i-got-this-faa/device-audit/packages/contracts"
)

func TestContractAdapterAgreement(t *testing.T) {
	raw, err := os.ReadFile("../fixtures/commitment/v1-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var rows []struct {
		Chain   uint64 `json:"chain_id"`
		Address string `json:"registry_address"`
		ID      string `json:"commitment_id"`
		Blinded string `json:"blinded_sha256"`
		Encoded string `json:"encoded_hex"`
		Digest  string `json:"chain_sha256"`
	}
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 {
		t.Fatal("expected three domain vectors")
	}
	seen := map[string]bool{}
	for _, v := range rows {
		// Equivalent to Solidity abi.encodePacked(prefix, uint256(chainid),
		// address(this), bytes32(id), bytes32(blinded)). No dynamic input fields.
		chain := make([]byte, 32)
		n := v.Chain
		for i := 31; n > 0; i-- {
			chain[i] = byte(n)
			n >>= 8
		}
		pre := append([]byte("device-audit/evm-commitment/v1\x00"), chain...)
		for _, s := range []string{v.Address[2:], v.ID, v.Blinded} {
			b, e := hex.DecodeString(s)
			if e != nil {
				t.Fatal(e)
			}
			pre = append(pre, b...)
		}
		sum := sha256.Sum256(pre)
		if seen[hex.EncodeToString(sum[:])] {
			t.Fatal("cross-domain digest collision in fixtures")
		}
		seen[hex.EncodeToString(sum[:])] = true
		// ABI address padding is an ambiguous alternative and must not verify.
		padded := append([]byte{}, pre[:len("device-audit/evm-commitment/v1\x00")+32]...)
		padded = append(padded, make([]byte, 12)...)
		padded = append(padded, pre[len("device-audit/evm-commitment/v1\x00")+32:]...)
		if sha256.Sum256(padded) == sum {
			t.Fatal("ABI-padded encoding accepted")
		}
		if hex.EncodeToString(pre) != v.Encoded || hex.EncodeToString(sum[:]) != v.Digest {
			t.Fatal("contract vector mismatch")
		}
		c := wire.AuditCommitmentV1{SchemaVersion: wire.AuditCommitmentV1Version, CommitmentID: v.ID, CommitmentSHA256: v.Blinded}
		got, e := wire.ChainCommitmentSHA256V1(wire.ChainDomainV1{ChainID: v.Chain, RegistryAddress: v.Address}, c)
		if e != nil || got != hex.EncodeToString(sum[:]) {
			t.Fatal("adapter disagreement", e)
		}
	}
}
