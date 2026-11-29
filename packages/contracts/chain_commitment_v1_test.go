package contracts

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestChainCommitmentVectors(t *testing.T) {
	raw, err := os.ReadFile("../../contracts/fixtures/commitment/v1-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Name    string
		ChainID uint64 `json:"chain_id"`
		Address string `json:"registry_address"`
		ID      string `json:"commitment_id"`
		Blinded string `json:"blinded_sha256"`
		Encoded string `json:"encoded_hex"`
		Digest  string `json:"chain_sha256"`
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors) != 3 {
		t.Fatal("expected three domain vectors")
	}
	auditRaw, err := os.ReadFile("fixtures/audit/v1-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var audit struct {
		Vectors []struct {
			Name    string
			Payload json.RawMessage
		}
	}
	if err := json.Unmarshal(auditRaw, &audit); err != nil {
		t.Fatal(err)
	}
	var manifestCommitment AuditCommitmentV1
	for _, v := range audit.Vectors {
		if v.Name == "signed_manifest" {
			var m AuditManifestV1
			if err := json.Unmarshal(v.Payload, &m); err != nil {
				t.Fatal(err)
			}
			manifestCommitment, err = m.Commitment()
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, v := range vectors {
		t.Run(v.Name, func(t *testing.T) {
			if manifestCommitment.CommitmentID != v.ID || manifestCommitment.CommitmentSHA256 != v.Blinded {
				t.Fatal("signed manifest binding mismatch")
			}
			d := ChainDomainV1{v.ChainID, v.Address}
			c := AuditCommitmentV1{AuditCommitmentV1Version, v.ID, v.Blinded}
			encoded, err := ChainCommitmentBytesV1(d, c)
			if err != nil || hex.EncodeToString(encoded) != v.Encoded {
				t.Fatalf("encoding: %x %v", encoded, err)
			}
			digest, err := ChainCommitmentSHA256V1(d, c)
			if err != nil || digest != v.Digest {
				t.Fatalf("digest: %s %v", digest, err)
			}
			parsed, err := ParseChainCommitmentBytesV1(encoded, d)
			if err != nil || parsed != c {
				t.Fatal("round trip", err)
			}
			for _, other := range []ChainDomainV1{{d.ChainID + 1, d.RegistryAddress}, {d.ChainID, "0x" + strings.Repeat("33", 20)}} {
				if _, err := ParseChainCommitmentBytesV1(encoded, other); err == nil {
					t.Fatal("cross-domain accepted")
				}
			}
			for _, bad := range [][]byte{encoded[:len(encoded)-1], append(append([]byte{}, encoded...), 0), []byte(v.Encoded), append([]byte("device-audit/evm-commitment/v2\x00"), encoded[len(ChainCommitmentV1Prefix):]...)} {
				if _, err := ParseChainCommitmentBytesV1(bad, d); err == nil {
					t.Fatal("ambiguous encoding accepted")
				}
			}
			high := append([]byte{}, encoded...)
			high[len(ChainCommitmentV1Prefix)] = 1
			if _, err := ParseChainCommitmentBytesV1(high, d); err == nil {
				t.Fatal("overflow chain accepted")
			}
		})
	}
	for _, d := range []ChainDomainV1{{0, "0x" + strings.Repeat("11", 20)}, {8453, "0x" + strings.Repeat("00", 20)}, {8453, "0x" + strings.Repeat("AA", 20)}, {8453, "11"}} {
		if d.Validate() == nil {
			t.Fatal("invalid domain accepted")
		}
	}
}

func TestChainCommitmentBindsOpaqueFields(t *testing.T) {
	d := ChainDomainV1{8453, "0x" + strings.Repeat("11", 20)}
	c := AuditCommitmentV1{AuditCommitmentV1Version, strings.Repeat("22", 32), strings.Repeat("33", 32)}
	original, err := ChainCommitmentSHA256V1(d, c)
	if err != nil {
		t.Fatal(err)
	}
	for _, changed := range []AuditCommitmentV1{{AuditCommitmentV1Version, strings.Repeat("44", 32), c.CommitmentSHA256}, {AuditCommitmentV1Version, c.CommitmentID, strings.Repeat("55", 32)}} {
		got, err := ChainCommitmentSHA256V1(d, changed)
		if err != nil || got == original {
			t.Fatal("opaque field not bound", err)
		}
	}
	for _, bad := range []AuditCommitmentV1{{"v2", c.CommitmentID, c.CommitmentSHA256}, {AuditCommitmentV1Version, "0x" + c.CommitmentID, c.CommitmentSHA256}, {AuditCommitmentV1Version, c.CommitmentID, strings.Repeat("AA", 32)}, {AuditCommitmentV1Version, "hostname", c.CommitmentSHA256}} {
		if _, err := ChainCommitmentBytesV1(d, bad); err == nil {
			t.Fatal("noncanonical public input accepted")
		}
	}
}
