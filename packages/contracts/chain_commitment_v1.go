package contracts

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
)

const ChainCommitmentV1Prefix = "device-audit/evm-commitment/v1\x00"

// ChainDomainV1 comes from reviewed deployment configuration, never a manifest
// or a receipt. Chain IDs are limited to the release descriptor's uint64 range.
type ChainDomainV1 struct {
	ChainID         uint64
	RegistryAddress string
}

func (d ChainDomainV1) Validate() error {
	if d.ChainID == 0 || len(d.RegistryAddress) != 42 || d.RegistryAddress[:2] != "0x" || !fixedEnvelopeHex(d.RegistryAddress[2:], 20) || d.RegistryAddress == "0x0000000000000000000000000000000000000000" {
		return fmt.Errorf("invalid EVM commitment domain")
	}
	return nil
}

// ChainCommitmentBytesV1 wraps the CT09 blinded manifest commitment. Only the
// resulting SHA-256 and opaque ID are eligible for registry storage.
func ChainCommitmentBytesV1(d ChainDomainV1, c AuditCommitmentV1) ([]byte, error) {
	if err := d.Validate(); err != nil {
		return nil, err
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	out := append([]byte{}, []byte(ChainCommitmentV1Prefix)...)
	chain := make([]byte, 32)
	binary.BigEndian.PutUint64(chain[24:], d.ChainID)
	out = append(out, chain...)
	for _, value := range []string{d.RegistryAddress[2:], c.CommitmentID, c.CommitmentSHA256} {
		raw, _ := hex.DecodeString(value)
		out = append(out, raw...)
	}
	return out, nil
}

// ParseChainCommitmentBytesV1 accepts exactly the canonical fixed-width format
// and requires the externally configured domain, rejecting cross-domain input.
func ParseChainCommitmentBytesV1(raw []byte, expected ChainDomainV1) (AuditCommitmentV1, error) {
	if err := expected.Validate(); err != nil {
		return AuditCommitmentV1{}, err
	}
	n := len(ChainCommitmentV1Prefix)
	if len(raw) != n+116 || !bytes.Equal(raw[:n], []byte(ChainCommitmentV1Prefix)) {
		return AuditCommitmentV1{}, fmt.Errorf("noncanonical chain commitment bytes")
	}
	c := AuditCommitmentV1{SchemaVersion: AuditCommitmentV1Version, CommitmentID: hex.EncodeToString(raw[n+52 : n+84]), CommitmentSHA256: hex.EncodeToString(raw[n+84:])}
	canonical, err := ChainCommitmentBytesV1(expected, c)
	if err != nil || !bytes.Equal(raw, canonical) {
		return AuditCommitmentV1{}, fmt.Errorf("commitment domain mismatch")
	}
	return c, nil
}

func ChainCommitmentSHA256V1(d ChainDomainV1, c AuditCommitmentV1) (string, error) {
	raw, err := ChainCommitmentBytesV1(d, c)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}
