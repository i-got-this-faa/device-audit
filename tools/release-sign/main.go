// Command release-sign writes the signed agent-release.json for a directory of
// endpoint-agent-<os>-<arch> binaries. The release workflow runs it with the
// PKCS #8 PEM private key in RELEASE_SIGNING_KEY.
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/i-got-this-faa/device-audit/internal/releasekeys"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

func main() {
	dir := flag.String("dir", "", "directory with the endpoint-agent-<os>-<arch> binaries")
	version := flag.String("version", "", "release tag, such as v1.3.0")
	commit := flag.String("commit", "", "full source commit")
	flag.Parse()
	if err := run(*dir, *version, *commit, os.Getenv("RELEASE_SIGNING_KEY"), releasekeys.Trusted()); err != nil {
		fmt.Fprintln(os.Stderr, "release-sign:", err)
		os.Exit(1)
	}
}

func run(dir, version, commit, keyPEM string, trusted []ed25519.PublicKey) error {
	block, _ := pem.Decode([]byte(keyPEM))
	if block == nil {
		return errors.New("RELEASE_SIGNING_KEY is not a PEM private key")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	key, ok := parsed.(ed25519.PrivateKey)
	if err != nil || !ok {
		return errors.New("RELEASE_SIGNING_KEY is not an Ed25519 PKCS #8 key")
	}
	keyID, err := contracts.SigningKeyIDV1(key.Public().(ed25519.PublicKey))
	if err != nil {
		return err
	}
	release := contracts.AgentReleaseV1{SchemaVersion: contracts.AgentReleaseV1Version, Version: version, SourceCommit: commit, SigningKeyID: keyID}
	files, err := filepath.Glob(filepath.Join(dir, "endpoint-agent-*"))
	if err != nil {
		return err
	}
	for _, path := range files {
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		release.Agents = append(release.Agents, contracts.AgentReleaseFileV1{
			Target: strings.TrimPrefix(filepath.Base(path), "endpoint-agent-"), SHA256: hex.EncodeToString(sum[:]), Size: int64(len(data))})
	}
	slices.SortFunc(release.Agents, func(a, b contracts.AgentReleaseFileV1) int { return strings.Compare(a.Target, b.Target) })
	message, err := release.SigningBytes()
	if err != nil {
		return err
	}
	release.Signature = hex.EncodeToString(ed25519.Sign(key, message))
	if err := release.Verify(trusted); err != nil {
		return fmt.Errorf("the tagged agents do not trust the signing key: %w", err)
	}
	data, err := json.MarshalIndent(release, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "agent-release.json"), append(data, '\n'), 0o644)
}
