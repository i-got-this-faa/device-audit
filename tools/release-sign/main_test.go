package main

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

func TestSignOnlyWithKeyTrustedByAgents(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	secret := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	dir := t.TempDir()
	for _, target := range []string{"windows-amd64", "linux-amd64"} {
		if err := os.WriteFile(filepath.Join(dir, "endpoint-agent-"+target), []byte(target), 0600); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(dir, "agent-release.json")
	commit := strings.Repeat("b", 40)
	if err := run(dir, "v1.3.0", commit, secret, nil); !errors.Is(err, contracts.ErrUntrustedAgentRelease) {
		t.Fatalf("untrusted key: %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("published untrusted manifest")
	}
	trusted := []ed25519.PublicKey{pub}
	if err := run(dir, "v1.3.0", commit, secret, trusted); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var release contracts.AgentReleaseV1
	if err := json.Unmarshal(data, &release); err != nil {
		t.Fatal(err)
	}
	if err := release.Verify(trusted); err != nil || len(release.Agents) != 2 || release.Agents[1].Target != "windows-amd64" {
		t.Fatalf("invalid signed manifest: %+v %v", release, err)
	}
}
