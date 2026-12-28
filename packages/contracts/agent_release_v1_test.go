package contracts

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func signedAgentRelease(t *testing.T, key ed25519.PrivateKey) AgentReleaseV1 {
	t.Helper()
	id, err := SigningKeyIDV1(key.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	r := AgentReleaseV1{SchemaVersion: AgentReleaseV1Version, Version: "v1.3.0", SourceCommit: strings.Repeat("a", 40), SigningKeyID: id, Agents: []AgentReleaseFileV1{
		{Target: "linux-amd64", SHA256: strings.Repeat("1", 64), Size: 22_000_000}, {Target: "linux-arm64", SHA256: strings.Repeat("2", 64), Size: 21_000_000},
	}}
	message, err := r.SigningBytes()
	if err != nil {
		t.Fatal(err)
	}
	r.Signature = hex.EncodeToString(ed25519.Sign(key, message))
	return r
}

func TestAgentReleaseSignatureBindsEveryField(t *testing.T) {
	public, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	next, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	release := signedAgentRelease(t, key)
	// Two trusted keys allow a key change.
	if err := release.Verify([]ed25519.PublicKey{next, public}); err != nil {
		t.Fatal(err)
	}
	if err := release.Verify([]ed25519.PublicKey{next}); !errors.Is(err, ErrUntrustedAgentRelease) {
		t.Errorf("other key: %v", err)
	}
	if err := release.Verify(nil); !errors.Is(err, ErrUntrustedAgentRelease) {
		t.Errorf("no key: %v", err)
	}
	for name, change := range map[string]func(*AgentReleaseV1){
		"version": func(r *AgentReleaseV1) { r.Version = "v9.0.0" },
		"commit":  func(r *AgentReleaseV1) { r.SourceCommit = strings.Repeat("b", 40) },
		"digest":  func(r *AgentReleaseV1) { r.Agents[0].SHA256 = strings.Repeat("3", 64) },
		"size":    func(r *AgentReleaseV1) { r.Agents[0].Size++ },
		"target":  func(r *AgentReleaseV1) { r.Agents[0].Target = "darwin-amd64" },
		"removed": func(r *AgentReleaseV1) { r.Agents = r.Agents[:1] },
	} {
		changed := signedAgentRelease(t, key)
		change(&changed)
		if err := changed.Verify([]ed25519.PublicKey{public}); !errors.Is(err, ErrUntrustedAgentRelease) {
			t.Errorf("%s: %v", name, err)
		}
	}

	data, err := json.Marshal(release)
	if err != nil {
		t.Fatal(err)
	}
	var decoded AgentReleaseV1
	if err := json.Unmarshal(data, &decoded); err != nil || decoded.Verify([]ed25519.PublicKey{public}) != nil {
		t.Fatalf("round trip: %v", err)
	}
	if json.Unmarshal([]byte(strings.Replace(string(data), `"size"`, `"extra":1,"size"`, 1)), &decoded) == nil {
		t.Error("accepted an unknown field")
	}
}

func TestAgentReleaseRefusesAmbiguousLists(t *testing.T) {
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*AgentReleaseV1){
		"development build": func(r *AgentReleaseV1) { r.Version = "v1.3.0-5-gabcdef0" },
		"no version prefix": func(r *AgentReleaseV1) { r.Version = "1.3.0" },
		"no agents":         func(r *AgentReleaseV1) { r.Agents = nil },
		"duplicate target":  func(r *AgentReleaseV1) { r.Agents[1].Target = r.Agents[0].Target },
		"unsorted":          func(r *AgentReleaseV1) { r.Agents[0], r.Agents[1] = r.Agents[1], r.Agents[0] },
		"path in target":    func(r *AgentReleaseV1) { r.Agents[0].Target = "linux-amd64/../x" },
		"empty file":        func(r *AgentReleaseV1) { r.Agents[0].Size = 0 },
		"too large":         func(r *AgentReleaseV1) { r.Agents[0].Size = MaxAgentBytesV1 + 1 },
	} {
		r := signedAgentRelease(t, key)
		change(&r)
		if _, err := r.SigningBytes(); !errors.Is(err, ErrInvalidAgentRelease) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
