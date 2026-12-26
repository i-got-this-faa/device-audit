package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// The elevated fixture starts with a downloaded package and a simulated
// controller confirmation. The actual updater changes the live SCM image.
func qualifyWindowsHandoff(t *testing.T, state, program, pkg string, receipt contracts.EnrollmentAcceptedV1, controller ed25519.PrivateKey) {
	t.Helper()
	data, err := os.ReadFile(pkg + ".zip")
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(state, updateDownloadDir)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, updateAgentFile), data, 0600); err != nil {
		t.Fatal(err)
	}
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	id, err := contracts.SigningKeyIDV1(pub)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(data)
	const target = "windows-amd64"
	const current = "v1.2.1"
	release := contracts.AgentReleaseV1{SchemaVersion: contracts.AgentReleaseV1Version, Version: "v1.3.0", SourceCommit: os.Getenv("DEVICE_AUDIT_INSTALLER_TEST_COMMIT"), SigningKeyID: id,
		Agents: []contracts.AgentReleaseFileV1{{Target: target, Size: int64(len(data)), SHA256: hex.EncodeToString(digest[:])}}}
	message, err := release.SigningBytes()
	if err != nil {
		t.Fatal(err)
	}
	release.Signature = hex.EncodeToString(ed25519.Sign(key, message))
	offer := contracts.AgentUpdateOfferV1{SchemaVersion: contracts.AgentUpdateOfferV1Version, AttemptID: strings.Repeat("a", 32), Release: release}
	u := agentUpdater{stateDir: state, current: current, target: target, trusted: []ed25519.PublicKey{pub}, authority: updateAuthority{receipt.DeploymentID, receipt.DeviceID, controller.Public().(ed25519.PublicKey)},
		install: windowsPackageInstaller(state, program, filepath.Join(os.Getenv("ProgramFiles"), "PowerShell", "7", "pwsh.exe"))}
	u.call = func(_ context.Context, path string, body []byte) (int, []byte, bool) {
		var check contracts.AgentUpdateCheckV1
		if path != contracts.AgentUpdatePathV1 || json.Unmarshal(body, &check) != nil || check.Validate() != nil || check.Installing != offer.AttemptID {
			t.Fatal("missing final approval check")
		}
		confirmed := offer
		confirmed.Permit = contracts.SignAgentInstall(controller, time.Now(), receipt.DeploymentID, receipt.DeviceID, target, current, offer.AttemptID, release.Signature)
		response, err := json.Marshal(confirmed)
		if err != nil {
			t.Fatal(err)
		}
		return http.StatusOK, response, true
	}
	if err := u.prepare(t.Context(), &offer); err != nil {
		t.Fatal(err)
	}
}
