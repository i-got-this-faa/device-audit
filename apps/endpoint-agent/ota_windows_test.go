package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/internal/controller"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

const (
	otaHandoffVersion = "v1.3.0"
	otaNextVersion    = "v1.3.1"
)

func windowsReleaseKey(t *testing.T) []ed25519.PublicKey {
	t.Helper()
	key, err := hex.DecodeString(os.Getenv("DEVICE_AUDIT_OTA_TEST_RELEASE_KEY"))
	if err != nil || len(key) != ed25519.PublicKeySize {
		t.Fatal("OTA qualification requires the disposable release key")
	}
	return []ed25519.PublicKey{key}
}

func windowsAgentRelease(t *testing.T, dir, version string) *controller.AgentRelease {
	t.Helper()
	release, err := controller.LoadAgentRelease(dir, windowsReleaseKey(t), version)
	if err != nil || release == nil {
		t.Fatalf("load signed %s fixture: %v", version, err)
	}
	return release
}

// The elevated fixture starts with a downloaded package and a simulated
// controller confirmation. The actual updater changes the live SCM image.
func qualifyWindowsHandoff(t *testing.T, state, program, pkg string, receipt contracts.EnrollmentAcceptedV1, signer ed25519.PrivateKey) {
	t.Helper()
	release := windowsAgentRelease(t, pkg+"-agents", otaHandoffVersion).AgentReleaseV1
	const target = "windows-amd64"
	data, err := os.ReadFile(filepath.Join(pkg+"-agents", "endpoint-agent-"+target))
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
	const current = "v1.2.1"
	offer := contracts.AgentUpdateOfferV1{SchemaVersion: contracts.AgentUpdateOfferV1Version, AttemptID: strings.Repeat("a", 32), Release: release}
	u := agentUpdater{stateDir: state, current: current, target: target, trusted: windowsReleaseKey(t), authority: updateAuthority{receipt.DeploymentID, receipt.DeviceID, signer.Public().(ed25519.PublicKey)},
		install: windowsPackageInstaller(state, program, filepath.Join(os.Getenv("ProgramFiles"), "PowerShell", "7", "pwsh.exe"))}
	u.call = func(_ context.Context, path string, body []byte) (int, []byte, bool) {
		var check contracts.AgentUpdateCheckV1
		if path != contracts.AgentUpdatePathV1 || json.Unmarshal(body, &check) != nil || check.Validate() != nil || check.Installing != offer.AttemptID {
			t.Fatal("missing final approval check")
		}
		confirmed := offer
		confirmed.Permit = contracts.SignAgentInstall(signer, time.Now(), receipt.DeploymentID, receipt.DeviceID, target, current, offer.AttemptID, release.Signature)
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

// OfferAgentUpdate approves the served release for the fixture device.
func (r *upgradeMeshRepository) OfferAgentUpdate(_ context.Context, _ string, check contracts.AgentUpdateCheckV1, release *controller.AgentRelease) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.updateFailure = check.Failure
	if release == nil || check.Failure != nil || check.Version != otaHandoffVersion {
		return "", nil
	}
	r.permitted = r.permitted || check.Installing != ""
	return strings.Repeat("b", 32), nil
}

// qualifyWindowsSelfUpdate waits for the installed service to find, download
// and install the next release with its own restricted token. The service
// makes its first check up to two minutes after it starts.
func qualifyWindowsSelfUpdate(t *testing.T, repo *upgradeMeshRepository, reported func() string, committed func() bool) {
	t.Helper()
	waitFor(t, "the service to update itself", 6*time.Minute, func() bool {
		repo.mu.Lock()
		failure, permitted := repo.updateFailure, repo.permitted
		repo.mu.Unlock()
		if failure != nil {
			t.Fatalf("the service reported a failed update: %s", failure.Reason)
		}
		return permitted && reported() == otaNextVersion && committed()
	})
}
