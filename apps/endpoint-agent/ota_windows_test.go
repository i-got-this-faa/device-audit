package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/i-got-this-faa/device-audit/internal/controller"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"golang.org/x/sys/windows"
)

const (
	otaHandoffVersion = "v1.3.0"
	otaNextVersion    = "v1.3.1"
)

var (
	otaInterruptedAttempt = strings.Repeat("c", 32)
	otaFinalAttempt       = strings.Repeat("b", 32)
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

// OfferAgentUpdate approves the served release for the fixture device, and
// like the controller does not repeat an attempt that failed.
func (r *upgradeMeshRepository) OfferAgentUpdate(_ context.Context, _ string, check contracts.AgentUpdateCheckV1, release *controller.AgentRelease) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.updateFailure = check.Failure
	if release == nil || check.Version != otaHandoffVersion || check.Failure != nil && check.Failure.AttemptID == r.attempt {
		return "", nil
	}
	r.permitted = r.permitted || check.Installing == r.attempt
	return r.attempt, nil
}

// startAttempt offers a new attempt.
func (r *upgradeMeshRepository) startAttempt(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.attempt, r.permitted, r.updateFailure = id, false, nil
}

// failed returns the reported reason for the current attempt.
func (r *upgradeMeshRepository) failed() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.updateFailure == nil || r.updateFailure.AttemptID != r.attempt {
		return ""
	}
	return r.updateFailure.Reason
}

// backgroundUpdater returns the PowerShell process that the service started.
func backgroundUpdater(t *testing.T) uint32 {
	t.Helper()
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(snapshot)
	agents, shells := map[uint32]bool{}, map[uint32]uint32{}
	entry := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	for err = windows.Process32First(snapshot, &entry); err == nil; err = windows.Process32Next(snapshot, &entry) {
		switch strings.ToLower(windows.UTF16ToString(entry.ExeFile[:])) {
		case "endpoint-agent.exe":
			agents[entry.ProcessID] = true
		case "pwsh.exe":
			shells[entry.ProcessID] = entry.ParentProcessID
		}
	}
	for shell, parent := range shells {
		if agents[parent] {
			return shell
		}
	}
	return 0
}

// qualifyWindowsInterruptedUpdate ends the updater as a power cut would, just
// after it commits to the change. It then runs the startup task in place of a
// boot, which must restore the prior agent without an administrator.
func qualifyWindowsInterruptedUpdate(t *testing.T, repo *upgradeMeshRepository, program string, restored func() bool, stop func()) {
	t.Helper()
	enableFixturePrivilege(t, "SeDebugPrivilege")
	var updater uint32
	waitFor(t, "the service to start an update", 4*time.Minute, func() bool {
		if reason := repo.failed(); reason != "" {
			t.Fatalf("the update to interrupt failed first: %s", reason)
		}
		updater = backgroundUpdater(t)
		return updater != 0
	})
	process, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, updater)
	if err != nil {
		t.Fatalf("open the background updater: %v", err)
	}
	defer windows.CloseHandle(process)
	journal := filepath.Join(program, "upgrade-pending.json")
	for deadline := time.Now().Add(2 * time.Minute); ; time.Sleep(time.Millisecond) {
		if _, err := os.Stat(journal); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the update did not write its journal")
		}
	}
	if err := windows.TerminateProcess(process, 1); err != nil {
		t.Fatalf("interrupt the update: %v", err)
	}
	if _, err := windows.WaitForSingleObject(process, 10_000); err != nil {
		t.Fatal(err)
	}
	stop()
	if _, err := os.Stat(journal); err != nil {
		t.Fatalf("the update finished before the interruption: %v", err)
	}

	pwsh := func(script string) ([]byte, error) {
		return exec.Command("pwsh", "-NoProfile", "-NonInteractive", "-Command", script).CombinedOutput()
	}
	if out, err := pwsh(`$ErrorActionPreference = 'Stop'
$task = Get-ScheduledTask -TaskName DeviceAuditUpdateRecovery
if ($task.Triggers.Count -ne 1 -or $task.Triggers[0].CimClass.CimClassName -ne 'MSFT_TaskBootTrigger') { throw 'The recovery task does not run at startup.' }
$dir = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'DeviceAudit\update-recovery'
if ((Get-Acl -LiteralPath $dir).GetSecurityDescriptorSddlForm('Access') -cne 'D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)') {
    throw 'Recovery directory is not private.'
}
foreach ($name in 'Start-AgentUpdate.ps1', 'Update-DeviceAudit.ps1', 'Distribution.ps1') {
    $acl = Get-Acl -LiteralPath (Join-Path $dir $name)
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($rule.IdentityReference.Value -notin 'S-1-5-18', 'S-1-5-32-544') { throw "Unexpected access to $name" }
    }
}
$task | Start-ScheduledTask`); err != nil {
		t.Fatalf("start the recovery task: %v %s", err, out)
	}
	waitFor(t, "the startup task to restore the prior agent", 2*time.Minute, func() bool {
		_, err := os.Stat(journal)
		return errors.Is(err, os.ErrNotExist) && restored()
	})
	waitFor(t, "the recovery task to remove itself", time.Minute, func() bool {
		_, err := os.Stat(filepath.Join(program, "update-recovery"))
		return errors.Is(err, os.ErrNotExist) && !recoveryTaskExists()
	})
	if out, err := pwsh(`$s = Get-Service DeviceAuditEndpoint; "$($s.Status) $($s.StartType)"`); err != nil || strings.TrimSpace(string(out)) != "Running Automatic" {
		t.Fatalf("recovery left the service %s (%v)", out, err)
	}
	waitFor(t, "the restored agent to report the interruption", 4*time.Minute, func() bool {
		return repo.failed() == contracts.AgentUpdateInterrupted
	})
	t.Log("a startup task restored the prior agent after an interrupted update and the agent reported it")

	// The next regular check is ten minutes away. A new start checks sooner.
	repo.startAttempt(otaFinalAttempt)
	if out, err := pwsh("Restart-Service DeviceAuditEndpoint -ErrorAction Stop"); err != nil {
		t.Fatalf("restart: %v %s", err, out)
	}
}

func recoveryTaskExists() bool {
	return exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "schtasks.exe"), "/query", "/tn", "DeviceAuditUpdateRecovery").Run() == nil
}

// qualifyWindowsSelfUpdate waits for the installed service to find, download
// and install the next release with its own restricted token. The service
// makes its first check up to two minutes after it starts.
func qualifyWindowsSelfUpdate(t *testing.T, repo *upgradeMeshRepository, reported func() string, committed func() bool) {
	t.Helper()
	waitFor(t, "the service to update itself", 6*time.Minute, func() bool {
		if reason := repo.failed(); reason != "" {
			t.Fatalf("the service reported a failed update: %s", reason)
		}
		repo.mu.Lock()
		permitted := repo.permitted
		repo.mu.Unlock()
		return permitted && reported() == otaNextVersion && committed()
	})
	waitFor(t, "the update to remove its recovery task", time.Minute, func() bool { return !recoveryTaskExists() })
	report := filepath.Join(os.Getenv("ProgramData"), "DeviceAudit", "Endpoint", "update", updateResultFile)
	if _, err := os.Stat(report); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a successful update left the report of an earlier attempt: %v", err)
	}
}
