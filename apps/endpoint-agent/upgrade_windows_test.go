//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/internal/controller"
	"github.com/i-got-this-faa/device-audit/networking/mesh"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"tailscale.com/derp/derpserver"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

type upgradeMeshRepository struct {
	binding controller.DeviceNetworkBinding
	mu      sync.Mutex
	seen    map[uint64]contracts.EvidenceEnvelopeV1
	high    uint64

	attempt       string
	permitted     bool
	updateFailure *contracts.AgentUpdateFailureV1
}

func (r *upgradeMeshRepository) NetworkPeerBinding(_ context.Context, peer string) (controller.DeviceNetworkBinding, error) {
	if peer != r.binding.NetworkPublicKey {
		return controller.DeviceNetworkBinding{}, errors.New("unknown fixture mesh key")
	}
	return r.binding, nil
}

func (r *upgradeMeshRepository) AcceptEvidence(_ context.Context, e contracts.EvidenceEnvelopeV1) (time.Time, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if existing, ok := r.seen[e.Sequence]; ok && existing == e {
		return time.Now(), nil
	}
	if e.Sequence <= r.high {
		return time.Time{}, errors.New("sequence reuse or reordering")
	}
	r.seen[e.Sequence], r.high = e, e.Sequence
	return time.Now(), nil
}

// enableFixturePrivilege lets the disposable fixture snapshot the encrypted
// identity state (backup) or stop the updater of a SYSTEM service (debug).
func enableFixturePrivilege(t *testing.T, privilege string) {
	t.Helper()
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &token); err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	name, _ := windows.UTF16PtrFromString(privilege)
	var state windows.Tokenprivileges
	state.PrivilegeCount = 1
	state.Privileges[0].Attributes = windows.SE_PRIVILEGE_ENABLED
	if err := windows.LookupPrivilegeValue(nil, name, &state.Privileges[0].Luid); err != nil {
		t.Fatal(err)
	}
	if err := windows.AdjustTokenPrivileges(token, false, &state, 0, nil, nil); err != nil {
		t.Fatalf("enable %s for package fixture: %v", privilege, err)
	}
}

func fixtureBackupRead(t *testing.T, path string) *os.File {
	t.Helper()
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		t.Fatalf("open private fixture file %s for backup: %v", filepath.Base(path), err)
	}
	return os.NewFile(uintptr(handle), path)
}

// provisionFixtureMeshAddress adds the address while the service is stopped.
// A one-shot SYSTEM task copies it, because the identity directory admits only
// SYSTEM and the service. The file inherits that ACL and the directory keeps
// its own. The staging directory is private to the fixture.
func provisionFixtureMeshAddress(t *testing.T, stagingDir, identityDir, address string) {
	t.Helper()
	const filename = "mesh-address"
	staged := filepath.Join(stagingDir, filename)
	if err := os.WriteFile(staged, []byte(address), 0600); err != nil {
		t.Fatal("stage private mesh fixture file")
	}
	defer os.Remove(staged)
	cmd := exec.Command("pwsh", "-NoProfile", "-NonInteractive", "-Command", `
$ErrorActionPreference = 'Stop'
$task = 'DeviceAuditFixtureMeshAddress'
$copy = '/d /c copy /b "{0}" "{1}"' -f $env:DEVICE_AUDIT_FIXTURE_SOURCE, $env:DEVICE_AUDIT_FIXTURE_TARGET
$null = Register-ScheduledTask -TaskName $task -User 'SYSTEM' -Action (New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\cmd.exe" -Argument $copy)
try {
    Start-ScheduledTask -TaskName $task
    $deadline = [Diagnostics.Stopwatch]::StartNew()
    do {
        Start-Sleep -Milliseconds 200
        $result = (Get-ScheduledTaskInfo -TaskName $task).LastTaskResult
    } while ($result -in 267009, 267011 -and $deadline.Elapsed.TotalSeconds -lt 30) # running, not yet run
    if ($result -ne 0) { throw "The SYSTEM copy ended with $result." }
} finally { Unregister-ScheduledTask -TaskName $task -Confirm:$false }`)
	cmd.Env = append(os.Environ(), "DEVICE_AUDIT_FIXTURE_SOURCE="+staged, "DEVICE_AUDIT_FIXTURE_TARGET="+filepath.Join(identityDir, filename))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("provision private mesh fixture file: %v %s", err, out)
	}
	file := fixtureBackupRead(t, filepath.Join(identityDir, filename))
	defer file.Close()
	if data, err := io.ReadAll(file); err != nil || string(data) != address {
		t.Fatalf("private mesh fixture file was not provisioned: %v", err)
	}
}

// refuseAccountChangeUpgrade handles a prior package that installed the
// service as LocalService. Its identity keys are DPAPI-protected under the
// LocalService profile, so a LocalSystem candidate cannot open them. The
// updater must refuse before it stops the service or writes a recovery
// record. It returns true when the prior package needs that refusal, which
// leaves no in-place upgrade to exercise.
var ansiEscape = regexp.MustCompile(`\x1b\[[0-9;]*m`)

func refuseAccountChangeUpgrade(t *testing.T, pwsh func(...string) ([]byte, error)) bool {
	t.Helper()
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\DeviceAuditEndpoint`, registry.QUERY_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Close()
	read := func(name string) string {
		t.Helper()
		v, _, err := key.GetStringValue(name)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	if account := read("ObjectName"); strings.EqualFold(account, "LocalSystem") || strings.EqualFold(account, `NT AUTHORITY\SYSTEM`) {
		return false
	}
	image := read("ImagePath")
	update, err := filepath.Abs("../../packaging/windows/Update-DeviceAudit.ps1")
	if err != nil {
		t.Fatal(err)
	}
	out, err := pwsh("-File", update, "-PackageDir", os.Getenv("DEVICE_AUDIT_INSTALLER_TEST_PACKAGE"),
		"-SignerSHA256", os.Getenv("DEVICE_AUDIT_INSTALLER_TEST_SIGNER"), "-SourceCommit", os.Getenv("DEVICE_AUDIT_INSTALLER_TEST_COMMIT"),
		"-ModelPublisherSHA256", os.Getenv("DEVICE_AUDIT_INSTALLER_TEST_MODEL_PIN"), "-StartupTimeoutSeconds", "45")
	// PowerShell colors and wraps the error record, so compare plain words.
	plain := strings.Join(strings.Fields(strings.NewReplacer("|", " ").Replace(ansiEscape.ReplaceAllString(string(out), ""))), " ")
	if err == nil || !strings.Contains(plain, "cannot be upgraded in place") {
		t.Fatalf("account-changing upgrade was not refused: %v %s", err, out)
	}
	if read("ImagePath") != image {
		t.Fatal("refused upgrade changed the service image")
	}
	status, err := pwsh("-Command", "(Get-Service DeviceAuditEndpoint).Status")
	if err != nil || strings.TrimSpace(string(status)) != "Running" {
		t.Fatalf("refused upgrade stopped the prior service: %v %s", err, status)
	}
	// The prior uninstaller grants Administrators with (OI)(CI), which is
	// invalid on the protected identity files, so its purge is denied. The
	// current uninstaller needs --apply-local-retention, which the prior
	// binary lacks. Remove the disposable fixture the way the current
	// uninstaller does, so the shared cleanup finds nothing left.
	purge := `$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$root = Join-Path $env:ProgramData 'DeviceAudit\Endpoint'
Stop-Service DeviceAuditEndpoint -Force
& "$env:SystemRoot\System32\sc.exe" delete DeviceAuditEndpoint | Out-Null
& "$env:SystemRoot\System32\takeown.exe" /F $root /R /A /D Y | Out-Null
& "$env:SystemRoot\System32\icacls.exe" $root /grant:r '*S-1-5-32-544:F' /T /Q | Out-Null
[IO.Directory]::Delete($root, $true)`
	if out, err := pwsh("-Command", purge); err != nil {
		t.Fatalf("purge LocalService fixture: %v %s", err, out)
	}
	t.Log("prior package runs as LocalService; the updater refused the in-place upgrade to LocalSystem and left the prior service running. The trial, rollback and delivery checks need a prior LocalSystem release.")
	return true
}

// logServiceFailure records why the SCM or the service refused to run. The
// service log holds fixed text and public identifiers only.
func logServiceFailure(t *testing.T, path string) {
	t.Helper()
	data, err := os.ReadFile(path)
	t.Logf("service.log (%v):\n%s", err, data[max(0, len(data)-8<<10):])
	out, err := exec.Command("pwsh", "-NoProfile", "-NonInteractive", "-Command",
		`Get-WinEvent -MaxEvents 15 -FilterHashtable @{LogName='System'; ProviderName='Service Control Manager'} |
    ForEach-Object { '{0:o} {1} {2}' -f $_.TimeCreated, $_.Id, $_.Message }`).CombinedOutput()
	t.Logf("service control events (%v):\n%s", err, out)
	data, err = os.ReadFile(filepath.Join(filepath.Dir(filepath.Dir(path)), "update", "error.log"))
	t.Logf("background updater error (%v):\n%s", err, data)
}

func verifyWindowsReleaseUpgrade(t *testing.T, root, program, uninstall, private string, signingKey ed25519.PublicKey, enrollments func() int32) {
	t.Helper()
	pwsh := func(args ...string) ([]byte, error) {
		cmd := exec.Command("pwsh", append([]string{"-NoProfile", "-NonInteractive"}, args...)...)
		return cmd.CombinedOutput()
	}
	stop := func() {
		if out, err := pwsh("-Command", "Stop-Service DeviceAuditEndpoint"); err != nil {
			t.Fatalf("stop: %v %s", err, out)
		}
	}
	ota := os.Getenv("DEVICE_AUDIT_OTA_TEST_PACKAGE")
	if refuseAccountChangeUpgrade(t, pwsh) {
		if ota != "" {
			t.Fatal("OTA qualification requires a LocalSystem prior package")
		}
		return
	}
	// Registered after the uninstall cleanup, so it runs while the log exists.
	t.Cleanup(func() {
		if t.Failed() {
			logServiceFailure(t, filepath.Join(root, "evidence", serviceLogFile))
		}
	})
	stop()
	enableFixturePrivilege(t, "SeBackupPrivilege")
	identityDir := filepath.Join(root, "identity")
	readPrivate := func(name string) []byte {
		t.Helper()
		file := fixtureBackupRead(t, filepath.Join(identityDir, name))
		defer file.Close()
		data, err := io.ReadAll(file)
		if err != nil {
			t.Fatalf("read private fixture file %s: %v", name, err)
		}
		return data
	}
	admission := readPrivate(receiptFile)
	keys := readPrivate(keyFile)
	var receipt contracts.EnrollmentAcceptedV1
	if err := json.Unmarshal(admission, &receipt); err != nil {
		t.Fatal(err)
	}
	counter := func() uint64 {
		t.Helper()
		state, err := decodeSequence(readPrivate(sequenceFile), receipt)
		if err != nil {
			t.Fatal(err)
		}
		return state.LastReserved
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	relay := derpserver.New(key.NewNode(), func(string, ...any) {})
	defer relay.Close()
	relayHTTP := httptest.NewTLSServer(derpserver.Handler(relay))
	defer relayHTTP.Close()
	region := &tailcfg.DERPRegion{RegionID: 1, Nodes: []*tailcfg.DERPNode{{Name: "loopback", RegionID: 1, HostName: "127.0.0.1", IPv4: "127.0.0.1", IPv6: "none", DERPPort: relayHTTP.Listener.Addr().(*net.TCPAddr).Port, STUNPort: -1, InsecureForTests: true}}}
	controllerDir := filepath.Join(t.TempDir(), "controller")
	if err := mesh.InitializeServer(controllerDir); err != nil {
		t.Fatal(err)
	}
	pin, err := mesh.ServerPublicKey(controllerDir)
	if err != nil {
		t.Fatal(err)
	}
	node, err := mesh.NewServer(mesh.ServerConfig{Context: ctx, StateDir: controllerDir, DERP: mesh.DERPConfig{Region: region}, Allow: func(peer string) bool { return peer == receipt.NetworkPublicKey }})
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()
	ln, err := node.Listen(ctx, "tcp", ":8080")
	if err != nil {
		t.Fatal(err)
	}
	public, signer, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	repo := &upgradeMeshRepository{binding: controller.DeviceNetworkBinding{
		DeploymentID: receipt.DeploymentID, DeviceID: receipt.DeviceID, SigningKeyID: receipt.SigningKeyID,
		SigningPublicKey: signingKey, NetworkPublicKey: receipt.NetworkPublicKey,
	}, seen: map[uint64]contracts.EvidenceEnvelopeV1{}}
	meshConfig := controller.MeshConfig{Node: node, Repository: repo, AcknowledgementKey: signer}
	next := filepath.Join(filepath.Dir(ota), "next")
	if ota != "" {
		repo.attempt = otaInterruptedAttempt
		meshConfig.AgentRelease = windowsAgentRelease(t, next+"-agents", otaNextVersion)
	}
	server, err := controller.MeshHTTPServer(meshConfig)
	if err != nil {
		t.Fatal(err)
	}
	var online atomic.Bool
	var reported atomic.Value // the agent version of the last delivery
	reported.Store("")
	handler := server.Handler
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !online.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if version := r.Header.Get(contracts.AgentVersionHeader); version != "" {
			reported.Store(version)
		}
		handler.ServeHTTP(w, r)
	})
	go server.Serve(ln)
	defer server.Close()

	provisionFixtureMeshAddress(t, private, identityDir, node.Addr())
	configPath := filepath.Join(root, "service.json")
	cfg, err := loadServiceConfig(configPath)
	if err != nil {
		t.Fatal(err)
	}
	regionPath := filepath.Join(program, "qualification-region.json")
	writeJSON(t, regionPath, region)
	ackPath := filepath.Join(program, "qualification-ack.pem")
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ackPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	cfg.Delivery = &deliveryConfig{MeshServerKey: pin, DERPRegionFile: regionPath, ControllerAckKeyFile: ackPath}
	writeJSON(t, configPath, cfg)

	snapshot := func() map[uint64][]byte {
		t.Helper()
		data := map[uint64][]byte{}
		paths, err := filepath.Glob(filepath.Join(cfg.EvidenceDir, "spool-*.json"))
		if err != nil {
			t.Fatal(err)
		}
		for _, path := range paths {
			seq, ok := spoolSequence(filepath.Base(path), "spool-")
			if !ok {
				t.Fatalf("invalid spool filename %s", path)
			}
			data[seq], err = os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
		}
		return data
	}
	before := snapshot()
	mark := counter()
	if len(before) == 0 || mark < contracts.FirstEvidenceSequenceV1 {
		t.Fatal("prior package did not queue and reserve evidence")
	}
	model, err := os.ReadFile(cfg.Inference.ArtifactFile)
	if err != nil {
		t.Fatal(err)
	}
	update, err := filepath.Abs("../../packaging/windows/Update-DeviceAudit.ps1")
	if err != nil {
		t.Fatal(err)
	}
	upgradeArgs := func(packageDir string) []string {
		return []string{"-PackageDir", packageDir, "-SignerSHA256", os.Getenv("DEVICE_AUDIT_INSTALLER_TEST_SIGNER"),
			"-SourceCommit", os.Getenv("DEVICE_AUDIT_INSTALLER_TEST_COMMIT"), "-ModelPublisherSHA256",
			os.Getenv("DEVICE_AUDIT_INSTALLER_TEST_MODEL_PIN"), "-StartupTimeoutSeconds", "45"}
	}
	registration, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\DeviceAuditEndpoint`, registry.QUERY_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	defer registration.Close()
	image := func() string {
		t.Helper()
		v, _, err := registration.GetStringValue("ImagePath")
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	prior := image()
	runUpdate := func(packageDir string) ([]byte, error) {
		return pwsh(append([]string{"-File", update}, upgradeArgs(packageDir)...)...)
	}
	incompatible := os.Getenv("DEVICE_AUDIT_UPGRADE_TEST_INCOMPATIBLE_PACKAGE")
	if out, err := runUpdate(incompatible); err == nil || !strings.Contains(string(out), "does not declare compatible endpoint state version 1") || image() != prior || counter() != mark {
		t.Fatalf("incompatible upgrade changed service or state: %v %s", err, out)
	}

	journal := filepath.Join(program, "upgrade-pending.json")
	failing := os.Getenv("DEVICE_AUDIT_UPGRADE_TEST_START_FAILURE_PACKAGE")
	if out, err := runUpdate(failing); err == nil || !strings.Contains(string(out), "Restored the prior service image") || image() != prior {
		t.Fatalf("failed trial did not automatically restore the prior service: %v %s", err, out)
	}
	if _, err := os.Stat(journal); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("automatic recovery left the journal: %v", err)
	}
	stop()
	mark = counter()
	packageDir := os.Getenv("DEVICE_AUDIT_INSTALLER_TEST_PACKAGE")
	// Interrupt the installer at the real cutover after the candidate reports
	// readiness and has a chance to reserve and queue new evidence.
	script, err := os.ReadFile(update)
	if err != nil {
		t.Fatal(err)
	}
	commitLine := 0
	for n, line := range strings.Split(string(script), "\n") {
		if strings.Contains(line, `'binPath=', $command, 'start=', 'auto'`) {
			commitLine = n + 1
		}
	}
	if commitLine == 0 {
		t.Fatal("upgrade cutover location missing")
	}
	driver := filepath.Join(t.TempDir(), "interrupt.ps1")
	driverText := fmt.Sprintf(`
param($PackageDir, $SignerSHA256, $SourceCommit, $ModelPublisherSHA256, $StartupTimeoutSeconds)
$null = Set-PSBreakpoint -Script $env:DEVICE_AUDIT_UPGRADE_SCRIPT -Line %d -Action {
    Start-Sleep -Seconds 8
    Stop-Process -Id $PID -Force
}
& $env:DEVICE_AUDIT_UPGRADE_SCRIPT @PSBoundParameters
`, commitLine)
	if err := os.WriteFile(driver, []byte(driverText), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("pwsh", append([]string{"-NoProfile", "-NonInteractive", "-File", driver}, upgradeArgs(packageDir)...)...)
	cmd.Env = append(os.Environ(), "DEVICE_AUDIT_UPGRADE_SCRIPT="+update)
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(image(), "--upgrade-readiness-token") {
		t.Fatalf("installer was not interrupted during trial: %v %s", err, out)
	}
	if _, err := os.Stat(journal); err != nil {
		t.Fatal(err)
	}
	stop()
	trialMark := counter()
	if trialMark <= mark {
		t.Fatalf("candidate did not advance the live mark: %d <= %d", trialMark, mark)
	}
	if out, err := pwsh("-File", update, "-Recover"); err != nil || image() != prior {
		t.Fatalf("interruption recovery did not restore prior image: %v %s", err, out)
	}
	stop()
	if counter() < trialMark {
		t.Fatal("recovery reset the live counter")
	}
	for n, data := range before {
		if queued, err := os.ReadFile(filepath.Join(cfg.EvidenceDir, recordName(n))); err != nil || !bytes.Equal(data, queued) {
			t.Fatalf("recovery changed queued sequence %d: %v", n, err)
		}
	}

	installedPackage, installedCommit := packageDir, os.Getenv("DEVICE_AUDIT_INSTALLER_TEST_COMMIT")
	if ota != "" {
		qualifyWindowsHandoff(t, private, program, ota, receipt, signer)
		installedPackage = ota
		installedCommit = windowsAgentRelease(t, ota+"-agents", otaHandoffVersion).SourceCommit
		if image() == prior || strings.Contains(image(), "--upgrade-readiness-token") {
			t.Fatal("OTA did not commit the service image")
		}
	} else if out, err := runUpdate(packageDir); err != nil || image() == prior || strings.Contains(image(), "--upgrade-readiness-token") {
		t.Fatalf("compatible upgrade did not commit: %v %s", err, out)
	}
	activeExe, _, ok := strings.Cut(strings.TrimPrefix(image(), `"`), `"`)
	if !ok || filepath.Dir(activeExe) == program {
		t.Fatal("upgraded service did not register a release slot")
	}
	for _, name := range []string{"provenance.json", "provenance.p7s"} {
		requireInstalledProvenance(t, installedPackage, filepath.Dir(activeExe), name)
	}
	logQualificationPackage(t, installedPackage, os.Getenv("DEVICE_AUDIT_INSTALLER_TEST_SIGNER"), installedCommit)
	if version, err := os.ReadFile(filepath.Join(root, endpointStateFile)); err != nil || string(version) != "1\n" {
		t.Fatalf("migration did not record state v1: %v", err)
	}
	if _, err := os.Stat(journal); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("upgrade journal remained: %v", err)
	}
	if !bytes.Equal(keys, readPrivate(keyFile)) || !bytes.Equal(admission, readPrivate(receiptFile)) || enrollments() != 2 {
		t.Fatal("upgrade changed the admitted keys/receipt or enrolled again")
	}
	if after, err := os.ReadFile(cfg.Inference.ArtifactFile); err != nil || !bytes.Equal(model, after) {
		t.Fatalf("upgrade changed the last-working provisioned model: %v", err)
	}

	online.Store(true)
	waitFor(t, "authenticated delivery of the old backlog and fresh samples", 90*time.Second, func() bool {
		repo.mu.Lock()
		defer repo.mu.Unlock()
		if repo.high <= trialMark {
			return false
		}
		for n, data := range before {
			var queued contracts.EvidenceEnvelopeV1
			if json.Unmarshal(data, &queued) != nil || repo.seen[n] != queued {
				return false
			}
		}
		return true
	})
	waitFor(t, "retirement via authenticated acknowledgement", 30*time.Second, func() bool {
		for n := range before {
			if _, err := os.Stat(filepath.Join(cfg.EvidenceDir, recordName(n))); !errors.Is(err, os.ErrNotExist) {
				return false
			}
		}
		return true
	})
	t.Log("upgraded the prior Windows package, recovered an interrupted trial without resetting sequence state, and drained original signed evidence through Tailcat and signed controller acknowledgements")

	if ota != "" {
		handoff := image()
		qualifyWindowsInterruptedUpdate(t, repo, program, func() bool { return image() == handoff }, stop)
		qualifyWindowsSelfUpdate(t, repo, func() string { return reported.Load().(string) }, func() bool {
			_, err := os.Stat(journal)
			return errors.Is(err, os.ErrNotExist) && image() != handoff && !strings.Contains(image(), "--upgrade-readiness-token")
		})
		activeExe, _, _ = strings.Cut(strings.TrimPrefix(image(), `"`), `"`)
		for _, name := range []string{"provenance.json", "provenance.p7s"} {
			requireInstalledProvenance(t, next, filepath.Dir(activeExe), name)
		}
		if !bytes.Equal(keys, readPrivate(keyFile)) || !bytes.Equal(admission, readPrivate(receiptFile)) || enrollments() != 2 {
			t.Fatal("self-update changed the admitted keys/receipt or enrolled again")
		}
		t.Logf("the installed service updated itself from %s to %s and kept its identity", otaHandoffVersion, otaNextVersion)
	}

	t.Run("offline retention after upgrade", func(t *testing.T) {
		// Close both real fixture listeners before exercising uninstall and reinstall.
		if err := server.Close(); err != nil {
			t.Fatal(err)
		}
		waitFor(t, "queued evidence while offline", 30*time.Second, func() bool { return len(snapshot()) > 0 })
		stop()
		kept := snapshot()
		mark := counter()
		checkRetained := func() {
			t.Helper()
			if !bytes.Equal(keys, readPrivate(keyFile)) || !bytes.Equal(admission, readPrivate(receiptFile)) || enrollments() != 2 {
				t.Fatal("retention changed the admitted keys/receipt or enrolled again")
			}
			if counter() < mark {
				t.Fatal("retention rewound the sequence reservation")
			}
			if after, err := os.ReadFile(cfg.Inference.ArtifactFile); err != nil || !bytes.Equal(model, after) {
				t.Fatalf("retention changed the provisioned model: %v", err)
			}
			after := snapshot()
			for seq, data := range kept {
				if !bytes.Equal(data, after[seq]) {
					t.Fatalf("retention changed queued sequence %d", seq)
				}
			}
		}
		run := func(args ...string) {
			t.Helper()
			if out, err := pwsh(args...); err != nil {
				t.Fatalf("lifecycle command failed: %v %s", err, out)
			}
		}
		absent := func(path string) {
			t.Helper()
			if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("expected path to be absent: %s (%v)", path, err)
			}
		}
		requireRemoved := func() {
			t.Helper()
			waitFor(t, "SCM registration removal", 30*time.Second, func() bool {
				err := exec.Command("sc.exe", "query", serviceName).Run()
				var exit *exec.ExitError
				return errors.As(err, &exit) && exit.ExitCode() == int(windows.ERROR_SERVICE_DOES_NOT_EXIST)
			})
			run("-Command", `
$ErrorActionPreference = 'Stop'
$directory = Join-Path $env:ProgramFiles 'DeviceAudit\'
if (Get-CimInstance Win32_Process -Filter "Name = 'endpoint-agent.exe'" |
    Where-Object { $_.ExecutablePath -and $_.ExecutablePath.StartsWith($directory, [StringComparison]::OrdinalIgnoreCase) }) {
    throw 'An installed endpoint worker is still running.'
}`)
			absent(activeExe)
			absent(filepath.Join(program, "endpoint-agent.exe"))
		}

		run("-Command", "Start-Service DeviceAuditEndpoint")
		for range 2 {
			run("-File", uninstall)
			requireRemoved()
			checkRetained()
			record, found, err := readLocalRetention(retentionPath(configPath))
			if err != nil || !found || record.Policy != retentionKeep {
				t.Fatalf("missing keep retention record: %v", err)
			}
		}
		mark = counter()
		reinstall, err := filepath.Abs("../../packaging/windows/Reinstall-DeviceAudit.ps1")
		if err != nil {
			t.Fatal(err)
		}
		reinstallArgs := append([]string{"-File", reinstall}, upgradeArgs(packageDir)[:8]...)
		run(reinstallArgs...)
		waitFor(t, "new queued evidence after reinstall", 30*time.Second, func() bool {
			for seq := range snapshot() {
				if seq > mark {
					return true
				}
			}
			return false
		})
		stop()
		checkRetained()
		for seq, data := range snapshot() {
			if seq <= mark {
				continue
			}
			var envelope contracts.EvidenceEnvelopeV1
			if json.Unmarshal(data, &envelope) != nil || envelope.Sequence != seq || envelope.VerifySignature(signingKey) != nil {
				t.Fatal("reinstalled service did not sign fresh evidence with the retained signing key")
			}
		}
		run("-Command", "Start-Service DeviceAuditEndpoint")
		// A failed update leaves its report. Purge must still recognize the tree.
		if err := os.MkdirAll(updateResultDir(cfg.StateDir), 0o700); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{updateResultFile, "error.log"} {
			if err := os.WriteFile(filepath.Join(updateResultDir(cfg.StateDir), name), []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		for range 2 {
			run("-File", uninstall, "-PurgeState")
			requireRemoved()
			absent(root)
			absent(cfg.Inference.ArtifactFile)
		}
		run(reinstallArgs...)
		requireRemoved()
		absent(root)
	})
}
