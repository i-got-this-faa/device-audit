//go:build windows

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"golang.org/x/sys/windows"
)

// TestWindowsReleaseCleanInstall is opt-in on an elevated disposable machine.
func TestWindowsReleaseCleanInstall(t *testing.T) {
	t.Run("clean", func(t *testing.T) { testWindowsReleaseInstall(t, "clean") })
	t.Run("repair after admission", func(t *testing.T) { testWindowsReleaseInstall(t, "repair") })
}

func TestWindowsReleaseUpgrade(t *testing.T) {
	if os.Getenv("DEVICE_AUDIT_UPGRADE_TEST_PRIOR_PACKAGE") == "" {
		t.Skip("no installer upgrade qualification packages requested")
	}
	testWindowsReleaseInstall(t, "upgrade")
}

func testWindowsReleaseInstall(t *testing.T, mode string) {
	upgrade := mode == "upgrade"
	t.Helper()
	pkg := os.Getenv("DEVICE_AUDIT_INSTALLER_TEST_PACKAGE")
	if pkg == "" {
		t.Skip("no installer qualification package requested")
	}
	pin := os.Getenv("DEVICE_AUDIT_INSTALLER_TEST_SIGNER")
	commit := os.Getenv("DEVICE_AUDIT_INSTALLER_TEST_COMMIT")
	modelPin := os.Getenv("DEVICE_AUDIT_INSTALLER_TEST_MODEL_PIN")
	if upgrade {
		pkg = os.Getenv("DEVICE_AUDIT_UPGRADE_TEST_PRIOR_PACKAGE")
		commit = os.Getenv("DEVICE_AUDIT_UPGRADE_TEST_PRIOR_COMMIT")
	}
	installer, err := filepath.Abs("../../packaging/windows/Install-DeviceAudit.ps1")
	if err != nil {
		t.Fatal(err)
	}
	program := filepath.Join(os.Getenv("ProgramFiles"), "DeviceAudit")
	state := filepath.Join(os.Getenv("ProgramData"), "DeviceAudit")
	root := filepath.Join(state, "Endpoint")
	sc := filepath.Join(os.Getenv("SystemRoot"), "System32", "sc.exe")
	requireClean := func() {
		t.Helper()
		for _, path := range []string{program, state, program + "PeripheralSurvey"} {
			if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("qualification requires a clean machine or rollback left %s: %v", path, err)
			}
		}
		out, err := exec.Command(sc, "query", serviceName).CombinedOutput()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 1060 {
			t.Fatalf("expected no endpoint registration: %s (%v)", out, err)
		}
	}
	requireClean()
	machine, err := exec.Command("pwsh", "-NoProfile", "-NonInteractive", "-Command", `
$ErrorActionPreference = 'Stop'
$os = Get-CimInstance Win32_OperatingSystem
$pc = Get-CimInstance Win32_ComputerSystem
$cpu = Get-CimInstance Win32_Processor
[ordered]@{
    os = $os.Caption
    build = "$($os.BuildNumber).$((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR)"
    architecture = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
    model = $pc.Model
    manufacturer = $pc.Manufacturer
    cpu = @($cpu | ForEach-Object Name)
    ram_bytes = $pc.TotalPhysicalMemory
    gpu = @(Get-CimInstance Win32_VideoController | ForEach-Object Name)
    powershell = $PSVersionTable.PSVersion.ToString()
} | ConvertTo-Json -Compress`).CombinedOutput()
	if err != nil {
		t.Fatalf("read qualification machine versions: %s (%v)", machine, err)
	}
	t.Logf("machine: %s", bytes.TrimSpace(machine))

	server, ca, requests, public := fixtureEnrollmentServer(t)
	temporary := t.TempDir()
	private := filepath.Join(temporary, "private")
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		t.Fatal(err)
	}
	privateName, err := windows.UTF16PtrFromString(private)
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.CreateDirectory(privateName, &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}); err != nil {
		t.Fatal(err)
	}
	bootstrap := filepath.Join(private, "bootstrap.json")
	sampling := *testServiceConfig(t, filepath.Join(temporary, "identity")).SamplingConfig
	launch := func(directory, signer, source, publisher string, extra ...string) ([]byte, error) {
		args := []string{"-NoProfile", "-NonInteractive", "-File", installer,
			"-PackageDir", directory, "-SignerSHA256", signer, "-SourceCommit", source,
			"-ModelPublisherSHA256", publisher, "-EnrollmentOrigin", server.URL, "-CAFile", ca,
			"-BootstrapFile", bootstrap, "-SamplingConfig", sampling, "-StartupTimeoutSeconds", "35"}
		return exec.Command("pwsh", append(args, extra...)...).CombinedOutput()
	}
	refused := func(name, directory, signer, source, publisher, message string) {
		t.Helper()
		out, err := launch(directory, signer, source, publisher)
		if err == nil || !strings.Contains(string(out), message) {
			t.Fatalf("%s: unexpected installer result: %s (%v)", name, out, err)
		}
		t.Logf("%s installer output: %s", name, out)
		requireClean()
		t.Logf("refused %s and left no service or state", name)
	}
	if mode == "clean" {
		writeJSON(t, bootstrap, testToken())
		refused("wrong release signer", pkg, strings.Repeat("0", 64), commit, modelPin, "pinned certificate")
		refused("wrong source commit", pkg, pin, strings.Repeat("0", 40), modelPin, "signed provenance")
		refused("wrong model publisher", pkg, pin, commit, strings.Repeat("0", 64), "deployment pin")
		tampered := filepath.Join(temporary, "tampered")
		if err := os.Mkdir(tampered, 0700); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"device-audit-windows-amd64.zip", "provenance.json", "provenance.p7s"} {
			data, err := os.ReadFile(filepath.Join(pkg, name))
			if err != nil {
				t.Fatal(err)
			}
			if name == "device-audit-windows-amd64.zip" {
				data[len(data)-1] ^= 1
			}
			if err := os.WriteFile(filepath.Join(tampered, name), data, 0600); err != nil {
				t.Fatal(err)
			}
		}
		refused("changed archive", tampered, pin, commit, modelPin, "archive digest")
		manifest := filepath.Join(tampered, "provenance.json")
		data, err := os.ReadFile(manifest)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(manifest, append(data, byte('\n')), 0600); err != nil {
			t.Fatal(err)
		}
		refused("modified signed provenance", tampered, pin, commit, modelPin, "release signature is invalid")

		expired := testToken()
		expired.ExpiresAt = time.Now().UTC().Add(-time.Hour).Truncate(time.Second).Format(time.RFC3339)
		writeJSON(t, bootstrap, expired)
		refused("expired bootstrap", pkg, pin, commit, modelPin, "The endpoint")
		if requests.Load() != 0 {
			t.Fatal("a rejected install submitted an enrollment request")
		}
	}
	writeJSON(t, bootstrap, testToken())
	uninstall, err := filepath.Abs("../../tools/service/Uninstall-EndpointService.ps1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupScript := uninstall
		// The supported prior package predates --apply-local-retention.
		// When a fixture fails before upgrading, clean up the prior
		// installation with its own packaged uninstaller.
		if upgrade {
			registration, queryErr := exec.Command(sc, "qc", serviceName).CombinedOutput()
			priorImage := fmt.Sprintf(`"%s" --service --service-config "%s"`,
				filepath.Join(program, "endpoint-agent.exe"), filepath.Join(root, "service.json"))
			if queryErr == nil && strings.Contains(strings.ToLower(string(registration)), strings.ToLower(priorImage)) {
				cleanupScript = filepath.Join(program, "Uninstall-EndpointService.ps1")
			}
		}
		out, err := exec.Command("pwsh", "-NoProfile", "-NonInteractive", "-File",
			cleanupScript, "-PurgeState").CombinedOutput()
		if err != nil {
			t.Errorf("uninstall: %s (%v)", out, err)
			return
		}
		if err := errors.Join(os.RemoveAll(program), os.Remove(state)); err != nil {
			t.Error(err)
		}
		requireClean()
	})
	checkState := func(want string) {
		t.Helper()
		cmd := exec.Command("pwsh", "-NoProfile", "-NonInteractive", "-Command",
			`$ErrorActionPreference = 'Stop'; . .\Distribution.ps1; Get-EndpointSetupState`)
		cmd.Dir = filepath.Dir(installer)
		if out, err := cmd.CombinedOutput(); err != nil || strings.TrimSpace(string(out)) != want {
			t.Fatalf("expected Setup state %q, got %s (%v)", want, out, err)
		}
	}
	if mode == "repair" {
		checkState("fresh")
		// The bootstrap peer admits the device but provides no mesh address.
		// Delivery initialization must fail after the admission is committed.
		mesh := testMeshDelivery(t)
		region, ack := filepath.Join(private, "region.json"), filepath.Join(private, "ack.pem")
		writeJSON(t, region, mesh.DERPRegion)
		if err := os.WriteFile(ack, []byte(mesh.ControllerAckKeyPEM), 0600); err != nil {
			t.Fatal(err)
		}
		errorLog := filepath.Join(private, "install-error.txt")
		out, err := launch(pkg, pin, commit, modelPin, "-ErrorLog", errorLog,
			"-MeshServerKey", mesh.MeshServerKey, "-DERPRegionFile", region, "-ControllerAckKeyFile", ack)
		detail, readErr := os.ReadFile(errorLog)
		if err == nil || readErr != nil || !strings.HasPrefix(string(detail), "The endpoint ") ||
			!strings.Contains(string(detail), "service.log") ||
			!strings.Contains(string(detail), "DeviceAuditSetup.exe again to repair it without using another installer slot") {
			t.Fatalf("missing post-admission repair guidance: %s %s (%v, %v)", out, detail, err, readErr)
		}
		checkState("retained")
		config := filepath.Join(root, "service.json")
		cfg, err := loadServiceConfig(config)
		if err != nil || cfg.Delivery == nil || cfg.Inference == nil {
			t.Fatalf("lost configuration during rollback: %v", err)
		}
		record, found, err := readLocalRetention(retentionPath(config))
		if err != nil || !found || record.Policy != retentionKeep {
			t.Fatalf("missing keep record: %v", err)
		}
		for _, path := range []string{cfg.Delivery.DERPRegionFile, cfg.Delivery.ControllerAckKeyFile,
			cfg.Inference.ArtifactFile, filepath.Join(program, "Uninstall-EndpointService.ps1")} {
			if _, err := os.Stat(path); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := os.Stat(cfg.Enrollment.BootstrapFile); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("provisioned credential remained after rollback: %v", err)
		}
		// Restore the fixture's intended offline configuration. Reinstall must
		// not need another token or reuse a previous startup's log message.
		cfg.Delivery = nil
		writeJSON(t, config, cfg)
		reinstall := filepath.Join(filepath.Dir(installer), "Reinstall-DeviceAudit.ps1")
		out, err = exec.Command("pwsh", "-NoProfile", "-NonInteractive", "-File", reinstall, "-ConfirmReport",
			"-PackageDir", pkg, "-SignerSHA256", pin, "-SourceCommit", commit,
			"-ModelPublisherSHA256", modelPin, "-StartupTimeoutSeconds", "35").CombinedOutput()
		if err != nil || !bytes.Contains(out, []byte("queued locally")) {
			t.Fatalf("repair: %s (%v)", out, err)
		}
		checkState("healthy")
		if out, err := exec.Command("pwsh", "-NoProfile", "-Command", "Stop-Service DeviceAuditEndpoint").CombinedOutput(); err != nil {
			t.Fatalf("stop repaired service: %s (%v)", out, err)
		}
		checkState("damaged")
	} else if out, err := launch(pkg, pin, commit, modelPin); err != nil {
		t.Fatalf("clean install: %s (%v)", out, err)
	}
	if requests.Load() != 2 {
		t.Fatalf("enrollment requests = %d", requests.Load())
	}
	var encodedKey ed25519.PublicKey
	select {
	case encodedKey = <-public:
	default:
		t.Fatal("fixture did not admit a signing key")
	}
	if _, err := os.Stat(filepath.Join(root, "enrollment", "bootstrap.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("provisioned bootstrap remained: %v", err)
	}
	// Users are asked for a rating from this task, in their own session.
	if !upgrade {
		out, err := exec.Command("pwsh", "-NoProfile", "-NonInteractive", "-Command",
			`(Get-ScheduledTask -TaskName DeviceAuditPeripheralSurvey -ErrorAction Stop).Actions.Arguments`).CombinedOutput()
		prompt := filepath.Join(program+"PeripheralSurvey", "Show-PeripheralSurvey.ps1")
		if _, statErr := os.Stat(prompt); err != nil || statErr != nil || !strings.Contains(string(out), prompt) {
			t.Fatalf("rating prompt was not installed: %s (%v, %v)", out, err, statErr)
		}
	}
	publisher, err := os.ReadFile(filepath.Join(program, "model", "publisher.pem"))
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(publisher)) != modelPin {
		t.Fatalf("model publisher was not installed: %v", err)
	}
	for _, name := range []string{"provenance.json", "provenance.p7s"} {
		requireInstalledProvenance(t, pkg, program, name)
	}
	logQualificationPackage(t, pkg, pin, commit)
	files, err := filepath.Glob(filepath.Join(root, "evidence", "spool-*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("installer reported success with no evidence: %v", err)
	}
	for _, path := range files {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var envelope contracts.EvidenceEnvelopeV1
		if err := json.Unmarshal(data, &envelope); err != nil {
			t.Fatal(err)
		}
		if err := envelope.VerifySignature(encodedKey); err != nil {
			t.Fatal(err)
		}
		payload, err := base64.StdEncoding.DecodeString(envelope.PayloadBase64)
		if err != nil {
			t.Fatal(err)
		}
		var telemetry contracts.TelemetryV2
		if err := json.Unmarshal(payload, &telemetry); err != nil {
			t.Fatal(err)
		}
		if telemetry.Source != "endpoint" || telemetry.DeviceID != testToken().DeviceID ||
			telemetry.Metrics.MemoryPercent == nil || telemetry.Metrics.MemoryPercent.Value == nil {
			t.Fatal("expected real Windows memory telemetry bound to the fixture admission")
		}
	}
	t.Logf("verified %d signed real Windows telemetry envelopes against the fixture admission key", len(files))
	if upgrade {
		server.Close()
		verifyWindowsReleaseUpgrade(t, root, program, uninstall, private, encodedKey, requests.Load)
	}
}

func requireInstalledProvenance(t *testing.T, pkg, installed, name string) {
	t.Helper()
	want, err := os.ReadFile(filepath.Join(pkg, name))
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(installed, name))
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("installed %s differs from the verified package: %v", name, err)
	}
}

func logQualificationPackage(t *testing.T, pkg, pin, commit string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(pkg, "provenance.json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		ArchiveSHA256 string `json:"archive_sha256"`
		Toolchain     string `json:"go_toolchain"`
		ModelIncluded bool   `json:"model_included"`
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		t.Fatal(err)
	}
	t.Logf("verified package: source=%s archive_sha256=%s signer_sha256=%s toolchain=%s model_included=%t",
		commit, manifest.ArchiveSHA256, pin, manifest.Toolchain, manifest.ModelIncluded)
}

// TestWindowsCopyEnrollmentConfigACL exercises real Windows NTFS ACLs through
// Distribution.ps1's Copy-EnrollmentConfig and Copy-Input -Secret helpers on a
// Windows runner.
func TestWindowsCopyEnrollmentConfigACL(t *testing.T) {
	if _, err := exec.LookPath("pwsh"); err != nil {
		t.Skip("pwsh is not available on PATH")
	}
	dist, err := filepath.Abs("../../packaging/windows/Distribution.ps1")
	if err != nil {
		t.Fatal(err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	currentSid := user.User.Sid.String()
	baseDacl := "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + currentSid + ")"

	// The runner's TEMP is an 8.3 short path (RUNNER~1); PowerShell reports the
	// long path, so compare against that.
	tmp, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := contracts.EnrollmentConfigV1{
		SchemaVersion: contracts.EnrollmentConfigV1Version,
		DeploymentID:  "deployment:win-acl-test",
		InstallerID:   strings.Repeat("a", 32),
		Origins:       []string{"https://controller.example"},
		CAPEM:         nil,
		DevicePrefix:  "win-acl",
		InstallerKey:  strings.Repeat("b", 64),
		ExpiresAt:     "2027-06-01T12:00:00Z",
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("fixture enrollment config invalid: %v", err)
	}
	cfgBytes, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(tmp, "device-audit-enrollment.json")
	if err := os.WriteFile(cfgPath, cfgBytes, 0600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { setTestACL(t, cfgPath, baseDacl) })

	runDist := func(script, inPath, outPath string) ([]byte, error) {
		cmd := exec.Command("pwsh", "-NoProfile", "-NonInteractive", "-Command",
			"$ErrorActionPreference = 'Stop'; Set-StrictMode -Version Latest; "+
				"$trustedAccounts = @('S-1-5-18', 'S-1-5-32-544', [Security.Principal.WindowsIdentity]::GetCurrent().User.Value); "+
				". $env:TEST_DIST; "+
				// Print the raw message: the default error view wraps long
				// lines, which splits the icacls command the tests look for.
				"try { "+script+" } catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }")
		cmd.Env = append(os.Environ(),
			"TEST_DIST="+dist,
			"TEST_IN="+inPath,
			"TEST_OUT="+outPath,
		)
		return cmd.CombinedOutput()
	}

	t.Run("accepts broad read ACL", func(t *testing.T) {
		setTestACL(t, cfgPath, baseDacl+"(A;;FR;;;BU)(A;;FR;;;AU)")
		outPath := filepath.Join(tmp, "staged-read.json")
		out, err := runDist("$r = Copy-EnrollmentConfig $env:TEST_IN $env:TEST_OUT; Write-Output $r.RemovableMedia", cfgPath, outPath)
		if err != nil {
			t.Fatalf("Copy-EnrollmentConfig refused broad read ACL: %s (%v)", out, err)
		}
		if strings.TrimSpace(string(out)) != "False" {
			t.Fatalf("expected RemovableMedia=False on NTFS, got %q", strings.TrimSpace(string(out)))
		}
		got, err := os.ReadFile(outPath)
		if err != nil || !bytes.Equal(got, cfgBytes) {
			t.Fatalf("staged config mismatch: %v", err)
		}
	})

	broadWriteCases := []struct {
		name string
		ace  string
	}{
		{name: "Everyone write", ace: "(A;;FW;;;WD)"},
		{name: "Users modify", ace: "(A;;0x1301bf;;;BU)"},
		{name: "Users WriteDAC", ace: "(A;;WD;;;BU)"},
		{name: "Users WriteOwner", ace: "(A;;WO;;;BU)"},
	}
	for _, tc := range broadWriteCases {
		t.Run("refuses "+tc.name, func(t *testing.T) {
			setTestACL(t, cfgPath, baseDacl+tc.ace)
			outPath := filepath.Join(tmp, "staged-bad-"+strings.ReplaceAll(tc.name, " ", "-")+".json")
			out, err := runDist("$null = Copy-EnrollmentConfig $env:TEST_IN $env:TEST_OUT", cfgPath, outPath)
			if err == nil {
				t.Fatalf("Copy-EnrollmentConfig accepted %s", tc.name)
			}
			text := string(out)
			if !strings.Contains(text, "icacls") || strings.Contains(text, cfg.InstallerKey) {
				t.Fatalf("unexpected refusal for %s: %s", tc.name, text)
			}
			if _, statErr := os.Stat(outPath); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("staged file remained after refusal: %v", statErr)
			}
		})
	}

	t.Run("refuses reparse point", func(t *testing.T) {
		setTestACL(t, cfgPath, baseDacl)
		linkPath := filepath.Join(tmp, "link-enrollment.json")
		if err := os.Symlink(cfgPath, linkPath); err != nil {
			t.Skipf("symlink creation unavailable in this Windows session: %v", err)
		}
		outPath := filepath.Join(tmp, "staged-link.json")
		if out, err := runDist("$null = Copy-EnrollmentConfig $env:TEST_IN $env:TEST_OUT", linkPath, outPath); err == nil {
			t.Fatalf("Copy-EnrollmentConfig accepted reparse point: %s", out)
		}
		if _, statErr := os.Stat(outPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("staged file remained after reparse point refusal: %v", statErr)
		}
	})

	t.Run("keeps strict -Secret refusal with exact icacls fix", func(t *testing.T) {
		bootstrapPath := filepath.Join(tmp, "bootstrap.json")
		if err := os.WriteFile(bootstrapPath, []byte(`{"token":"fixture"}`), 0600); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { setTestACL(t, bootstrapPath, baseDacl) })
		setTestACL(t, bootstrapPath, baseDacl+"(A;;FR;;;BU)")
		outPath := filepath.Join(tmp, "staged-bootstrap.json")
		out, err := runDist("Copy-Input $env:TEST_IN $env:TEST_OUT 16KB -Secret", bootstrapPath, outPath)
		if err == nil {
			t.Fatalf("Copy-Input -Secret accepted broad read ACL")
		}
		text := string(out)
		wantFix := fmt.Sprintf(`icacls "%s" /inheritance:r /grant:r "*S-1-5-18:(F)" "*S-1-5-32-544:(F)"`, bootstrapPath)
		if !strings.Contains(text, "Restrict the enrollment credential file") || !strings.Contains(text, wantFix) {
			t.Fatalf("Copy-Input -Secret refusal missing expected icacls fix %q:\n%s", wantFix, text)
		}
		if _, statErr := os.Stat(outPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("staged bootstrap remained after refusal: %v", statErr)
		}
	})
}
