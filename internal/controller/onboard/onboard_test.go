package onboard

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

func testConfig(t *testing.T) contracts.EnrollmentConfigV1 {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	return contracts.EnrollmentConfigV1{
		SchemaVersion: contracts.EnrollmentConfigV1Version, DeploymentID: "deployment:test", InstallerID: strings.Repeat("a", 32),
		Origins: []string{"https://one.example", "https://two.example:8443"}, CAPEM: &ca, DevicePrefix: "lab-a",
		InstallerKey: strings.Repeat("b", 64), ExpiresAt: "2027-01-01T00:00:00Z",
	}
}

func TestRenderFillsEveryValueInItsQuotedPlace(t *testing.T) {
	config := testConfig(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, AgentFile("linux-arm64")), []byte("agent"), 0o755); err != nil {
		t.Fatal(err)
	}
	agents, err := LoadAgents(dir)
	if err != nil || len(agents) != 1 || agents[0].Target != "linux-arm64" {
		t.Fatalf("agents=%v err=%v", agents, err)
	}
	script, err := Render(config, "Lab A\r\n$(reboot)", agents)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"# Device Audit onboarding: Lab A  $(reboot)\n",
		"origins='https://one.example https://two.example:8443'\n",
		"controller_agents='linux-arm64=" + agents[0].SHA256 + "'\n",
		"<<'DEVICE_AUDIT_CONTROLLER_CA'\n" + strings.TrimSpace(*config.CAPEM) + "\nDEVICE_AUDIT_CONTROLLER_CA\n",
		"prefix='lab-a'\n",
		"sh device-audit-onboard-lab-a.sh --archive",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("script lacks %q", want)
		}
	}
	if strings.Contains(script, "@@") {
		t.Error("unfilled placeholder")
	}
	path := filepath.Join(t.TempDir(), "onboard.sh")
	if err := os.WriteFile(path, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("sh", "-n", path).CombinedOutput(); err != nil {
		t.Fatalf("sh -n: %v %s", err, out)
	}
}

func TestRenderRefusesValuesThatCouldEndTheirQuoting(t *testing.T) {
	config := testConfig(t)
	bad := config
	bad.DevicePrefix = "lab'a"
	if _, err := Render(bad, "x", nil); err == nil {
		t.Error("accepted a quote in the prefix")
	}
	bad = config
	bad.Origins = []string{"https://one.example/'x"}
	if _, err := Render(bad, "x", nil); err == nil {
		t.Error("accepted a path in an origin")
	}
	bad.Origins = []string{"https://one.example", "https://x';id;'x"}
	if _, err := Render(bad, "x", nil); err == nil {
		t.Error("accepted shell syntax in an origin host")
	}
	if _, err := Render(config, "x", []Agent{{Target: "linux-amd64", SHA256: "x'"}}); err == nil {
		t.Error("accepted a malformed agent digest")
	}
	if _, err := Render(config, "x", []Agent{{Target: "windows-amd64", SHA256: strings.Repeat("0", 64)}}); err == nil {
		t.Error("accepted an unknown agent target")
	}
	if _, err := LoadAgents(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("accepted a missing agent directory")
	}
}
