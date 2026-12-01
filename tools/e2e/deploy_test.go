//go:build linux

package e2e

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/infra/database"
)

const (
	deploymentID    = "e2e"
	relayHostname   = "relay.e2e.test"
	githubClientID  = "e2e-console"
	githubOrg       = "e2e-org"
	githubAdminTeam = "e2e-admins"
	// Accounts on the fake GitHub. A session subject is the numeric user ID.
	adminLogin    = "e2e-admin"
	adminSubject  = "5001"
	strangerLogin = "e2e-stranger"
	no2FALogin    = "e2e-no-2fa"
)

var githubUsers = map[string]fakeGitHubUser{
	adminLogin:    {ID: 5001, TwoFactor: true, Member: true},
	strangerLogin: {ID: 5002, TwoFactor: true, Member: false},
	no2FALogin:    {ID: 5003, TwoFactor: false, Member: true},
}

// binaries are the real executables the journeys run, built once per run.
type binaries struct {
	controller, relay, agent, backup string
}

// stack is one self-contained deployment on this host: a database of its own,
// the key and configuration directories the deploy bootstrap would create, an
// fake GitHub, and the controller and relay processes.
type stack struct {
	t     testing.TB
	bins  binaries
	root  string
	logs  string
	dbURL string // database of this stack
	admin *sql.DB

	secrets, config, state string
	journal                string // revocation journal, kept apart from the database and backups
	controllerPort         int
	relayPort              int
	controllerCert         []byte
	relayCert              []byte
	meshKey                string // controller mesh public key, hex
	github                 *fakeGitHub
	trustFile              string

	mu    sync.Mutex
	procs map[string]*proc
}

func (s *stack) origin() string { return fmt.Sprintf("https://127.0.0.1:%d", s.controllerPort) }

// newStack provisions a deployment the way infra/deploy/bootstrap.sh does, with
// the same binaries, then returns it without starting anything.
func newStack(t testing.TB, bins binaries, baseURL, name string) *stack {
	t.Helper()
	s := &stack{t: t, bins: bins, procs: map[string]*proc{}}
	s.root = t.TempDir()
	s.logs = filepath.Join(s.root, "logs")
	s.secrets, s.config, s.state = filepath.Join(s.root, "secrets"), filepath.Join(s.root, "config"), filepath.Join(s.root, "state")
	s.journal = filepath.Join(s.root, "journal")
	for _, dir := range []string{s.logs, s.secrets, s.config, s.state, s.journal} {
		must(t, os.MkdirAll(dir, 0o700))
	}
	s.createDatabase(baseURL, name)
	s.controllerPort, s.relayPort = freePort(t), freePort(t)
	s.github = newFakeGitHub(t, githubClientID, "e2e-client-secret", githubUsers)
	s.provision()
	t.Cleanup(s.shutdown)
	return s
}

func (s *stack) createDatabase(baseURL, name string) {
	t := s.t
	parsed, err := url.Parse(baseURL)
	must(t, err)
	adminURL := *parsed
	adminURL.Path = "/postgres"
	ctx := context.Background()
	admin, err := database.Open(ctx, adminURL.String())
	must(t, err)
	s.admin = admin
	dbName := fmt.Sprintf("e2e_%s_%d", name, time.Now().UnixNano())
	_, err = admin.Exec(`CREATE DATABASE "` + dbName + `"`)
	must(t, err)
	t.Cleanup(func() {
		if _, err := admin.Exec(`DROP DATABASE "` + dbName + `" WITH (FORCE)`); err != nil {
			t.Errorf("drop database %s: %v", dbName, err)
		}
		admin.Close()
	})
	parsed.Path = "/" + dbName
	s.dbURL = parsed.String()
}

// openDB returns a direct connection to this stack's database for assertions.
func (s *stack) openDB() *sql.DB {
	db, err := database.Open(context.Background(), s.dbURL)
	must(s.t, err)
	s.t.Cleanup(func() { db.Close() })
	return db
}

func (s *stack) provision() {
	t := s.t
	// TLS: the controller serves 127.0.0.1; the relay serves its DNS name and
	// is reached by the pinned certificate hash in the region file.
	cert, key := selfSigned(t, []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
	s.controllerCert = cert
	writeFile(t, filepath.Join(s.secrets, "controller.crt"), cert, 0o600)
	writeFile(t, filepath.Join(s.secrets, "controller.key"), key, 0o600)
	relayCert, relayKey := selfSigned(t, []string{relayHostname}, nil)
	s.relayCert = relayCert
	writeFile(t, filepath.Join(s.secrets, "relay.crt"), relayCert, 0o600)
	writeFile(t, filepath.Join(s.secrets, "relay.key"), relayKey, 0o600)
	// Three separate Ed25519 keys plus the model publisher public key.
	for _, name := range []string{"ack", "audit", "diagnostic"} {
		_, private, err := ed25519.GenerateKey(rand.Reader)
		must(t, err)
		der, err := x509.MarshalPKCS8PrivateKey(private)
		must(t, err)
		writeFile(t, filepath.Join(s.secrets, name+".key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600)
	}
	publisher, _, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	publisherDER, err := x509.MarshalPKIXPublicKey(publisher)
	must(t, err)
	writeFile(t, filepath.Join(s.secrets, "model-publisher.pub"), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publisherDER}), 0o600)
	// The same bootstrap steps as infra/deploy/bootstrap.sh, run by the real binaries.
	s.run(s.bins.relay, nil, "--init-key", "--key-file", filepath.Join(s.secrets, "relay-node.key"))
	meshKey := s.run(s.bins.controller, nil, "--mesh-init", "--mesh-state-dir", filepath.Join(s.state, "mesh"))
	s.meshKey = strings.TrimSpace(meshKey)
	writeFile(t, filepath.Join(s.config, "relay-admission.json"), []byte(fmt.Sprintf(`{"version":"device-audit.relay-admission.v1","network_public_keys":["%s"]}`+"\n", s.meshKey)), 0o600)
	pin := sha256.Sum256(certDER(t, relayCert))
	region := s.run(s.bins.relay, nil, "--print-region", "--hostname", relayHostname, "--port", fmt.Sprint(s.relayPort), "--ipv4", "127.0.0.1", "--cert-name", "sha256-raw:"+hex.EncodeToString(pin[:]))
	writeFile(t, filepath.Join(s.config, "derp-region.json"), []byte(region), 0o600)
	// The backup tool requires a chain descriptor file. Anchoring is not enabled
	// in this stack: the controller is not given --chain-descriptor-file.
	writeFile(t, filepath.Join(s.config, "chain-descriptor.json"), []byte(chainDescriptor), 0o600)
	// The controller trusts the fake GitHub's certificate only.
	s.trustFile = filepath.Join(s.root, "trust.pem")
	writeFile(t, s.trustFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.github.server.Certificate().Raw}), 0o600)
}

const chainDescriptor = `{"policy_version":"device-audit.chain-policy.v1","adapter_id":"local-evm-registry-v1","environment":"local","chain_id":31337,"enabled":true,
"contract_address":"0x0000000000000000000000000000000000000001","runtime_code_keccak256":"0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
"deployment_transaction_hash":"0x1111111111111111111111111111111111111111111111111111111111111111","deployment_block_hash":"0x2222222222222222222222222222222222222222222222222222222222222222",
"administrator_multisig":"0x0000000000000000000000000000000000000002","administrator_threshold":2,"administrator_owner_count":3,"writer_address":"0x0000000000000000000000000000000000000003",
"signer_service_reference":"signer:e2e","trusted_verifier_reference":"verifier:e2e","independent_rpc_reference":"rpc:e2e",
"finality":"verified-canonical-l2-at-or-below-l1-derived-finalized-head","max_total_fee_wei":"100000000000000","rolling_24h_fee_budget_wei":"1000000000000000"}
`

// controllerArgs and controllerEnv start the controller as infra/deploy does,
// without anchoring, which needs a chain node.
func (s *stack) controllerArgs() []string {
	return []string{
		"--listen=127.0.0.1:" + fmt.Sprint(s.controllerPort),
		"--transport=mesh",
		"--mesh-state-dir=" + filepath.Join(s.state, "mesh"),
		"--derp-region-file=" + filepath.Join(s.config, "derp-region.json"),
		"--ack-key-file=" + filepath.Join(s.secrets, "ack.key"),
		"--tls-cert-file=" + filepath.Join(s.secrets, "controller.crt"),
		"--tls-key-file=" + filepath.Join(s.secrets, "controller.key"),
		"--model-publisher-key-file=" + filepath.Join(s.secrets, "model-publisher.pub"),
		"--audit-signing-key-file=" + filepath.Join(s.secrets, "audit.key"),
		"--diagnostic-signing-key-file=" + filepath.Join(s.secrets, "diagnostic.key"),
		// SEC12 #311 and SEC13 #312: the journal a restore re-applies, and the relay
		// admission file the controller keeps current.
		"--revocation-journal-dir=" + s.journal,
		"--relay-admission-file=" + filepath.Join(s.config, "relay-admission.json"),
	}
}

func (s *stack) controllerEnv() []string {
	return []string{
		"DEVICE_AUDIT_DATABASE_URL=" + s.dbURL,
		"DEVICE_AUDIT_DEPLOYMENT_ID=" + deploymentID,
		"DEVICE_AUDIT_PUBLIC_ORIGIN=" + s.origin(),
		"DEVICE_AUDIT_GITHUB_CLIENT_ID=" + githubClientID,
		"DEVICE_AUDIT_GITHUB_CLIENT_SECRET=e2e-client-secret",
		"DEVICE_AUDIT_GITHUB_ORG=" + githubOrg,
		"DEVICE_AUDIT_GITHUB_ADMIN_TEAM=" + githubAdminTeam,
		"DEVICE_AUDIT_GITHUB_REDIRECT_URL=" + s.origin() + "/auth/callback",
		"DEVICE_AUDIT_GITHUB_WEB_URL=" + s.github.URL(),
		"DEVICE_AUDIT_GITHUB_API_URL=" + s.github.URL(),
		"SSL_CERT_FILE=" + s.trustFile,
	}
}

func (s *stack) startController() *proc {
	return s.start("controller", s.bins.controller, s.controllerArgs(), s.controllerEnv())
}

func (s *stack) startRelay() *proc {
	return s.start("relay", s.bins.relay, []string{
		"--listen=127.0.0.1:" + fmt.Sprint(s.relayPort),
		"--hostname=" + relayHostname,
		"--tls-cert=" + filepath.Join(s.secrets, "relay.crt"),
		"--tls-key=" + filepath.Join(s.secrets, "relay.key"),
		"--key-file=" + filepath.Join(s.secrets, "relay-node.key"),
		"--admission-file=" + filepath.Join(s.config, "relay-admission.json"),
	}, nil)
}

// proc is one running binary with its combined output captured to a file.
type proc struct {
	name string
	cmd  *exec.Cmd
	log  string
	done chan struct{}
	err  error
}

// start runs a long-lived process with a clean environment. Stray operator
// settings in the test's own environment never reach it.
func (s *stack) start(name, bin string, args, env []string) *proc {
	t := s.t
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if old := s.procs[name]; old != nil && !old.exited() {
		t.Fatalf("%s is already running", name)
	}
	logPath := filepath.Join(s.logs, fmt.Sprintf("%s-%d.log", name, time.Now().UnixNano()))
	logFile, err := os.Create(logPath)
	must(t, err)
	cmd := exec.Command(bin, args...)
	cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + s.root}, env...)
	cmd.Stdout, cmd.Stderr = logFile, logFile
	must(t, cmd.Start())
	p := &proc{name: name, cmd: cmd, log: logPath, done: make(chan struct{})}
	go func() {
		p.err = cmd.Wait()
		logFile.Close()
		close(p.done)
	}()
	s.procs[name] = p
	return p
}

func (p *proc) exited() bool {
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

// stop sends SIGTERM and waits; a process that ignores it is killed and reported.
func (s *stack) stop(name string) {
	s.mu.Lock()
	p := s.procs[name]
	s.mu.Unlock()
	if p == nil || p.exited() {
		return
	}
	_ = p.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-p.done:
	case <-time.After(15 * time.Second):
		_ = p.cmd.Process.Kill()
		<-p.done
		s.t.Errorf("%s ignored SIGTERM for 15s and was killed", name)
	}
}

// crash kills a process without a clean shutdown.
func (s *stack) crash(name string) {
	s.mu.Lock()
	p := s.procs[name]
	s.mu.Unlock()
	if p == nil || p.exited() {
		return
	}
	_ = p.cmd.Process.Kill()
	<-p.done
}

func (s *stack) running(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.procs[name]
	return p != nil && !p.exited()
}

func (s *stack) shutdown() {
	s.mu.Lock()
	names := make([]string, 0, len(s.procs))
	for name := range s.procs {
		names = append(names, name)
	}
	s.mu.Unlock()
	for _, name := range names {
		s.stop(name)
	}
	if s.t.Failed() {
		s.dumpLogs()
	}
	s.saveLogs()
}

// dumpLogs prints the tail of every process log so a failure explains itself.
func (s *stack) dumpLogs() {
	entries, _ := os.ReadDir(s.logs)
	for _, entry := range entries {
		data, _ := os.ReadFile(filepath.Join(s.logs, entry.Name()))
		if len(data) > 6000 {
			data = data[len(data)-6000:]
		}
		s.t.Logf("---- %s ----\n%s", entry.Name(), redact(data))
	}
}

// saveLogs copies the logs to E2E_ARTIFACT_DIR for the CI artifact upload.
func (s *stack) saveLogs() {
	dir := os.Getenv("E2E_ARTIFACT_DIR")
	if dir == "" {
		return
	}
	entries, _ := os.ReadDir(s.logs)
	_ = os.MkdirAll(dir, 0o755)
	for _, entry := range entries {
		data, _ := os.ReadFile(filepath.Join(s.logs, entry.Name()))
		_ = os.WriteFile(filepath.Join(dir, filepath.Base(s.root)+"-"+entry.Name()), redact(data), 0o644)
	}
}

// redact drops any line carrying a bearer or session value from saved logs.
func redact(data []byte) []byte {
	var out [][]byte
	for _, line := range bytes.Split(data, []byte("\n")) {
		lower := bytes.ToLower(line)
		if bytes.Contains(lower, []byte("bearer ")) || bytes.Contains(lower, []byte("secret")) || bytes.Contains(lower, []byte("cookie")) {
			line = []byte("[line withheld]")
		}
		out = append(out, line)
	}
	return bytes.Join(out, []byte("\n"))
}

// run executes a short-lived command and returns its stdout. A failure stops
// the test with the command's stderr.
func (s *stack) run(bin string, stdin []byte, args ...string) string {
	s.t.Helper()
	out, errOut, err := s.exec(bin, stdin, nil, args...)
	if err != nil {
		s.t.Fatalf("%s %s failed: %v\n%s", filepath.Base(bin), strings.Join(args, " "), err, errOut)
	}
	return out
}

func (s *stack) exec(bin string, stdin []byte, env []string, args ...string) (string, string, error) {
	cmd := exec.Command(bin, args...)
	cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + s.root}, env...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	done := make(chan error, 1)
	if err := cmd.Start(); err != nil {
		return "", "", err
	}
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		return stdout.String(), stderr.String(), err
	case <-ctx.Done():
		_ = cmd.Process.Kill()
		<-done
		return stdout.String(), stderr.String(), fmt.Errorf("timed out after 2m")
	}
}

func selfSigned(t testing.TB, dns []string, ips []net.IP) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	must(t, err)
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "device-audit-e2e"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: dns, IPAddresses: ips, BasicConstraintsValid: true, IsCA: true,
	}
	template.KeyUsage |= x509.KeyUsageCertSign
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	must(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	must(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

func certDER(t testing.TB, certPEM []byte) []byte {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("certificate is not PEM")
	}
	return block.Bytes
}

func freePort(t testing.TB) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func writeFile(t testing.TB, path string, data []byte, mode os.FileMode) {
	t.Helper()
	must(t, os.MkdirAll(filepath.Dir(path), 0o700))
	must(t, os.WriteFile(path, data, mode))
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func mustJSON(t testing.TB, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	must(t, err)
	return data
}
