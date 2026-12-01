//go:build linux

package e2e

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// console is an operator's browser-less client. It signs in through the real
// GitHub OAuth flow, so cookies, CSRF and the Origin check run as they do for a browser.
type console struct {
	t      testing.TB
	s      *stack
	client *http.Client
	csrf   string
	role   string
}

func (s *stack) newConsole() *console {
	jar, err := cookiejar.New(nil)
	must(s.t, err)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(s.controllerCert)
	pool.AddCert(s.github.server.Certificate())
	return &console{t: s.t, s: s, client: &http.Client{
		Jar: jar, Timeout: 30 * time.Second,
		Transport: &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}, DisableKeepAlives: true},
	}}
}

// login completes the authorization code flow as a GitHub login and reads the
// session. It returns the HTTP status of the session read after the flow.
func (c *console) login(login string) int {
	c.t.Helper()
	c.s.github.SetLogin(login)
	response, err := c.client.Get(c.s.origin() + "/auth/login")
	must(c.t, err)
	io.Copy(io.Discard, response.Body)
	response.Body.Close()
	return c.refreshSession()
}

// loginWithWrongState runs the flow as login but returns to the callback with a
// different state, and reports the callback status.
func (c *console) loginWithWrongState(login string) int {
	c.t.Helper()
	c.s.github.SetLogin(login)
	noFollow := *c.client
	noFollow.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	location := c.s.origin() + "/auth/login"
	for range 2 { // controller -> GitHub authorize -> controller callback
		response, err := noFollow.Get(location)
		must(c.t, err)
		io.Copy(io.Discard, response.Body)
		response.Body.Close()
		if response.StatusCode != http.StatusFound {
			c.t.Fatalf("GET %s = %d, want 302", location, response.StatusCode)
		}
		location = response.Header.Get("Location")
	}
	callback, err := url.Parse(location)
	must(c.t, err)
	query := callback.Query()
	query.Set("state", "wrong-"+query.Get("state"))
	callback.RawQuery = query.Encode()
	response, err := noFollow.Get(callback.String())
	must(c.t, err)
	io.Copy(io.Discard, response.Body)
	response.Body.Close()
	return response.StatusCode
}

func (c *console) refreshSession() int {
	c.t.Helper()
	status, body := c.do("GET", "/auth/session", nil)
	c.csrf, c.role = "", ""
	if status == http.StatusOK {
		var session struct {
			CSRF string `json:"csrf_token"`
			Role string `json:"role"`
		}
		must(c.t, json.Unmarshal(body, &session))
		c.csrf, c.role = session.CSRF, session.Role
	}
	return status
}

// do sends a request with the session cookie. State-changing calls carry the
// configured Origin and the CSRF token, as the console page does.
func (c *console) do(method, path string, body any) (int, []byte) {
	c.t.Helper()
	return c.doWith(method, path, body, true)
}

// doBare sends a state-changing request without Origin or CSRF to prove refusal.
func (c *console) doBare(method, path string, body any) (int, []byte) {
	c.t.Helper()
	return c.doWith(method, path, body, false)
}

func (c *console) doWith(method, path string, body any, protections bool) (int, []byte) {
	c.t.Helper()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(mustJSON(c.t, body))
	}
	request, err := http.NewRequest(method, c.s.origin()+path, reader)
	must(c.t, err)
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if protections && method != http.MethodGet {
		request.Header.Set("Origin", c.s.origin())
		request.Header.Set("X-CSRF-Token", c.csrf)
	}
	response, err := c.client.Do(request)
	must(c.t, err)
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, 4<<20))
	must(c.t, err)
	return response.StatusCode, data
}

// get decodes a JSON response and requires status 200.
func (c *console) get(path string, into any) {
	c.t.Helper()
	status, data := c.do("GET", path, nil)
	if status != http.StatusOK {
		c.t.Fatalf("GET %s = %d, want 200: %s", path, status, data)
	}
	if into != nil {
		must(c.t, json.Unmarshal(data, into))
	}
}

// anonymous returns the status of an unauthenticated request.
func (s *stack) anonymous(method, path string, body []byte) int {
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(s.controllerCert)
	client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}, DisableKeepAlives: true}}
	request, err := http.NewRequest(method, s.origin()+path, bytes.NewReader(body))
	must(s.t, err)
	request.Header.Set("Origin", s.origin())
	response, err := client.Do(request)
	must(s.t, err)
	defer response.Body.Close()
	io.Copy(io.Discard, response.Body)
	return response.StatusCode
}

// healthz reads the controller's configuration report.
func (s *stack) healthz() (map[string]any, error) {
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(s.controllerCert)
	client := &http.Client{Timeout: 5 * time.Second,
		Transport: &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}, DisableKeepAlives: true}}
	response, err := client.Get(s.origin() + "/healthz")
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	var report map[string]any
	if err := json.NewDecoder(response.Body).Decode(&report); err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		return report, fmt.Errorf("healthz status %d", response.StatusCode)
	}
	return report, nil
}

// waitHealthy waits for the controller to answer /healthz or exit.
func (s *stack) waitHealthy(name string) map[string]any {
	s.t.Helper()
	deadline := time.Now().Add(90 * time.Second)
	for {
		if !s.running(name) {
			s.dumpLogs()
			s.t.Fatalf("%s exited before it became healthy", name)
		}
		report, err := s.healthz()
		if err == nil {
			return report
		}
		if time.Now().After(deadline) {
			s.dumpLogs()
			s.t.Fatalf("%s not healthy after 90s: %v", name, err)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// endpoint is one device: a state directory used only through the real agent binary.
type endpoint struct {
	t       testing.TB
	s       *stack
	id      string
	dir     string
	ackPub  string
	rawKeys string
}

func (s *stack) newEndpoint(id string) *endpoint {
	dir := filepath.Join(s.root, "endpoints", id)
	must(s.t, os.MkdirAll(dir, 0o700))
	return &endpoint{t: s.t, s: s, id: id, dir: dir}
}

// ackPublicKey writes the controller acknowledgement public key the way an
// operator would distribute it to an endpoint, and returns its path.
func (e *endpoint) ackPublicKey() string {
	if e.ackPub != "" {
		return e.ackPub
	}
	data, err := os.ReadFile(filepath.Join(e.s.secrets, "ack.key"))
	must(e.t, err)
	block, _ := pem.Decode(data)
	if block == nil {
		e.t.Fatal("ack key is not PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	must(e.t, err)
	der, err := x509.MarshalPKIXPublicKey(parsed.(ed25519.PrivateKey).Public())
	must(e.t, err)
	e.ackPub = filepath.Join(e.dir, "..", e.id+"-controller-ack.pub")
	writeFile(e.t, e.ackPub, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600)
	return e.ackPub
}

func (e *endpoint) caFile() string {
	path := filepath.Join(e.s.root, "controller-ca.pem")
	if _, err := os.Stat(path); err != nil {
		writeFile(e.t, path, e.s.controllerCert, 0o600)
	}
	return path
}

// enroll runs the real agent against the real enrollment API with a bootstrap
// token. It returns stdout, stderr and the process error.
func (e *endpoint) enroll(token []byte) (string, string, error) {
	return e.s.exec(e.s.bins.agent, token, nil, "--enroll", "--state-dir", e.dir, "--enrollment-origin", e.s.origin(), "--ca-file", e.caFile())
}

func (e *endpoint) status() (contracts.EnrollmentAcceptedV1, error) {
	var receipt contracts.EnrollmentAcceptedV1
	out, errOut, err := e.s.exec(e.s.bins.agent, nil, nil, "--identity-status", "--state-dir", e.dir)
	if err != nil {
		return receipt, fmt.Errorf("%w: %s", err, errOut)
	}
	return receipt, json.Unmarshal([]byte(out), &receipt)
}

// sign signs a telemetry v2 payload with the endpoint's admitted identity.
func (e *endpoint) sign(payload []byte) []byte {
	e.t.Helper()
	out, errOut, err := e.s.exec(e.s.bins.agent, payload, nil, "--sign-evidence", "--state-dir", e.dir)
	if err != nil {
		e.t.Fatalf("sign evidence: %v: %s", err, errOut)
	}
	return []byte(out)
}

// send delivers one signed envelope over the mesh through the relay and
// returns the acknowledgement the controller signed.
func (e *endpoint) send(envelope []byte) (contracts.AcknowledgementV1, string, error) {
	e.t.Helper()
	out, errOut, err := e.s.exec(e.s.bins.agent, envelope, nil,
		"--transport", "mesh", "--state-dir", e.dir,
		"--mesh-server-key", e.s.meshKey,
		"--controller-ack-key-file", e.ackPublicKey(),
		"--derp-region-file", filepath.Join(e.s.config, "derp-region.json"))
	var ack contracts.AcknowledgementV1
	if out != "" {
		_ = json.Unmarshal([]byte(out), &ack)
	}
	return ack, errOut, err
}

// telemetry builds a valid endpoint-source telemetry v2 payload. The source is
// "fixture": the harness runs no Windows collector and states no device measurement.
func telemetry(t testing.TB, device string, at time.Time, cpu float64) []byte {
	t.Helper()
	payload := contracts.TelemetryV2{
		SchemaVersion: contracts.TelemetryV2Version, DeviceID: device, CollectedAt: at.UTC().Truncate(time.Second), Source: "fixture",
		Metrics:       contracts.MetricsV2{CPUUtilization: &contracts.MetricV2{Value: &cpu, Unit: "percent"}},
		Inventory:     contracts.InventoryV2{Components: []contracts.ComponentV2{}},
		LogReferences: []contracts.LogReferenceV2{},
	}
	if err := payload.Validate(); err != nil {
		t.Fatalf("test payload invalid: %v", err)
	}
	return mustJSON(t, payload)
}

func contains(haystack, needle string) bool { return strings.Contains(haystack, needle) }

var _ = context.Background

// waitRelayAdmission waits for the controller to publish a change to the relay
// admission file: an enrolled endpoint's network key is added without an operator
// edit (SEC13 #312), and a revoked endpoint's key is removed.
func (s *stack) waitRelayAdmission(networkKey string, want bool) {
	s.t.Helper()
	path := filepath.Join(s.config, "relay-admission.json")
	deadline := time.Now().Add(30 * time.Second)
	for {
		data, err := os.ReadFile(path)
		must(s.t, err)
		var admission struct {
			Version string   `json:"version"`
			Keys    []string `json:"network_public_keys"`
		}
		must(s.t, json.Unmarshal(data, &admission))
		if slices.Contains(admission.Keys, networkKey) == want {
			if !slices.Contains(admission.Keys, s.meshKey) {
				s.t.Fatal("the controller's own mesh key left the relay admission file")
			}
			return
		}
		if time.Now().After(deadline) {
			s.t.Fatalf("relay admission file did not reach admitted=%v for %s: %s", want, networkKey, data)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// installMeshAddress copies the controller's private mesh address into the
// endpoint's identity directory, the step an installer performs after
// enrollment. The controller writes the address to its mesh state at startup.
func (e *endpoint) installMeshAddress() {
	e.t.Helper()
	data, err := os.ReadFile(filepath.Join(e.s.state, "mesh", "mesh-address"))
	if err != nil {
		e.t.Fatalf("controller mesh address: %v", err)
	}
	writeFile(e.t, filepath.Join(e.dir, "mesh-address"), []byte(strings.TrimSpace(string(data))), 0o600)
}

// serviceConfig writes the service configuration the installer would place for
// this endpoint: its state and evidence directories and the delivery settings
// the rotation command needs. It returns the config path.
func (e *endpoint) serviceConfig() string {
	e.t.Helper()
	evidence := filepath.Join(e.s.root, "endpoints", e.id+"-evidence")
	must(e.t, os.MkdirAll(evidence, 0o700))
	cfg := map[string]any{
		"schema_version": "device-audit.endpoint-service.v1", "state_dir": e.dir, "evidence_dir": evidence,
		"max_evidence_bytes": 1 << 20,
		"delivery": map[string]any{
			"mesh_server_key":         e.s.meshKey,
			"derp_region_file":        filepath.Join(e.s.config, "derp-region.json"),
			"controller_ack_key_file": e.ackPublicKey(),
		},
	}
	path := filepath.Join(e.s.root, "endpoints", e.id+"-service.json")
	writeFile(e.t, path, mustJSON(e.t, cfg), 0o600)
	return path
}

// rotate runs the operator command `--rotate-identity` with the service stopped.
func (e *endpoint) rotate(kind string) (contracts.EnrollmentAcceptedV1, string, error) {
	e.t.Helper()
	out, errOut, err := e.s.exec(e.s.bins.agent, nil, nil, "--rotate-identity", kind, "--service-config", e.serviceConfig())
	var receipt contracts.EnrollmentAcceptedV1
	if err == nil {
		must(e.t, json.Unmarshal([]byte(out), &receipt))
	}
	return receipt, errOut, err
}
