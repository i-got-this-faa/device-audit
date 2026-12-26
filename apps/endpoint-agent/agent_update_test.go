//go:build unix

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

var updateControllerKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x45}, ed25519.SeedSize))
var testAuthority = updateAuthority{"deployment:test", "device:test", updateControllerKey.Public().(ed25519.PublicKey)}
var updateTestKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x61}, ed25519.SeedSize))

func updateTestTrust() []ed25519.PublicKey {
	return []ed25519.PublicKey{updateTestKey.Public().(ed25519.PublicKey)}
}

// fakeAgentBinary is a script, so --version runs for real.
func fakeAgentBinary(version string) []byte {
	return []byte("#!/bin/sh\necho " + version + "\n")
}

func signedTestRelease(t *testing.T, version string, agent []byte) contracts.AgentReleaseV1 {
	t.Helper()
	keyID, err := contracts.SigningKeyIDV1(updateTestTrust()[0])
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(agent)
	release := contracts.AgentReleaseV1{SchemaVersion: contracts.AgentReleaseV1Version, Version: version, SourceCommit: strings.Repeat("b", 40), SigningKeyID: keyID,
		Agents: []contracts.AgentReleaseFileV1{{Target: runtime.GOOS + "-" + runtime.GOARCH, SHA256: hex.EncodeToString(digest[:]), Size: int64(len(agent))}}}
	message, err := release.SigningBytes()
	if err != nil {
		t.Fatal(err)
	}
	release.Signature = hex.EncodeToString(ed25519.Sign(updateTestKey, message))
	return release
}

const updateTestAttempt = "0123456789abcdef0123456789abcdef"

// updateHost is an installed v1.2.0 agent whose service is a pair of hooks.
type updateHost struct {
	t *testing.T
	updateInstaller
	calls  []string
	broken string // the version whose service does not start
	// shutdown makes that look like the computer being turned off.
	shutdown bool
}

func newUpdateHost(t *testing.T) *updateHost {
	t.Helper()
	root := t.TempDir()
	h := &updateHost{t: t}
	h.linuxInstall = linuxInstall{agent: filepath.Join(root, "bin/endpoint-agent"), stateDir: filepath.Join(root, "state/identity"),
		unitDir: filepath.Join(root, "systemd/system"), user: "device-audit", group: 990}
	h.trusted, h.current, h.logf = updateTestTrust(), "v1.2.0", t.Logf
	h.run = func(_ context.Context, name string, args ...string) error {
		h.calls = append(h.calls, filepath.Base(name)+" "+args[0]+" "+h.installed())
		if args[0] == "restart" && h.installed() == h.broken {
			return errors.New("start failed")
		}
		return nil
	}
	h.running = func(context.Context) (string, error) { return "invocation", nil }
	h.stopping = func(context.Context) bool { return h.shutdown }
	for _, dir := range []string{filepath.Dir(h.agent), filepath.Join(h.stateDir, updateDownloadDir), h.updateDir()} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := replaceJSON(filepath.Join(h.updateDir(), updateAuthorityFile), testAuthority); err != nil {
		t.Fatal(err)
	}
	h.write(h.agent, fakeAgentBinary("v1.2.0"))
	h.write(h.updater(), fakeAgentBinary("v1.2.0"))
	return h
}

func (h *updateHost) write(path string, data []byte) {
	h.t.Helper()
	if err := os.WriteFile(path, data, 0o755); err != nil {
		h.t.Fatal(err)
	}
}

func (h *updateHost) versionOf(path string) string {
	data, _ := os.ReadFile(path)
	return strings.TrimSpace(strings.TrimPrefix(string(data), "#!/bin/sh\necho "))
}
func (h *updateHost) installed() string { return h.versionOf(h.agent) }

func (h *updateHost) request(release contracts.AgentReleaseV1, agent []byte) {
	h.t.Helper()
	permit := contracts.SignAgentInstall(updateControllerKey, time.Now(), testAuthority.Deployment, testAuthority.Device, runtime.GOOS+"-"+runtime.GOARCH, h.current, updateTestAttempt, release.Signature)
	data, _ := json.Marshal(updateRequest{AttemptID: updateTestAttempt, Release: release, Permit: permit})
	h.write(filepath.Join(h.stateDir, updateDownloadDir, updateAgentFile), agent)
	h.write(filepath.Join(h.stateDir, updateDownloadDir, updateRequestFile), data)
}

// want checks both copies, the recorded result and that nothing would start
// the updater again.
func (h *updateHost) want(agent, updater, reason string) {
	h.t.Helper()
	got := ""
	if failure := (&agentUpdater{stateDir: h.stateDir}).lastFailure(); failure != nil {
		got = failure.Reason
	}
	if h.installed() != agent || h.versionOf(h.updater()) != updater || got != reason {
		h.t.Fatalf("agent=%s updater=%s failure=%q, want %s %s %q", h.installed(), h.versionOf(h.updater()), got, agent, updater, reason)
	}
	for _, path := range []string{filepath.Join(h.updateDir(), updateJournalFile), filepath.Join(h.stateDir, updateDownloadDir, updateRequestFile), filepath.Join(filepath.Dir(h.agent), ".endpoint-agent.update")} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			h.t.Fatalf("%s is left behind", path)
		}
	}
}

func TestApplyUpdateInstallsAnAgentThatStarts(t *testing.T) {
	h := newUpdateHost(t)
	agent := fakeAgentBinary("v1.3.0")
	h.request(signedTestRelease(t, "v1.3.0", agent), agent)
	h.write(filepath.Join(h.updateDir(), updateResultFile), []byte(`{"attempt_id":"`+strings.Repeat("9", 32)+`","reason":"storage"}`))
	if err := h.apply(t.Context()); err != nil {
		t.Fatal(err)
	}
	h.want("v1.3.0", "v1.3.0", "")
	if want := []string{"endpoint-agent --install-units v1.3.0", "systemctl restart v1.3.0"}; !slices.Equal(h.calls, want) {
		t.Fatalf("calls=%q want %q", h.calls, want)
	}
}

func TestApplyUpdatePutsTheOldAgentBack(t *testing.T) {
	agent := fakeAgentBinary("v1.3.0")
	t.Run("the new agent does not start", func(t *testing.T) {
		h := newUpdateHost(t)
		h.broken = "v1.3.0"
		h.request(signedTestRelease(t, "v1.3.0", agent), agent)
		if err := h.apply(t.Context()); err != nil {
			t.Fatal(err)
		}
		h.want("v1.2.0", "v1.2.0", contracts.AgentUpdateStartFailed)
		// The old agent's units and service are back.
		if want := []string{"endpoint-agent --install-units v1.2.0", "systemctl restart v1.2.0"}; !slices.Equal(h.calls[len(h.calls)-2:], want) {
			t.Fatalf("calls=%q", h.calls)
		}
	})
	t.Run("the new agent stops soon after it started", func(t *testing.T) {
		h := newUpdateHost(t)
		n := 0
		h.running = func(context.Context) (string, error) {
			if n++; h.installed() == "v1.3.0" {
				return strings.Repeat("x", n), nil
			}
			return "stable", nil
		}
		h.request(signedTestRelease(t, "v1.3.0", agent), agent)
		if err := h.apply(t.Context()); err != nil {
			t.Fatal(err)
		}
		h.want("v1.2.0", "v1.2.0", contracts.AgentUpdateStartFailed)
	})
}

func TestApplyUpdateRefusesBeforeItChangesAnything(t *testing.T) {
	good := fakeAgentBinary("v1.3.0")
	release := signedTestRelease(t, "v1.3.0", good)
	forged := release
	forged.Version = "v1.4.0"
	old := fakeAgentBinary("v1.1.0")
	same := fakeAgentBinary("v1.2.0")
	crash := []byte("#!/bin/sh\nexit 1\n")
	for name, tc := range map[string]struct {
		release contracts.AgentReleaseV1
		agent   []byte
		reason  string
	}{
		"altered release":  {forged, good, contracts.AgentUpdateUntrusted},
		"altered agent":    {release, append(slices.Clone(good), '#'), contracts.AgentUpdateUntrusted},
		"cut-off agent":    {release, good[:10], contracts.AgentUpdateUntrusted},
		"older release":    {signedTestRelease(t, "v1.1.0", old), old, contracts.AgentUpdateUntrusted},
		"same release":     {signedTestRelease(t, "v1.2.0", same), same, contracts.AgentUpdateUntrusted},
		"agent cannot run": {signedTestRelease(t, "v1.3.0", crash), crash, contracts.AgentUpdateStartFailed},
	} {
		t.Run(name, func(t *testing.T) {
			h := newUpdateHost(t)
			h.request(tc.release, tc.agent)
			if err := h.apply(t.Context()); err == nil {
				t.Fatal("the update was accepted")
			}
			h.want("v1.2.0", "v1.2.0", tc.reason)
			if len(h.calls) != 0 {
				t.Fatalf("calls=%q", h.calls)
			}
		})
	}
	t.Run("key not trusted", func(t *testing.T) {
		h := newUpdateHost(t)
		h.trusted = nil
		h.request(release, good)
		if h.apply(t.Context()) == nil {
			t.Fatal("the update was accepted")
		}
		h.want("v1.2.0", "v1.2.0", contracts.AgentUpdateUntrusted)
	})
	t.Run("the service user links to another file", func(t *testing.T) {
		h := newUpdateHost(t)
		h.request(release, good)
		outside := filepath.Join(t.TempDir(), "agent")
		h.write(outside, good)
		link := filepath.Join(h.stateDir, updateDownloadDir, updateAgentFile)
		if err := errors.Join(os.Remove(link), os.Symlink(outside, link)); err != nil {
			t.Fatal(err)
		}
		if h.apply(t.Context()) == nil {
			t.Fatal("the update followed a link out of the state directory")
		}
		h.want("v1.2.0", "v1.2.0", contracts.AgentUpdateStorage)
	})
}

// A power cut can stop the updater between any two steps. The next start sees
// only the files.
func TestApplyUpdateContinuesAfterAPowerCut(t *testing.T) {
	agent := fakeAgentBinary("v1.3.0")
	digest := sha256.Sum256(agent)
	journal := updateJournal{AttemptID: updateTestAttempt, Version: "v1.3.0", SHA256: hex.EncodeToString(digest[:])}
	cut := func(t *testing.T, tries int) *updateHost {
		h := newUpdateHost(t)
		journal.Tries = tries
		if err := h.saveJournal(journal); err != nil {
			t.Fatal(err)
		}
		return h
	}
	apply := func(t *testing.T, h *updateHost) {
		t.Helper()
		if err := h.apply(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("before the agent was replaced", func(t *testing.T) {
		h := cut(t, 0)
		apply(t, h)
		h.want("v1.2.0", "v1.2.0", "")
	})
	t.Run("after the agent was replaced", func(t *testing.T) {
		h := cut(t, 1)
		h.write(h.agent, agent)
		apply(t, h)
		h.want("v1.3.0", "v1.3.0", "")
	})
	t.Run("after a broken agent was replaced", func(t *testing.T) {
		h := cut(t, 1)
		h.write(h.agent, agent)
		h.broken = "v1.3.0"
		apply(t, h)
		h.want("v1.2.0", "v1.2.0", contracts.AgentUpdateStartFailed)
	})
	t.Run("a shutdown during the start is not a failure", func(t *testing.T) {
		h := newUpdateHost(t)
		h.broken, h.shutdown = "v1.3.0", true
		h.request(signedTestRelease(t, "v1.3.0", agent), agent)
		if h.apply(t.Context()) == nil || h.installed() != "v1.3.0" {
			t.Fatalf("agent=%s", h.installed())
		}
		h.broken, h.shutdown = "", false
		apply(t, h)
		h.want("v1.3.0", "v1.3.0", "")
	})
	t.Run("again and again", func(t *testing.T) {
		h := cut(t, maxUpdateTries)
		h.write(h.agent, agent)
		apply(t, h)
		h.want("v1.2.0", "v1.2.0", contracts.AgentUpdateInterrupted)
	})
	t.Run("after the update was complete", func(t *testing.T) {
		h := cut(t, 1)
		h.write(h.agent, agent)
		h.write(h.updater(), agent)
		h.current = "v1.3.0" // the updater is the new copy now
		apply(t, h)
		h.want("v1.3.0", "v1.3.0", "")
		if len(h.calls) != 0 {
			t.Fatalf("calls=%q", h.calls)
		}
	})
	t.Run("with a damaged journal", func(t *testing.T) {
		h := cut(t, 1)
		h.write(h.agent, agent)
		h.write(filepath.Join(h.updateDir(), updateJournalFile), []byte("{"))
		apply(t, h)
		h.want("v1.2.0", "v1.2.0", "")
	})
}

// updateController offers one release over HTTP.
type updateController struct {
	checks  []contracts.AgentUpdateCheckV1
	release contracts.AgentReleaseV1
	agent   []byte
	refuse  bool // answers installing checks with 204
	outages int  // fails this many downloads
}

func (c *updateController) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		if c.outages > 0 {
			c.outages--
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(c.agent))
		return
	}
	var check contracts.AgentUpdateCheckV1
	if json.NewDecoder(r.Body).Decode(&check) != nil || check.Validate() != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	c.checks = append(c.checks, check)
	if c.refuse && check.Installing != "" || check.Failure != nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	offer := contracts.AgentUpdateOfferV1{SchemaVersion: contracts.AgentUpdateOfferV1Version, AttemptID: updateTestAttempt, Release: c.release}
	if check.Installing != "" {
		offer.Permit = contracts.SignAgentInstall(updateControllerKey, time.Now(), testAuthority.Deployment, testAuthority.Device, check.Target, check.Version, check.Installing, c.release.Signature)
	}
	_ = json.NewEncoder(w).Encode(offer)
}

func newTestUpdater(t *testing.T, c *updateController) *agentUpdater {
	t.Helper()
	server := httptest.NewServer(c)
	t.Cleanup(server.Close)
	// Requests name the mesh host, so send them all to the test server.
	client := &http.Client{Transport: &http.Transport{Proxy: nil, DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}}}
	stateDir := filepath.Join(t.TempDir(), "identity")
	if err := os.Mkdir(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	u := &agentUpdater{authority: testAuthority, stateDir: stateDir, current: "v1.2.0", target: runtime.GOOS + "-" + runtime.GOARCH, trusted: updateTestTrust(), logf: t.Logf,
		client: func() *http.Client { return client }}
	u.call = func(_ context.Context, path string, payload []byte) (int, []byte, bool) {
		response, err := http.Post(server.URL+path, "application/json", bytes.NewReader(payload))
		if err != nil {
			return 0, nil, false
		}
		defer response.Body.Close()
		var body bytes.Buffer
		_, err = body.ReadFrom(response.Body)
		return response.StatusCode, body.Bytes(), err == nil
	}
	return u
}

func (u *agentUpdater) requested(t *testing.T) bool {
	t.Helper()
	_, err := os.Stat(filepath.Join(u.stateDir, updateDownloadDir, updateRequestFile))
	return err == nil
}

func TestAgentUpdaterDownloadsThroughOutages(t *testing.T) {
	agent := bytes.Repeat([]byte("0123456789abcdef"), 3*updateChunkBytes/16+5)
	c := &updateController{release: signedTestRelease(t, "v1.3.0", agent), agent: agent, outages: updateChunkTries - 1}
	u := newTestUpdater(t, c)
	if err := u.check(t.Context()); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(u.stateDir, updateDownloadDir, updateAgentFile))
	if err != nil || !bytes.Equal(got, agent) || !u.requested(t) {
		t.Fatalf("downloaded %d of %d bytes, requested=%t err=%v", len(got), len(agent), u.requested(t), err)
	}
	if len(c.checks) != 2 || c.checks[1].Installing != updateTestAttempt {
		t.Fatalf("checks=%+v", c.checks)
	}
}

func TestAgentUpdaterReplacesAStalePart(t *testing.T) {
	agent := []byte(strings.Repeat("new agent ", 100))
	c := &updateController{release: signedTestRelease(t, "v1.3.0", agent), agent: agent}
	u := newTestUpdater(t, c)
	dir := filepath.Join(u.stateDir, updateDownloadDir)
	if err := errors.Join(os.Mkdir(dir, 0o700), os.WriteFile(filepath.Join(dir, updatePartFile), []byte("part of an older agent"), 0o600)); err != nil {
		t.Fatal(err)
	}
	if err := u.check(t.Context()); err != nil || !u.requested(t) {
		t.Fatalf("requested=%t err=%v", u.requested(t), err)
	}
}

func TestAgentUpdaterReportsWhatItRefuses(t *testing.T) {
	agent := []byte("agent")
	altered := &updateController{release: signedTestRelease(t, "v1.3.0", agent), agent: []byte("evil!")}
	older := &updateController{release: signedTestRelease(t, "v1.1.0", agent), agent: agent}
	forged := &updateController{release: signedTestRelease(t, "v1.3.0", agent), agent: agent}
	forged.release.Version = "v1.4.0"
	for name, c := range map[string]*updateController{"altered agent": altered, "older release": older, "forged release": forged} {
		t.Run(name, func(t *testing.T) {
			u := newTestUpdater(t, c)
			if err := u.check(t.Context()); err == nil || u.requested(t) {
				t.Fatalf("requested=%t err=%v", u.requested(t), err)
			}
			last := c.checks[len(c.checks)-1]
			if last.Failure == nil || *last.Failure != (contracts.AgentUpdateFailureV1{AttemptID: updateTestAttempt, Reason: contracts.AgentUpdateUntrusted}) {
				t.Fatalf("reported %+v", last)
			}
		})
	}
	t.Run("approval withdrawn during the download", func(t *testing.T) {
		c := &updateController{release: signedTestRelease(t, "v1.3.0", agent), agent: agent, refuse: true}
		u := newTestUpdater(t, c)
		if err := u.check(t.Context()); err == nil || u.requested(t) || u.failure != nil {
			t.Fatalf("requested=%t failure=%+v err=%v", u.requested(t), u.failure, err)
		}
	})
	t.Run("a rollback is reported once the old agent is back", func(t *testing.T) {
		c := &updateController{release: signedTestRelease(t, "v1.3.0", agent), agent: agent}
		u := newTestUpdater(t, c)
		result := updateResultDir(u.stateDir)
		if err := errors.Join(os.Mkdir(result, 0o755), replaceJSON(filepath.Join(result, updateResultFile), contracts.AgentUpdateFailureV1{AttemptID: updateTestAttempt, Reason: contracts.AgentUpdateStartFailed})); err != nil {
			t.Fatal(err)
		}
		if err := u.check(t.Context()); err != nil || u.requested(t) || c.checks[0].Failure == nil || c.checks[0].Failure.Reason != contracts.AgentUpdateStartFailed {
			t.Fatalf("requested=%t err=%v checks=%+v", u.requested(t), err, c.checks)
		}
	})
}

func TestRootRequiresFreshControllerApproval(t *testing.T) {
	agent := fakeAgentBinary("v1.3.0")
	release := signedTestRelease(t, "v1.3.0", agent)
	for _, name := range []string{"missing", "expired", "other device", "other release", "other attempt", "untrusted controller"} {
		t.Run(name, func(t *testing.T) {
			h := newUpdateHost(t)
			h.request(release, agent)
			path := filepath.Join(h.stateDir, updateDownloadDir, updateRequestFile)
			device, key, at, sig := testAuthority.Device, updateControllerKey, time.Now(), release.Signature
			switch name {
			case "expired":
				at = at.Add(-time.Minute)
			case "other device":
				device = "device:other"
			case "other release":
				sig = "another"
			case "untrusted controller":
				key = updateTestKey
			}
			permit := contracts.SignAgentInstall(key, at, testAuthority.Deployment, device, runtime.GOOS+"-"+runtime.GOARCH, h.current, updateTestAttempt, sig)
			req := updateRequest{AttemptID: updateTestAttempt, Release: release, Permit: permit}
			if name == "other attempt" {
				req.AttemptID = strings.Repeat("b", 32)
			}
			if name == "missing" {
				req.Permit = nil
			}
			data, _ := json.Marshal(req)
			h.write(path, data)
			if h.apply(t.Context()) == nil {
				t.Fatal("installed without valid controller approval")
			}
			h.want("v1.2.0", "v1.2.0", contracts.AgentUpdateUntrusted)
		})
	}
}

func TestInstallPinsControllerOutsideServiceState(t *testing.T) {
	store, state, _, receipt := admittedStore(t)
	defer store.close()
	l := linuxInstall{stateDir: state}
	if err := os.Mkdir(l.updateDir(), 0755); err != nil {
		t.Fatal(err)
	}
	writeKey := func(key ed25519.PublicKey) {
		der, err := x509.MarshalPKIXPublicKey(key)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(state, provisionedAckKeyFile), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeKey(testAuthority.Controller)
	if err := l.pinUpdateAuthority(); err != nil {
		t.Fatal(err)
	}
	writeKey(updateTestTrust()[0])
	if err := l.pinUpdateAuthority(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(l.updateDir(), updateAuthorityFile))
	var a updateAuthority
	if err != nil || json.Unmarshal(data, &a) != nil || a.Deployment != receipt.DeploymentID || a.Device != receipt.DeviceID || !a.Controller.Equal(testAuthority.Controller) {
		t.Fatal("service state replaced controller authorization key")
	}
}
