package controller

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/internal/controller/auth"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// writeAgentRelease signs a one-agent release in a new directory.
func writeAgentRelease(t *testing.T, version string) (string, ed25519.PublicKey) {
	t.Helper()
	dir := t.TempDir()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x51}, ed25519.SeedSize))
	agent := []byte("agent " + version)
	digest := sha256.Sum256(agent)
	keyID, err := contracts.SigningKeyIDV1(key.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	release := contracts.AgentReleaseV1{SchemaVersion: contracts.AgentReleaseV1Version, Version: version, SourceCommit: strings.Repeat("a", 40), SigningKeyID: keyID,
		Agents: []contracts.AgentReleaseFileV1{{Target: "linux-amd64", SHA256: hex.EncodeToString(digest[:]), Size: int64(len(agent))}}}
	message, err := release.SigningBytes()
	if err != nil {
		t.Fatal(err)
	}
	release.Signature = hex.EncodeToString(ed25519.Sign(key, message))
	data, _ := json.Marshal(release)
	for name, content := range map[string][]byte{"endpoint-agent-linux-amd64": agent, agentReleaseFile: data} {
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir, key.Public().(ed25519.PublicKey)
}

func loadTestAgentRelease(t *testing.T, version string) *AgentRelease {
	t.Helper()
	dir, key := writeAgentRelease(t, version)
	release, err := LoadAgentRelease(dir, []ed25519.PublicKey{key}, version)
	if err != nil {
		t.Fatal(err)
	}
	return release
}

func TestLoadAgentReleaseRefusesWhatItCannotVerify(t *testing.T) {
	if release, err := LoadAgentRelease(t.TempDir(), nil, "v1.3.0"); release != nil || err != nil {
		t.Fatalf("unsigned directory: %v %v", release, err)
	}
	dir, key := writeAgentRelease(t, "v1.3.0")
	trusted := []ed25519.PublicKey{key}
	if _, err := LoadAgentRelease(dir, nil, "v1.3.0"); !errors.Is(err, contracts.ErrUntrustedAgentRelease) {
		t.Fatalf("without a trusted key: %v", err)
	}
	if _, err := LoadAgentRelease(dir, trusted, "v1.2.9"); err == nil {
		t.Fatal("accepted agents that are newer than the controller")
	}
	if err := os.WriteFile(filepath.Join(dir, "endpoint-agent-linux-amd64"), []byte("agent v1.3.X"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadAgentRelease(dir, trusted, "v1.3.0"); err == nil {
		t.Fatal("accepted an altered agent")
	}
}

type agentRollout struct {
	*enrollmentTestBed
	t       *testing.T
	release *AgentRelease
	console AgentUpdateConsole
}

func newAgentRollout(t *testing.T, devices int) agentRollout {
	b := newEnrollmentTestBed(t)
	r := agentRollout{b, t, loadTestAgentRelease(t, "v1.3.0"), AgentUpdateConsole{}}
	r.console = AgentUpdateConsole{Repository: b.repo, Release: r.release}
	for i := range devices {
		enrollTestDevice(t, b, rolloutDevice(i))
		r.report(i, "v1.2.0")
	}
	return r
}

func rolloutDevice(i int) string { return fmt.Sprintf("device:update-%02d", i) }

func (r agentRollout) report(i int, version string) {
	r.t.Helper()
	if err := r.repo.RecordAgentVersion(r.t.Context(), rolloutDevice(i), version); err != nil {
		r.t.Fatal(err)
	}
}

func (r agentRollout) check(i int, change ...func(*contracts.AgentUpdateCheckV1)) string {
	r.t.Helper()
	check := contracts.AgentUpdateCheckV1{SchemaVersion: contracts.AgentUpdateCheckV1Version, Target: "linux-amd64", Version: "v1.2.0"}
	for _, f := range change {
		f(&check)
	}
	attempt, err := r.repo.OfferAgentUpdate(r.t.Context(), rolloutDevice(i), check, r.release)
	if err != nil {
		r.t.Fatal(err)
	}
	return attempt
}

func installing(attempt string) func(*contracts.AgentUpdateCheckV1) {
	return func(c *contracts.AgentUpdateCheckV1) { c.Installing = attempt }
}

func failed(attempt string) func(*contracts.AgentUpdateCheckV1) {
	return func(c *contracts.AgentUpdateCheckV1) {
		c.Failure = &contracts.AgentUpdateFailureV1{AttemptID: attempt, Reason: contracts.AgentUpdateStartFailed}
	}
}

func (r agentRollout) summary() string {
	r.t.Helper()
	report, err := r.console.AgentUpdates(r.t.Context(), auth.AgentUpdateQuery{Limit: 200})
	if err != nil {
		r.t.Fatal(err)
	}
	return fmt.Sprintf("current=%d waiting=%d updating=%d failed=%d manual=%d paused=%t", report.Current, report.Waiting, report.Updating, report.Failed, report.Manual, report.Paused)
}

func (r agentRollout) want(summary string) {
	r.t.Helper()
	if got := r.summary(); got != summary {
		r.t.Fatalf("report %s\n  want %s", got, summary)
	}
}

func TestAgentUpdatesRollOutOneDeviceInTenAtATime(t *testing.T) {
	r := newAgentRollout(t, 11)
	r.want("current=0 waiting=0 updating=0 failed=0 manual=11 paused=false")
	first, second := r.check(0), r.check(1)
	if first == "" || second == "" || first == second || r.check(2) != "" {
		t.Fatal("11 devices must update two at a time")
	}
	if r.check(0) != first {
		t.Fatal("a device that asks again must keep its attempt")
	}
	r.want("current=0 waiting=1 updating=2 failed=0 manual=8 paused=false")
	if r.check(0, installing(first)) != first || r.check(0, installing(second)) != "" {
		t.Fatal("a device may install only its own attempt")
	}
	// Only a report from the new agent finishes an update.
	r.report(0, "v1.2.0")
	if r.check(2) != "" {
		t.Fatal("a report from the old agent freed a place")
	}
	r.report(0, "v1.3.0")
	if r.check(2) == "" {
		t.Fatal("a finished update must free its place")
	}
	// The second device went away while it was downloading.
	b := r.clock
	b.Advance(agentUpdateLease)
	if r.check(1, installing(second)) != "" {
		t.Fatal("accepted an expired offer after its place was released")
	}
	if r.check(3) == "" {
		t.Fatal("an abandoned offer must expire")
	}
	r.want("current=1 waiting=2 updating=1 failed=0 manual=7 paused=false")
	if r.check(4, func(c *contracts.AgentUpdateCheckV1) { c.Target = "linux-arm64" }) != "" ||
		r.check(4, func(c *contracts.AgentUpdateCheckV1) { c.Version = "v1.3.0" }) != "" ||
		r.check(4, func(c *contracts.AgentUpdateCheckV1) { c.Version = "v1.4.0" }) != "" ||
		r.check(4, func(c *contracts.AgentUpdateCheckV1) { c.Version = "dev" }) != "" {
		t.Fatal("offered an update that is missing, not newer or cannot be compared")
	}
}

func TestAgentUpdatesPauseAfterTwoDevicesHaveTrouble(t *testing.T) {
	r := newAgentRollout(t, 4)
	first := r.check(0)
	if r.check(0, failed(first)) != "" || r.check(0) != "" {
		t.Fatal("a device that failed must not try again by itself")
	}
	// The second device stops answering while it installs.
	second := r.check(1)
	r.check(1, installing(second))
	r.want("current=0 waiting=0 updating=1 failed=1 manual=2 paused=false")
	r.clock.Advance(agentUpdateLease)
	r.want("current=0 waiting=0 updating=0 failed=2 manual=2 paused=true")
	if r.check(2) != "" {
		t.Fatal("a paused rollout offered an update")
	}
	ops, err := NewOpsHealthService(r.repo, r.admin, opsTestToken, OpsThresholds{})
	if err != nil {
		t.Fatal(err)
	}
	evaluator, err := NewAlertEvaluator(r.repo, AlertEvaluatorConfig{Ops: ops, AgentRelease: r.release})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := evaluator.EvaluateOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	var open int
	if err := r.db.QueryRow(`SELECT count(*) FROM alerts WHERE component='agent_updates' AND resolved_at IS NULL`).Scan(&open); err != nil || open != 1 {
		t.Fatalf("open alerts for the paused rollout=%d err=%v", open, err)
	}

	r.clock.Advance(time.Second)
	if err := r.console.RetryAgentUpdates(t.Context(), "iss", "admin"); err != nil {
		t.Fatal(err)
	}
	r.want("current=0 waiting=3 updating=0 failed=0 manual=1 paused=false")
	r.clock.Advance(time.Second)
	again := r.check(0)
	if again == "" || again == first {
		t.Fatalf("after a retry the device needs a new attempt, got %q", again)
	}
	// The device repeats its old failure after a restart.
	if r.check(0, failed(first)) != again {
		t.Fatal("an old failure ended the new attempt")
	}
	// The update did arrive in the end.
	r.report(1, "v1.3.0")
	r.want("current=1 waiting=1 updating=1 failed=0 manual=1 paused=false")
}

func TestAgentUpdateThatReportsOnceAndStopsCountsAsFailed(t *testing.T) {
	r := newAgentRollout(t, 2)
	attempt := r.check(0)
	r.check(0, installing(attempt))
	r.report(0, "v1.3.0")
	r.want("current=1 waiting=0 updating=0 failed=0 manual=1 paused=false")
	// The device put the old agent back.
	r.report(0, "v1.2.0")
	if r.check(0, failed(attempt)) != "" {
		t.Fatal("offered the same version again after a rollback")
	}
	r.want("current=0 waiting=0 updating=0 failed=1 manual=1 paused=false")
}

func TestAgentUpdatesWaitForApproval(t *testing.T) {
	r := newAgentRollout(t, 2)
	ctx := t.Context()
	if err := r.console.SetAgentUpdatePolicy(ctx, false, "", "iss", "admin"); err != nil {
		t.Fatal(err)
	}
	if r.check(0) != "" {
		t.Fatal("offered an update that nobody approved")
	}
	if err := r.console.SetAgentUpdatePolicy(ctx, false, "v1.4.0", "iss", "admin"); !errors.Is(err, auth.ErrAgentUpdateVersion) {
		t.Fatalf("approved a version that is not served: %v", err)
	}
	if err := r.console.SetAgentUpdatePolicy(ctx, false, "v1.3.0", "iss", "admin"); err != nil {
		t.Fatal(err)
	}
	attempt := r.check(0)
	if attempt == "" {
		t.Fatal("the approved update was not offered")
	}
	// Approval withdrawn while the device downloads.
	if err := r.console.SetAgentUpdatePolicy(ctx, false, "", "iss", "admin"); err != nil {
		t.Fatal(err)
	}
	if r.check(0, installing(attempt)) != "" {
		t.Fatal("installed an update after its approval was withdrawn")
	}
	// Approval is for one version, not for what a later controller brings.
	if err := r.console.SetAgentUpdatePolicy(ctx, false, "v1.3.0", "iss", "admin"); err != nil {
		t.Fatal(err)
	}
	r.release = loadTestAgentRelease(t, "v1.4.0")
	if r.check(1) != "" {
		t.Fatal("the approval carried over to another version")
	}
}

func TestMeshServesAgentUpdatesToAdmittedDevices(t *testing.T) {
	bed := newEnrollmentTestBed(t)
	device := enrollMeshTestDevice(t, bed, "device:agent")
	server := newMeshTestServer(t, MeshConfig{Node: &meshTestNode{}, Repository: bed.repo, Now: bed.clock.Now, AgentRelease: loadTestAgentRelease(t, "v1.3.0")})
	call := func(method, path, body, peer string, header ...string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		for i := 0; i < len(header); i += 2 {
			r.Header.Set(header[i], header[i+1])
		}
		w := httptest.NewRecorder()
		server.Handler.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), meshPeerContextKey{}, peer)))
		return w
	}
	const check = `{"schema_version":"device-audit.agent-update-check.v1","target":"linux-amd64","version":"v1.2.1"}`
	if w := call("POST", contracts.AgentUpdatePathV1, check, "stranger"); w.Code != http.StatusForbidden {
		t.Fatalf("unknown peer: %d", w.Code)
	}
	if w := call("GET", contracts.AgentUpdateBinaryPathV1+"linux-amd64", "", "stranger"); w.Code != http.StatusForbidden {
		t.Fatalf("unknown peer download: %d", w.Code)
	}
	if w := call("POST", contracts.AgentUpdatePathV1, strings.Replace(check, "linux", "plan9", 1), device.peer); w.Code != http.StatusBadRequest {
		t.Fatalf("invalid check: %d", w.Code)
	}
	w := call("POST", contracts.AgentUpdatePathV1, check, device.peer)
	var offer contracts.AgentUpdateOfferV1
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &offer) != nil || offer.Validate() != nil || offer.Release.Version != "v1.3.0" {
		t.Fatalf("offer: %d %s", w.Code, w.Body)
	}
	if offer.Permit != nil {
		t.Fatal("initial offer authorized installation")
	}
	attempt := offer.AttemptID
	body := strings.TrimSuffix(check, "}") + `,"installing":"` + attempt + `"}`
	w = call("POST", contracts.AgentUpdatePathV1, body, device.peer)
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &offer) != nil || offer.Permit.Verify(meshTestAckKey.Public().(ed25519.PublicKey), bed.clock.Now(), bed.repo.deploymentID, device.id, "linux-amd64", "v1.2.1", attempt, offer.Release.Signature) != nil {
		t.Fatalf("invalid install confirmation: %d %s", w.Code, w.Body)
	}
	w = call("GET", contracts.AgentUpdateBinaryPathV1+"linux-amd64", "", device.peer, "Range", "bytes=6-9")
	if w.Code != http.StatusPartialContent || w.Body.String() != "v1.3" {
		t.Fatalf("range: %d %q", w.Code, w.Body)
	}
	if w := call("GET", contracts.AgentUpdateBinaryPathV1+"darwin-arm64", "", device.peer); w.Code != http.StatusNotFound {
		t.Fatalf("unlisted agent: %d", w.Code)
	}
}

func TestAgentUpdateWindowsUTC(t *testing.T) {
	for _, bad := range []string{"24:00-01:00", "07:00-07:00", "1:00-02:00", "23:59-23:60", "08:00/09:00"} {
		if auth.AgentUpdateWindowValid(bad) {
			t.Fatalf("accepted %q", bad)
		}
	}
	for _, tc := range []struct {
		window, at string
		want       bool
	}{
		{"", "12:00", true}, {"07:00-08:00", "06:59", false}, {"07:00-08:00", "07:00", true}, {"07:00-08:00", "08:00", false},
		{"22:00-02:00", "23:59", true}, {"22:00-02:00", "00:00", true}, {"22:00-02:00", "02:00", false},
	} {
		at, err := time.Parse("15:04", tc.at)
		if err != nil {
			t.Fatal(err)
		}
		p := agentUpdatePolicy{window: tc.window}
		if !auth.AgentUpdateWindowValid(tc.window) || p.inWindow(at.In(time.FixedZone("local", 3600))) != tc.want {
			t.Errorf("%+v", tc)
		}
	}
}

func TestAgentUpdateWindowChecksApprovalAgain(t *testing.T) {
	r := newAgentRollout(t, 2)
	ctx := t.Context()
	now := r.clock.Now().UTC()
	window := now.Format("15:04") + "-" + now.Add(time.Minute).Format("15:04")
	if err := r.console.SetAgentUpdateWindow(ctx, window, "iss", "admin"); err != nil {
		t.Fatal(err)
	}
	attempt := r.check(0)
	if attempt == "" {
		t.Fatal("window blocked default approval")
	}
	r.clock.Advance(time.Minute)
	if r.check(0, installing(attempt)) != "" || r.check(1) != "" {
		t.Fatal("allowed install outside window")
	}
	report, err := r.console.AgentUpdates(ctx, auth.AgentUpdateQuery{Limit: 200})
	if err != nil || !report.OutsideWindow || report.WindowUTC != window || report.Updating != 0 {
		t.Fatalf("%+v %v", report, err)
	}
	if err := r.console.SetAgentUpdatePolicy(ctx, false, "", "iss", "admin"); err != nil {
		t.Fatal(err)
	}
	if err := r.console.SetAgentUpdateWindow(ctx, "", "iss", "admin"); err != nil {
		t.Fatal(err)
	}
	if r.check(0) != "" {
		t.Fatal("clearing window changed approval")
	}
	if err := r.console.SetAgentUpdatePolicy(ctx, true, "", "iss", "admin"); err != nil {
		t.Fatal(err)
	}
	if r.check(0, installing(attempt)) != attempt {
		t.Fatal("could not resume")
	}
}

func TestAgentUpdatesPageAcrossFleet(t *testing.T) {
	r := newAgentRollout(t, 202)
	for _, i := range []int{98, 99} {
		attempt := r.check(i)
		if attempt == "" {
			t.Fatal("missing offer")
		}
		r.check(i, failed(attempt))
	}
	page := func(q auth.AgentUpdateQuery) auth.AgentUpdateReport {
		t.Helper()
		got, err := r.console.AgentUpdates(t.Context(), q)
		if err != nil {
			t.Fatal(err)
		}
		if !got.Paused || got.Failed != 2 || got.Manual != 200 {
			t.Fatalf("incorrect totals: paused=%t failed=%d manual=%d", got.Paused, got.Failed, got.Manual)
		}
		return got
	}
	first := page(auth.AgentUpdateQuery{Limit: 200})
	if first.Matched != 202 || len(first.Devices) != 200 || first.Devices[199].ID != rolloutDevice(97) {
		t.Fatal("first page incorrect")
	}
	last := page(auth.AgentUpdateQuery{Limit: 200, Offset: 200})
	if last.Matched != 202 || len(last.Devices) != 2 || last.Devices[0].ID != rolloutDevice(98) {
		t.Fatal("second page incorrect")
	}
	failures := page(auth.AgentUpdateQuery{State: auth.AgentUpdateFailed, Sort: "-device", Limit: 1})
	if failures.Matched != 2 || len(failures.Devices) != 1 || failures.Devices[0].ID != rolloutDevice(99) || failures.Devices[0].Reason == "" {
		t.Fatalf("failures: %+v", failures)
	}
}

func TestAgentUpdateRevocationReleasesReservation(t *testing.T) {
	for _, state := range []string{"offered", "installing"} {
		t.Run(state, func(t *testing.T) {
			r := newAgentRollout(t, 2)
			attempt := r.check(0)
			if attempt == "" || r.check(1) != "" {
				t.Fatal("expected exactly one reservation")
			}
			if state == "installing" && r.check(0, installing(attempt)) != attempt {
				t.Fatal("could not confirm installation")
			}
			if _, created, err := r.repo.RevokeDevice(t.Context(), revocationRequest(rolloutDevice(0), "reason:test"), "https://id.example.test", "admin:test"); err != nil || !created {
				t.Fatalf("revoke: created=%t err=%v", created, err)
			}
			// A check already admitted by the mesh may reach the repository after revocation.
			r.clock.Advance(time.Second)
			if r.check(0, installing(attempt)) != "" {
				t.Error("confirmed a revoked device")
			}
			if r.check(1) == "" {
				t.Error("revoked device still holds the only slot")
			}
			if r.check(0, failed(attempt)) != "" {
				t.Error("offered a revoked device another attempt")
			}
			var got string
			var checked time.Time
			if err := r.db.QueryRow(`SELECT u.state,d.checked_at FROM agent_updates u JOIN agent_update_devices d USING(deployment_id,device_id) WHERE u.deployment_id=$1 AND u.attempt_id=$2`, r.repo.deploymentID, attempt).Scan(&got, &checked); err != nil {
				t.Fatal(err)
			}
			if got != state || !checked.Before(r.repo.now()) {
				t.Errorf("revoked check changed rollout state: %s at %s", got, checked)
			}
		})
	}
}

func TestAgentUpdateLeaseExpiresWhileWaitingForRolloutLock(t *testing.T) {
	r := newAgentRollout(t, 1)
	attempt := r.check(0)
	if attempt == "" {
		t.Fatal("expected an offer")
	}
	tx, err := r.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock(hashtextextended('agent-update:'||$1,0))`, r.repo.deploymentID); err != nil {
		t.Fatal(err)
	}
	check := contracts.AgentUpdateCheckV1{SchemaVersion: contracts.AgentUpdateCheckV1Version, Target: "linux-amd64", Version: "v1.2.0", Installing: attempt}
	done := make(chan error, 1)
	go func() {
		got, err := r.repo.OfferAgentUpdate(t.Context(), rolloutDevice(0), check, r.release)
		if got != "" {
			err = fmt.Errorf("confirmed expired attempt %s", got)
		}
		done <- err
	}()
	waitForLockedQuery(t, r.db, "SELECT pg_advisory_xact_lock(hashtextextended('agent-update:")
	r.clock.Advance(agentUpdateLease)
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
