//go:build linux

// Package e2e runs the real controller, relay, endpoint-agent and backup
// binaries together on a real PostgreSQL and checks the journeys in
// docs/validation/e2e-harness.md. It is the whole-system test for #316.
//
// It is opt-in because it builds binaries and takes minutes:
//
//	make e2e-check
package e2e

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

const gateEnv = "DEVICE_AUDIT_E2E"

const devicesPath = "/console/api/devices?deployment_id=" + deploymentID + "&limit=50"

// gate skips unless the run was asked for, and fails (never skips) when the
// run was asked for but its database is missing, so a misconfigured run cannot pass.
func gate(t *testing.T) string {
	t.Helper()
	if os.Getenv(gateEnv) != "1" {
		t.Skip("set " + gateEnv + "=1 and TEST_DATABASE_URL, or run `make e2e-check`")
	}
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Fatal("TEST_DATABASE_URL must name a disposable PostgreSQL server for the end-to-end run")
	}
	return url
}

// buildBinaries compiles the four real executables once into a temporary directory.
func buildBinaries(t *testing.T) binaries {
	t.Helper()
	out, err := exec.Command("go", "env", "GOMOD").Output()
	must(t, err)
	repo := filepath.Dir(strings.TrimSpace(string(out)))
	dir := t.TempDir()
	b := binaries{controller: filepath.Join(dir, "controller"), relay: filepath.Join(dir, "relay"), agent: filepath.Join(dir, "endpoint-agent"), backup: filepath.Join(dir, "device-audit-backup")}
	for target, bin := range map[string]string{"./apps/controller": b.controller, "./apps/relay": b.relay, "./apps/endpoint-agent": b.agent, "./infra/backup/cmd/device-audit-backup": b.backup} {
		cmd := exec.Command("go", "build", "-o", bin, target)
		cmd.Dir = repo
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", target, err, output)
		}
	}
	return b
}

func latestSchemaVersion(t *testing.T) int {
	t.Helper()
	out, err := exec.Command("go", "env", "GOMOD").Output()
	must(t, err)
	entries, err := os.ReadDir(filepath.Join(filepath.Dir(strings.TrimSpace(string(out))), "infra", "database", "migrations"))
	must(t, err)
	pattern := regexp.MustCompile(`^(\d+)_.*\.sql$`)
	latest := 0
	for _, e := range entries {
		if m := pattern.FindStringSubmatch(e.Name()); m != nil {
			n, _ := strconv.Atoi(m[1])
			latest = max(latest, n)
		}
	}
	return latest
}

// journey runs one named step. Later journeys depend on earlier state, so the
// first failure stops the run and the failing step is named.
func journey(t *testing.T, name string, fn func(t *testing.T)) {
	t.Helper()
	t.Logf("== journey %s", name)
	fn(t)
	if t.Failed() {
		t.Fatalf("journey %q failed; later journeys depend on it", name)
	}
}

func TestSystem(t *testing.T) {
	baseURL := gate(t)
	bins := buildBinaries(t)
	s := newStack(t, bins, baseURL, "system")
	relay := s.startRelay()
	_ = relay
	s.startController()
	s.waitHealthy("controller")

	var (
		admin          = s.newConsole()
		viewer         = s.newConsole()
		devA           = s.newEndpoint("device-a")
		devB           = s.newEndpoint("device-b")
		db             = s.openDB()
		devAReceipt    contracts.EnrollmentAcceptedV1
		devBNetworkKey string
		base           = time.Now().UTC().Add(-time.Hour)
	)
	evidenceRows := func(device string) int {
		t.Helper()
		var n int
		must(t, db.QueryRow(`SELECT count(*) FROM device_evidence WHERE deployment_id=$1 AND device_id=$2`, deploymentID, device).Scan(&n))
		return n
	}
	// accepted sends until the controller acknowledges, allowing the mesh path to
	// re-form after a restart. It fails the test when no acknowledgement arrives.
	sendUntilAccepted := func(e *endpoint, envelope []byte, wait time.Duration) contracts.AcknowledgementV1 {
		t.Helper()
		deadline := time.Now().Add(wait)
		for {
			ack, errOut, err := e.send(envelope)
			if err == nil && ack.Status == "accepted" {
				return ack
			}
			if time.Now().After(deadline) {
				t.Fatalf("no accepted acknowledgement for %s within %s: status=%q err=%v\n%s", e.id, wait, ack.Status, err, errOut)
			}
			time.Sleep(2 * time.Second)
		}
	}

	type deviceRow struct {
		DeviceID     string  `json:"device_id"`
		LastSequence uint64  `json:"last_sequence"`
		RevokedAt    *string `json:"revoked_at"`
	}
	devicePage := func(c *console) map[string]deviceRow {
		t.Helper()
		var page struct {
			Devices []deviceRow `json:"devices"`
		}
		c.get(devicesPath, &page)
		rows := map[string]deviceRow{}
		for _, d := range page.Devices {
			rows[d.DeviceID] = d
		}
		return rows
	}

	journey(t, "1 startup and health", func(t *testing.T) {
		report, err := s.healthz()
		must(t, err)
		want := map[string]any{"status": "ok", "database": "connected", "auth": "oidc", "mesh": "mesh", "enrollment": "configured",
			"model_registry": "configured", "audit_manifests": "configured", "diagnostics": "configured"}
		for key, value := range want {
			if report[key] != value {
				t.Errorf("healthz %s = %v, want %v", key, report[key], value)
			}
		}
		if got := int(report["schema_version"].(float64)); got != latestSchemaVersion(t) {
			t.Errorf("schema_version = %d, want %d", got, latestSchemaVersion(t))
		}
		for _, check := range []struct {
			method, path string
			want         int
		}{
			{"GET", "/auth/session", http.StatusUnauthorized},
			{"GET", "/console/api/devices", http.StatusUnauthorized},
			{"POST", "/admin/bootstrap-tokens", http.StatusUnauthorized},
			{"POST", "/console/api/fleet/component-cohorts", http.StatusUnauthorized},
			{"POST", "/v1/telemetry", http.StatusNotFound},
			{"GET", "/v1/devices/device-a", http.StatusNotFound},
			{"POST", "/v1/evidence", http.StatusNotFound}, // mesh route, not on the console listener
		} {
			if got := s.anonymous(check.method, check.path, []byte("{}")); got != check.want {
				t.Errorf("anonymous %s %s = %d, want %d", check.method, check.path, got, check.want)
			}
		}
		// The relay terminates TLS for its own certificate.
		conn, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", s.relayPort), &tls.Config{ServerName: relayHostname, InsecureSkipVerify: true})
		if err != nil {
			t.Fatalf("relay TLS: %v", err)
		}
		if got := conn.ConnectionState().PeerCertificates[0].Raw; string(got) != string(certDER(t, s.relayCert)) {
			t.Error("relay served a different certificate")
		}
		conn.Close()
	})

	journey(t, "2 operator sign-in and roles", func(t *testing.T) {
		stranger := s.newConsole()
		if status := stranger.login("e2e-stranger"); status == http.StatusOK {
			t.Fatal("a subject with no role binding obtained a session")
		}
		if status := admin.login(adminSubject); status != http.StatusOK || admin.role != "admin" {
			t.Fatalf("admin sign-in: status %d role %q", status, admin.role)
		}
		if status, body := admin.doBare("POST", "/admin/role-bindings", map[string]string{"subject": "e2e-viewer", "role": "viewer"}); status != http.StatusForbidden {
			t.Errorf("state change without Origin and CSRF = %d, want 403: %s", status, body)
		}
		if status, body := admin.do("POST", "/admin/role-bindings", map[string]string{"subject": "e2e-viewer", "role": "viewer"}); status != http.StatusCreated {
			t.Fatalf("bind viewer = %d: %s", status, body)
		}
		if status := viewer.login("e2e-viewer"); status != http.StatusOK || viewer.role != "viewer" {
			t.Fatalf("viewer sign-in: status %d role %q", status, viewer.role)
		}
		viewer.get("/console/api/devices?deployment_id="+deploymentID+"&limit=50", nil)
		if status, _ := viewer.do("GET", "/admin/role-bindings", nil); status != http.StatusForbidden {
			t.Errorf("viewer read role bindings = %d, want 403", status)
		}
		if status, _ := viewer.do("POST", "/admin/bootstrap-tokens", contracts.BootstrapTokenRequestV1{SchemaVersion: contracts.BootstrapTokenRequestV1Version, DeviceID: "device-x"}); status != http.StatusForbidden {
			t.Errorf("viewer issue bootstrap token = %d, want 403", status)
		}
		// An administrator session older than five minutes may read but not change state.
		if _, err := db.Exec(`UPDATE console_sessions SET authenticated_at = authenticated_at - interval '10 minutes' WHERE subject = $1`, adminSubject); err != nil {
			t.Fatal(err)
		}
		if status, body := admin.do("POST", "/admin/bootstrap-tokens", contracts.BootstrapTokenRequestV1{SchemaVersion: contracts.BootstrapTokenRequestV1Version, DeviceID: "device-stale"}); status != http.StatusForbidden {
			t.Errorf("stale administrator session issued a token: %d %s", status, body)
		}
		if status := admin.login(adminSubject); status != http.StatusOK {
			t.Fatalf("admin sign-in again: %d", status)
		}
	})

	issueToken := func(device string) (contracts.BootstrapTokenV1, []byte) {
		t.Helper()
		status, body := admin.do("POST", "/admin/bootstrap-tokens", contracts.BootstrapTokenRequestV1{SchemaVersion: contracts.BootstrapTokenRequestV1Version, DeviceID: device})
		if status != http.StatusCreated {
			t.Fatalf("issue token for %s = %d: %s", device, status, body)
		}
		var token contracts.BootstrapTokenV1
		must(t, json.Unmarshal(body, &token))
		return token, body
	}

	journey(t, "3 enrollment", func(t *testing.T) {
		tokenA, rawA := issueToken("device-a")
		// A tampered token admits nothing.
		bad := tokenA
		bad.Token = strings.Repeat("0", len(bad.Token))
		if _, _, err := devA.enroll(mustJSON(t, bad)); err == nil {
			t.Fatal("enrollment with a wrong token succeeded")
		}
		var n int
		must(t, db.QueryRow(`SELECT count(*) FROM device_enrollments WHERE deployment_id=$1`, deploymentID).Scan(&n))
		if n != 0 {
			t.Fatalf("a rejected enrollment left %d admitted devices", n)
		}
		out, errOut, err := devA.enroll(rawA)
		if err != nil {
			t.Fatalf("enroll device-a: %v\n%s", err, errOut)
		}
		var receipt contracts.EnrollmentAcceptedV1
		must(t, json.Unmarshal([]byte(out), &receipt))
		if receipt.DeviceID != "device-a" || receipt.DeploymentID != deploymentID {
			t.Fatalf("enrollment receipt = %+v", receipt)
		}
		devAReceipt = receipt
		devA.installMeshAddress()
		s.waitRelayAdmission(receipt.NetworkPublicKey, true) // no operator edit
		if status, err := devA.status(); err != nil || status.SigningKeyID != receipt.SigningKeyID {
			t.Fatalf("identity status: %v %+v", err, status)
		}
		// A token is single use.
		if _, _, err := s.newEndpoint("device-a-again").enroll(rawA); err == nil {
			t.Fatal("a used bootstrap token enrolled a second endpoint")
		}
		tokenB, rawB := issueToken("device-b")
		_ = tokenB
		outB, errOut, err := devB.enroll(rawB)
		if err != nil {
			t.Fatalf("enroll device-b: %v\n%s", err, errOut)
		}
		var receiptB contracts.EnrollmentAcceptedV1
		must(t, json.Unmarshal([]byte(outB), &receiptB))
		devB.installMeshAddress()
		devBNetworkKey = receiptB.NetworkPublicKey
		s.waitRelayAdmission(receiptB.NetworkPublicKey, true)
		must(t, db.QueryRow(`SELECT count(*) FROM device_enrollments WHERE deployment_id=$1`, deploymentID).Scan(&n))
		if n != 2 {
			t.Fatalf("admitted devices = %d, want 2", n)
		}
	})

	var envelopeA1 []byte
	seqA := func(n uint64) uint64 { return devAReceipt.LastSequence + n }
	journey(t, "4 evidence over the mesh and console reads", func(t *testing.T) {
		envelopeA1 = devA.sign(telemetry(t, "device-a", base, 11))
		ack := sendUntilAccepted(devA, envelopeA1, 90*time.Second)
		if ack.DeviceID != "device-a" || ack.RequestSequence != seqA(1) || ack.Signature == "" {
			t.Fatalf("acknowledgement = %+v", ack)
		}
		// The same envelope again must not store a second record.
		_, _, _ = devA.send(envelopeA1)
		if n := evidenceRows("device-a"); n != 1 {
			t.Fatalf("stored evidence after a replay = %d, want 1", n)
		}
		second := devA.sign(telemetry(t, "device-a", base.Add(time.Minute), 22))
		if ack := sendUntilAccepted(devA, second, 60*time.Second); ack.RequestSequence != seqA(2) {
			t.Fatalf("second acknowledgement sequence = %d, want %d", ack.RequestSequence, seqA(2))
		}
		if n := evidenceRows("device-a"); n != 2 {
			t.Fatalf("stored evidence = %d, want 2", n)
		}
		rows := devicePage(viewer)
		if row, ok := rows["device-a"]; !ok || row.LastSequence != seqA(2) || row.RevokedAt != nil {
			t.Fatalf("device-a in the console device list = %+v (present %v), want last_sequence %d and not revoked", row, ok, seqA(2))
		}
		_, detail := viewer.do("GET", "/console/api/devices/device-a?deployment_id="+deploymentID, nil)
		if !strings.Contains(string(detail), "22") {
			t.Errorf("device detail does not show the latest cpu value 22: %s", detail)
		}
		_, history := viewer.do("GET", "/console/api/devices/device-a/history?deployment_id="+deploymentID+"&limit=50&from="+base.Add(-time.Minute).Format(time.RFC3339)+"&to="+base.Add(10*time.Minute).Format(time.RFC3339), nil)
		if !strings.Contains(string(history), "11") || !strings.Contains(string(history), "22") {
			t.Errorf("device history does not show both samples: %s", history)
		}
	})

	journey(t, "5 revocation", func(t *testing.T) {
		first := devB.sign(telemetry(t, "device-b", base, 5))
		sendUntilAccepted(devB, first, 60*time.Second)
		status, body := admin.do("POST", "/console/api/devices/device-b/revocation", contracts.DeviceRevocationRequestV1{SchemaVersion: contracts.DeviceRevocationRequestV1Version, DeviceID: "device-b", ReasonReference: "e2e-lost"})
		if status != http.StatusCreated {
			t.Fatalf("revoke device-b = %d: %s", status, body)
		}
		second := devB.sign(telemetry(t, "device-b", base.Add(time.Minute), 6))
		ack, errOut, err := devB.send(second)
		if err == nil && ack.Status == "accepted" {
			t.Fatalf("revoked device-b evidence was accepted")
		}
		t.Logf("revoked send: status=%q err=%v %s", ack.Status, err, strings.TrimSpace(errOut))
		if n := evidenceRows("device-b"); n != 1 {
			t.Fatalf("device-b evidence rows = %d, want 1 (the one stored before revocation)", n)
		}
		rows := devicePage(viewer)
		if rows["device-b"].RevokedAt == nil {
			t.Error("console does not show device-b as revoked")
		}
		if rows["device-a"].RevokedAt != nil {
			t.Error("revoking device-b marked device-a revoked")
		}
		// SEC13 #312: the controller removed the revoked device's key from the
		// relay admission file; device-a stays admitted.
		s.waitRelayAdmission(devBNetworkKey, false)
		s.waitRelayAdmission(devAReceipt.NetworkPublicKey, true)
		// Revoking again returns the original record; another device is untouched.
		if status, _ := admin.do("POST", "/console/api/devices/device-b/revocation", contracts.DeviceRevocationRequestV1{SchemaVersion: contracts.DeviceRevocationRequestV1Version, DeviceID: "device-b", ReasonReference: "e2e-lost"}); status != http.StatusOK {
			t.Errorf("repeat revocation = %d, want 200", status)
		}
		third := devA.sign(telemetry(t, "device-a", base.Add(2*time.Minute), 33))
		if ack := sendUntilAccepted(devA, third, 60*time.Second); ack.RequestSequence != seqA(3) {
			t.Fatalf("device-a sequence = %d, want %d", ack.RequestSequence, seqA(3))
		}
	})

	journey(t, "6 controller and relay restarts", func(t *testing.T) {
		s.crash("controller")
		s.startController()
		report := s.waitHealthy("controller")
		if int(report["schema_version"].(float64)) != latestSchemaVersion(t) {
			t.Errorf("schema changed across a restart: %v", report["schema_version"])
		}
		// Console sessions are durable: the administrator's cookie still works.
		if status, _ := admin.do("GET", "/auth/session", nil); status != http.StatusOK {
			t.Errorf("session after a controller restart = %d, want 200", status)
		}
		fourth := devA.sign(telemetry(t, "device-a", base.Add(3*time.Minute), 44))
		if ack := sendUntilAccepted(devA, fourth, 90*time.Second); ack.RequestSequence != seqA(4) {
			t.Fatalf("sequence after a controller restart = %d, want %d", ack.RequestSequence, seqA(4))
		}
		// With the relay stopped, a new agent process cannot reach the controller.
		s.stop("relay")
		fifth := devA.sign(telemetry(t, "device-a", base.Add(4*time.Minute), 55))
		if ack, _, err := devA.send(fifth); err == nil && ack.Status == "accepted" {
			t.Error("evidence was accepted while the relay was stopped")
		}
		s.startRelay()
		if ack := sendUntilAccepted(devA, fifth, 120*time.Second); ack.RequestSequence != seqA(5) {
			t.Fatalf("sequence after a relay restart = %d, want %d", ack.RequestSequence, seqA(5))
		}
		// The relay admits only the keys in its admission file, which the controller
		// keeps current.
		devC := s.newEndpoint("device-c")
		_, rawC := issueToken("device-c")
		outC, errOutC, err := devC.enroll(rawC)
		if err != nil {
			t.Fatalf("enroll device-c: %v\n%s", err, errOutC)
		}
		var receiptC contracts.EnrollmentAcceptedV1
		must(t, json.Unmarshal([]byte(outC), &receiptC))
		devC.installMeshAddress()
		sixth := devC.sign(telemetry(t, "device-c", base, 8))
		// No operator step: the controller admits the new endpoint at the relay.
		s.waitRelayAdmission(receiptC.NetworkPublicKey, true)
		sendUntilAccepted(devC, sixth, 90*time.Second)
	})

	journey(t, "6b operator rotates device keys (SEC12 #313)", func(t *testing.T) {
		devD := s.newEndpoint("device-d")
		_, rawD := issueToken("device-d")
		out, errOut, err := devD.enroll(rawD)
		if err != nil {
			t.Fatalf("enroll device-d: %v\n%s", err, errOut)
		}
		var before contracts.EnrollmentAcceptedV1
		must(t, json.Unmarshal([]byte(out), &before))
		devD.installMeshAddress()
		s.waitRelayAdmission(before.NetworkPublicKey, true)
		first := devD.sign(telemetry(t, "device-d", base, 1))
		firstAck := sendUntilAccepted(devD, first, 90*time.Second)

		// The agent alone has no rotation path; the operator command is the
		// only trigger, and it refuses an unknown kind.
		if _, _, err := devD.rotate("controller"); err == nil {
			t.Fatal("rotate-identity accepted an unknown kind")
		}

		// Signing rotation: the signing key changes, the network key does not,
		// and the replacement key signs the next evidence.
		afterSigning, errOut, err := devD.rotate("signing")
		if err != nil {
			t.Fatalf("rotate signing: %v\n%s", err, errOut)
		}
		if afterSigning.SigningKeyID == before.SigningKeyID || afterSigning.NetworkPublicKey != before.NetworkPublicKey {
			t.Fatalf("signing rotation receipt = %+v, before %+v", afterSigning, before)
		}
		if status, err := devD.status(); err != nil || status.SigningKeyID != afterSigning.SigningKeyID {
			t.Fatalf("identity status after signing rotation: %v %+v", err, status)
		}
		second := devD.sign(telemetry(t, "device-d", base.Add(time.Minute), 2))
		secondAck := sendUntilAccepted(devD, second, 90*time.Second)
		if secondAck.RequestSequence <= firstAck.RequestSequence+1 {
			t.Fatalf("sequence after rotation = %d, want above %d (the rotation reserved one)", secondAck.RequestSequence, firstAck.RequestSequence+1)
		}
		if n := evidenceRows("device-d"); n != 2 {
			t.Fatalf("device-d evidence rows = %d, want 2 (the pre-rotation row still stored)", n)
		}

		// An interrupted network rotation: with the controller down the command
		// fails and keeps rotation.journal, and the same command resumes it.
		s.stop("controller")
		if _, errOut, err := devD.rotate("network"); err == nil {
			t.Fatal("network rotation succeeded with the controller stopped")
		} else if !contains(errOut, "run the same command again") {
			t.Fatalf("interrupted rotation message = %q", errOut)
		}
		if _, err := os.Stat(filepath.Join(devD.dir, "rotation.journal")); err != nil {
			t.Fatalf("an interrupted rotation left no rotation.journal: %v", err)
		}
		s.startController()
		s.waitHealthy("controller")
		afterNetwork, errOut, err := devD.rotate("network")
		if err != nil {
			t.Fatalf("resume network rotation: %v\n%s", err, errOut)
		}
		if afterNetwork.NetworkPublicKey == before.NetworkPublicKey || afterNetwork.SigningKeyID != afterSigning.SigningKeyID {
			t.Fatalf("network rotation receipt = %+v", afterNetwork)
		}
		if _, err := os.Stat(filepath.Join(devD.dir, "rotation.journal")); !os.IsNotExist(err) {
			t.Fatalf("rotation.journal remains after the rotation completed: %v", err)
		}
		// The controller publishes the replacement key to the relay and drops
		// the superseded one, with no operator edit.
		s.waitRelayAdmission(afterNetwork.NetworkPublicKey, true)
		s.waitRelayAdmission(before.NetworkPublicKey, false)
		third := devD.sign(telemetry(t, "device-d", base.Add(2*time.Minute), 3))
		thirdAck := sendUntilAccepted(devD, third, 120*time.Second)
		if thirdAck.RequestSequence <= secondAck.RequestSequence+1 {
			t.Fatalf("sequence after network rotation = %d, want above %d", thirdAck.RequestSequence, secondAck.RequestSequence+1)
		}
		if n := evidenceRows("device-d"); n != 3 {
			t.Fatalf("device-d evidence rows = %d, want 3", n)
		}
	})

	// Controller-side keys (acknowledgement, audit, diagnostic, relay) have no
	// rotation. The supported response to an exposed key is a new deployment
	// with new keys, and every device enrolls again (SEC12 #313).
	journey(t, "6c replace a deployment after a controller key is exposed (SEC12 #313)", func(t *testing.T) {
		n := newStack(t, bins, baseURL, "replacement")
		n.startRelay()
		n.startController()
		n.waitHealthy("controller")
		nAdmin := n.newConsole()
		if status := nAdmin.login(adminSubject); status != http.StatusOK || nAdmin.role != "admin" {
			t.Fatalf("admin sign-in on the replacement deployment: %d %q", status, nAdmin.role)
		}
		oldAck, err := os.ReadFile(filepath.Join(s.secrets, "ack.key"))
		must(t, err)
		newAck, err := os.ReadFile(filepath.Join(n.secrets, "ack.key"))
		must(t, err)
		if string(oldAck) == string(newAck) || n.meshKey == s.meshKey {
			t.Fatal("the replacement deployment reuses the old acknowledgement or mesh key")
		}
		// A device that was enrolled with the old deployment is not admitted by
		// the new one: its network key is not in the new relay or controller.
		stale := &endpoint{t: t, s: n, id: "device-a-on-new", dir: devA.dir}
		stale.ackPub = ""
		// Reuse an envelope already signed: signing a new one would advance
		// device-a's sequence, which the restore journey checks.
		if ack, _, err := stale.send(envelopeA1); err == nil && ack.Status == "accepted" {
			t.Fatal("a device enrolled with the old deployment was accepted by the replacement deployment")
		}
		// Re-enrolling it with a token from the new deployment works, and the
		// acknowledgement is signed by the new key, which the old key rejects.
		status, body := nAdmin.do("POST", "/admin/bootstrap-tokens", contracts.BootstrapTokenRequestV1{SchemaVersion: contracts.BootstrapTokenRequestV1Version, DeviceID: "device-a"})
		if status != http.StatusCreated {
			t.Fatalf("issue token on the replacement deployment = %d: %s", status, body)
		}
		fresh := n.newEndpoint("device-a-new")
		if _, errOut, err := fresh.enroll(body); err != nil {
			t.Fatalf("re-enroll on the replacement deployment: %v\n%s", err, errOut)
		}
		fresh.installMeshAddress()
		n.waitRelayAdmission(func() string { r, err := fresh.status(); must(t, err); return r.NetworkPublicKey }(), true)
		deadline := time.Now().Add(120 * time.Second)
		envelope := fresh.sign(telemetry(t, "device-a", base.Add(31*time.Minute), 10))
		for {
			ack, errOut, err := fresh.send(envelope)
			if err == nil && ack.Status == "accepted" {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("the re-enrolled device was not accepted: %v\n%s", err, errOut)
			}
			time.Sleep(2 * time.Second)
		}
		// Pinned to the old acknowledgement key, the same send is not trusted.
		pinnedOld := &endpoint{t: t, s: n, id: "device-a-pinned-old", dir: fresh.dir}
		pinnedOld.ackPub = devA.ackPublicKey()
		next := fresh.sign(telemetry(t, "device-a", base.Add(32*time.Minute), 11))
		if ack, _, err := pinnedOld.send(next); err == nil && ack.Status == "accepted" {
			t.Fatal("an acknowledgement signed by the new key verified under the old pinned key")
		}
	})

	var restored *stack
	journey(t, "7 backup and restore", func(t *testing.T) {
		before := map[string]int{"device-a": evidenceRows("device-a"), "device-b": evidenceRows("device-b")}
		s.stop("controller") // the state directory must not change while it is archived
		r := restoreStack(t, s)
		restored = r
		// The original database is left in place; the restored stack serves from its own.
		r.startController()
		report := r.waitHealthy("controller")
		if int(report["schema_version"].(float64)) != latestSchemaVersion(t) {
			t.Errorf("restored schema_version = %v", report["schema_version"])
		}
		rdb := r.openDB()
		for device, want := range before {
			var n int
			must(t, rdb.QueryRow(`SELECT count(*) FROM device_evidence WHERE deployment_id=$1 AND device_id=$2`, deploymentID, device).Scan(&n))
			if n != want {
				t.Errorf("restored evidence rows for %s = %d, want %d", device, n, want)
			}
		}
		// Sessions from before the restore no longer work; the administrator signs in again.
		if status, _ := admin.do("GET", "/auth/session", nil); status != http.StatusUnauthorized {
			t.Errorf("pre-restore session = %d, want 401", status)
		}
		restoredAdmin := r.newConsole()
		if status := restoredAdmin.login(adminSubject); status != http.StatusOK || restoredAdmin.role != "admin" {
			t.Fatalf("admin sign-in on the restored controller: %d %q", status, restoredAdmin.role)
		}
		rows := devicePage(restoredAdmin)
		if rows["device-a"].LastSequence != seqA(5) {
			t.Errorf("restored device-a last_sequence = %d, want %d", rows["device-a"].LastSequence, seqA(5))
		}
		if rows["device-b"].RevokedAt == nil {
			t.Error("restored deployment shows device-b as not revoked")
		}
		// The endpoint keeps its identity and sequence: its next evidence is accepted
		// by the restored controller, and the revoked device is still refused.
		next := devA.sign(telemetry(t, "device-a", base.Add(5*time.Minute), 66))
		if ack := sendUntilAccepted(devA, next, 120*time.Second); ack.RequestSequence != seqA(6) {
			t.Fatalf("sequence on the restored controller = %d, want %d", ack.RequestSequence, seqA(6))
		}
		refused := devB.sign(telemetry(t, "device-b", base.Add(2*time.Minute), 7))
		if ack, _, err := devB.send(refused); err == nil && ack.Status == "accepted" {
			t.Fatal("revoked device-b was accepted by the restored controller")
		}
	})

	journey(t, "8 teardown", func(t *testing.T) {
		s.shutdown()
		restored.shutdown()
		for _, st := range []*stack{s, restored} {
			for name := range st.procs {
				if st.running(name) {
					t.Errorf("%s still running after shutdown", name)
				}
			}
		}
		for _, port := range []int{s.controllerPort, s.relayPort} {
			if conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second); err == nil {
				conn.Close()
				t.Errorf("port %d is still listening after shutdown", port)
			}
		}
	})
	_ = context.Background
}
