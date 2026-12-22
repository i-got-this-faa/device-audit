package controller

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	webconsole "github.com/i-got-this-faa/device-audit/apps/web-console"
	c "github.com/i-got-this-faa/device-audit/packages/contracts"
)

func TestInstallerDeviceNames(t *testing.T) {
	b := newEnrollmentTestBed(t)
	b.saveSettings(t, "https://audit.example.org")
	cfg := b.createInstaller(t, "lab-a", 3, 1).Config
	ctx := t.Context()
	keys := newEnrollmentKeys(t)
	redeem := func(name string, want int) c.BootstrapTokenV1 {
		t.Helper()
		req := namedInstallerRequest(t, cfg, keys, installerDevice(t, cfg.DevicePrefix, keys), name)
		status, data := b.do(t, "POST", "/v1/enrollment/installer-tokens", req, map[string]string{"Authorization": "Bearer " + cfg.InstallerKey})
		if status != want {
			t.Fatalf("redeem %s status=%d, want %d", name, status, want)
		}
		var token c.BootstrapTokenV1
		if status == 201 && json.Unmarshal(data, &token) != nil {
			t.Fatal("invalid token")
		}
		return token
	}
	admit := func(token c.BootstrapTokenV1, keys enrollmentKeys, want string) {
		t.Helper()
		challenge := b.challenge(t, token, keys)
		b.submit(t, token, admissionForChallenge(t, b.clock, challenge, keys), http.StatusCreated)
		state, err := b.repo.DeviceState(ctx, token.DeviceID)
		if err != nil || state.Name != want || state.SigningKeyID != challenge.SigningKeyID {
			t.Fatalf("name=%q key=%s, want %s and original key, err=%v", state.Name, state.SigningKeyID, want, err)
		}
	}
	redeem("other-001", 400)
	redeem("lab-a--bad", 400)
	initial := redeem("lab-a-start", 201)
	custom := redeem("lab-a-001", 201)
	if initial != custom {
		t.Fatal("name change before admission replaced a live token")
	}
	autoKeys := newEnrollmentKeys(t)
	_, auto := b.redeem(t, cfg, autoKeys)
	admit(auto, autoKeys, "lab-a-002")

	rename := func(name string, want int) {
		t.Helper()
		status, data := b.do(t, "PUT", "/console/api/devices/"+auto.DeviceID+"/name", c.DeviceNameUpdateV1{SchemaVersion: c.DeviceNameUpdateV1Version, Name: name}, b.adminHeaders())
		if status != want {
			t.Fatalf("rename to %s status=%d body=%s", name, status, data)
		}
		if status == 200 {
			var response c.DeviceNameV1
			if json.Unmarshal(data, &response) != nil || response.Validate() != nil || response.DeviceID != auto.DeviceID || response.Name != name {
				t.Fatalf("rename response: %s", data)
			}
		}
	}
	rename("lab-a-001", 409)
	admit(custom, keys, "lab-a-001")
	rename("lab-a-001", 409)
	rename("front-desk", 200)
	rename("front-desk", 200)
	lastKeys := newEnrollmentKeys(t)
	_, last := b.redeem(t, cfg, lastKeys)
	admit(last, lastKeys, "lab-a-003")
	redeem("lab-a-retry", 200)
	want := map[string]string{auto.DeviceID: "front-desk", custom.DeviceID: "lab-a-001", last.DeviceID: "lab-a-003"}
	fleet, err := b.repo.FleetDevices(ctx, webconsole.FleetDevicesQuery{})
	if err != nil || len(fleet.Devices) != 3 {
		t.Fatalf("fleet: %v %v", fleet, err)
	}
	for _, device := range fleet.Devices {
		if want[device.DeviceID] != device.Name {
			t.Fatalf("fleet name %q for %s", device.Name, device.DeviceID)
		}
	}
	page, err := b.repo.DeviceStates(ctx, "", 10)
	if err != nil || len(page.Devices) != 3 {
		t.Fatalf("page: %v %v", page, err)
	}
	for _, device := range page.Devices {
		if want[device.DeviceID] != device.Name {
			t.Fatalf("page name %q for %s", device.Name, device.DeviceID)
		}
	}
}

func TestInstallerNameAcrossConcurrentInstallers(t *testing.T) {
	b := newEnrollmentTestBed(t)
	b.saveSettings(t, "https://audit.example.org")
	start := make(chan struct{})
	results := make(chan error, 2)
	for range 2 {
		cfg := b.createInstaller(t, "lab", 1, 1).Config
		keys := newEnrollmentKeys(t)
		req := namedInstallerRequest(t, cfg, keys, installerDevice(t, cfg.DevicePrefix, keys), "lab-window")
		go func() {
			<-start
			_, err := b.repo.RedeemInstaller(t.Context(), cfg.InstallerKey, req)
			results <- err
		}()
	}
	close(start)
	var successes int
	for range 2 {
		err := <-results
		var rejection *RepositoryRejection
		if err == nil {
			successes++
		} else if !errors.As(err, &rejection) || rejection.Reason != c.EnrollmentRejectionDeviceNameTaken {
			t.Fatalf("unexpected rejection %v", err)
		}
	}
	var uses int
	if err := b.db.QueryRow("SELECT sum(uses) FROM enrollment_installers").Scan(&uses); err != nil || successes != 1 || uses != 1 {
		t.Fatalf("successes=%d uses=%d err=%v", successes, uses, err)
	}
}

func TestDeviceNamesBatchLookupAndAuditManifestDigestInvariance(t *testing.T) {
	b := newForecastDiagnosticBed(t, "device:named", "device:unnamed")
	ctx := t.Context()
	actor := c.ModelActorV1{Issuer: "https://id.example.test", Subject: "admin:names"}

	// Create and verify a signed audit manifest before naming the device.
	auditKey := make([]byte, 32)
	for i := range auditKey {
		auditKey[i] = 0x55
	}
	// Query stored telemetry evidence to build a real signed manifest.
	var seq uint64
	if err := b.db.QueryRow(`SELECT max(sequence) FROM device_evidence WHERE deployment_id=$1 AND device_id='device:named'`, b.repo.deploymentID).Scan(&seq); err != nil {
		t.Fatal(err)
	}
	retention := b.clock.Now().Add(30 * 24 * time.Hour)
	ev, _, err := b.repo.StoreAuditEvidence(ctx, c.AuditEvidenceStoreRequestV1{
		SchemaVersion:      c.AuditEvidenceStoreV1Version,
		EvidenceID:         "ev:named:tel",
		Kind:               c.AuditEvidenceTelemetry,
		DeviceID:           "device:named",
		Sequence:           seq,
		RetentionExpiresAt: retention,
	}, actor)
	if err != nil {
		t.Fatal(err)
	}
	signKey := ed25519.NewKeyFromSeed(auditKey)
	recBefore, _, err := b.repo.CreateAuditManifest(ctx, c.AuditManifestRequestV1{
		SchemaVersion: c.AuditManifestRequestV1Version,
		ManifestID:    "man:names:1",
		PolicyVersion: c.AuditManifestPolicyV1,
		ExpiresAt:     retention,
		EvidenceIDs:   []string{ev.EvidenceID},
	}, signKey, actor)
	if err != nil {
		t.Fatal(err)
	}

	// Name one device and keep the other unnamed.
	if _, err := b.repo.RenameDevice(ctx, "device:named", "lab-alpha-07", actor.Issuer, actor.Subject); err != nil {
		t.Fatal(err)
	}
	names, err := b.repo.DeviceNames(ctx, []string{"device:named", "device:unnamed", "device:named", ""})
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != 1 || names["device:named"] != "lab-alpha-07" {
		t.Fatalf("DeviceNames = %+v, want only device:named -> lab-alpha-07", names)
	}

	// Console audit manifest detail includes DeviceNames as display data while
	// preserving the signed manifest commitment, SHA-256 and verification status.
	lc := b.repo.ConsoleLifecycle(signKey.Public().(ed25519.PublicKey), nil)
	detail, err := lc.AuditManifest(ctx, "man:names:1", b.clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	if detail.DeviceNames["device:named"] != "lab-alpha-07" {
		t.Fatalf("AuditManifest DeviceNames = %+v, want lab-alpha-07", detail.DeviceNames)
	}
	if detail.Record.ManifestSHA256 != recBefore.ManifestSHA256 ||
		detail.Record.Commitment.CommitmentSHA256 != recBefore.Commitment.CommitmentSHA256 ||
		detail.Verification.EvidenceStatus != "verified" {
		t.Fatalf("naming a device must not alter signed manifest digests or verification: before=%+v after=%+v ver=%+v",
			recBefore, detail.Record, detail.Verification)
	}
	// Device lifecycle snapshot & export carry DeviceName without changing digests.
	exportDoc, status, err := webconsole.BuildDeviceLifecycleExport(ctx, lc, "device:named", 30, true, b.clock.Now())
	if err != nil || status != http.StatusOK || len(exportDoc.Devices) != 1 || exportDoc.Devices[0].DeviceName != "lab-alpha-07" {
		t.Fatalf("BuildDeviceLifecycleExport status=%d err=%v doc=%+v", status, err, exportDoc)
	}
	if len(exportDoc.Devices[0].Manifests) != 1 || len(exportDoc.Devices[0].Manifests[0].References) != 1 ||
		exportDoc.Devices[0].Manifests[0].References[0].DeviceName != "lab-alpha-07" {
		t.Fatalf("export manifest ref missing DeviceName: %+v", exportDoc.Devices[0].Manifests)
	}
}
