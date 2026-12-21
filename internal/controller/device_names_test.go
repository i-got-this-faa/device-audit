package controller

import (
	"encoding/json"
	"errors"
	"net/http"
	"testing"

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
