package controller

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	webconsole "github.com/i-got-this-faa/device-audit/apps/web-console"
	"github.com/i-got-this-faa/device-audit/infra/database"
	"github.com/i-got-this-faa/device-audit/internal/controller/auth"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

func TestDeviceStateHTTPPaginationProvenanceAndRestart(t *testing.T) {
	b := newEnrollmentTestBed(t)
	devices := []string{"device:a", "device:b", "device:c"}
	for _, id := range devices {
		token := b.issue(t, id)
		keys := newEnrollmentKeys(t)
		b.submit(t, token, admissionForChallenge(t, b.clock, b.challenge(t, token, keys), keys), http.StatusCreated)
	}
	// Commit a sample for device:b as AcceptEvidence would; its payload carries one
	// known metric, one null sensor and five metrics the endpoint did not report.
	cpu, collectedAt, receivedAt := 41.5, b.clock.Now().Add(-time.Minute), b.clock.Now()
	payload, err := json.Marshal(contracts.TelemetryV2{SchemaVersion: contracts.TelemetryV2Version, DeviceID: "device:b",
		CollectedAt: collectedAt, Source: "endpoint", LogReferences: []contracts.LogReferenceV2{},
		Metrics: contracts.MetricsV2{CPUUtilization: &contracts.MetricV2{Value: &cpu, Unit: "percent"},
			GPUUtilization: &contracts.MetricV2{Unit: "percent", MissingReason: "sensor_unavailable"}}})
	if err != nil {
		t.Fatal(err)
	}
	digest := strings.Repeat("ab", 32)
	if _, err := b.db.Exec(`INSERT INTO device_evidence (deployment_id, device_id, sequence, envelope, payload_bytes, request_sha256, collected_at, received_at)
		VALUES ($1,'device:b',2,'{}',$2,decode($3,'hex'),$4,$5)`, b.repo.deploymentID, payload, digest, collectedAt, receivedAt); err != nil {
		t.Fatal(err)
	}
	if _, err := b.db.Exec(`UPDATE device_enrollments SET last_sequence=2 WHERE device_id='device:b'`); err != nil {
		t.Fatal(err)
	}

	service, err := NewDeviceStateService(b.repo, b.admin)
	if err != nil {
		t.Fatal(err)
	}
	handler := NewAPI(Config{MaxDevices: 1, Auth: b.admin, DeviceState: service}).Handler()
	viewer, _ := b.addSession(t, "viewer:test", auth.RoleViewer, 0)
	get := func(handler http.Handler, target, session string, want int) []byte {
		t.Helper()
		r := httptest.NewRequest("GET", target, nil)
		if session != "" {
			r.AddCookie(&http.Cookie{Name: "__Host-device-audit-session", Value: session})
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("GET %s: %d want %d: %s", target, w.Code, want, w.Body.String())
		}
		return w.Body.Bytes()
	}
	scope := "?deployment_id=" + b.repo.deploymentID
	decodePage := func(data []byte) contracts.DeviceStatePageV1 {
		var page contracts.DeviceStatePageV1
		if err := json.Unmarshal(data, &page); err != nil {
			t.Fatal(err)
		}
		return page
	}

	first := decodePage(get(handler, "/console/api/devices"+scope+"&limit=2", viewer, 200))
	if len(first.Devices) != 2 || first.NextAfter == nil || *first.NextAfter != "device:b" || first.Devices[0].DeviceID != "device:a" {
		t.Fatalf("first page: %+v", first)
	}
	second := decodePage(get(handler, "/console/api/devices"+scope+"&limit=2&after=device:b", viewer, 200))
	if len(second.Devices) != 1 || second.NextAfter != nil || second.Devices[0].DeviceID != "device:c" {
		t.Fatalf("second page: %+v", second)
	}
	if first.Devices[0].Latest != nil || first.Devices[0].LastSequence != 1 {
		t.Fatalf("device without a sample reports one: %+v", first.Devices[0])
	}
	latest := first.Devices[1].Latest
	if latest == nil || latest.Sequence != 2 || latest.Source != "endpoint" || latest.RequestSHA256 != digest ||
		!latest.CollectedAt.Equal(collectedAt) || !latest.ReceivedAt.Equal(receivedAt) || *latest.Metrics.CPUUtilization.Value != cpu {
		t.Fatalf("latest provenance: %+v", latest)
	}
	wantSensors := []contracts.SensorStateV1{
		{Metric: "cpu_utilization", Availability: contracts.SensorAvailable},
		{Metric: "gpu_utilization", Availability: contracts.SensorMissing, MissingReason: "sensor_unavailable"},
		{Metric: "memory_percent", Availability: contracts.SensorNotReported},
		{Metric: "disk_used_percent", Availability: contracts.SensorNotReported},
		{Metric: "battery_percent", Availability: contracts.SensorNotReported},
		{Metric: "temperature_c", Availability: contracts.SensorNotReported},
		{Metric: "gpu_temperature_c", Availability: contracts.SensorNotReported},
		{Metric: "network_latency_ms", Availability: contracts.SensorNotReported},
		{Metric: "thermal_throttle_percent", Availability: contracts.SensorNotReported},
		{Metric: "network_received_bytes_per_second", Availability: contracts.SensorNotReported},
		{Metric: "network_sent_bytes_per_second", Availability: contracts.SensorNotReported},
	}
	if len(latest.Sensors) != len(wantSensors) {
		t.Fatalf("sensors: %+v", latest.Sensors)
	}
	for i, want := range wantSensors {
		if latest.Sensors[i] != want {
			t.Fatalf("sensor[%d]: %+v want %+v", i, latest.Sensors[i], want)
		}
	}
	if latest.Metrics.GPUUtilization.Value != nil || latest.Metrics.GPUUtilization.Unit != "percent" {
		t.Fatalf("nullable metric lost: %+v", latest.Metrics.GPUUtilization)
	}

	// Failures are visible, not empty pages.
	get(handler, "/console/api/devices"+scope, "", 401)
	for _, query := range []string{"", "?deployment_id=", scope + "&limit=0", scope + "&limit=101", scope + "&limit=abc", scope + "&limit=05",
		scope + "&limit=2&limit=3", scope + "&after=bad%20id", scope + "&other=x", "?deployment_id=%zz"} {
		get(handler, "/console/api/devices"+query, viewer, 400)
	}
	get(handler, "/console/api/devices?deployment_id=deployment:other", viewer, 403)
	get(handler, "/console/api/devices/device:b?deployment_id=deployment:other", viewer, 403)
	get(handler, "/console/api/devices/device:unknown"+scope, viewer, 404)
	get(handler, "/console/api/devices/device:b", viewer, 400)

	// A restarted controller returns identical identities and timestamps.
	db, err := database.Open(context.Background(), b.url)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	repo, err := NewPostgresRepository(context.Background(), db, RepositoryConfig{DeploymentID: b.repo.deploymentID, Now: b.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	reopened, err := NewDeviceStateService(repo, b.admin)
	if err != nil {
		t.Fatal(err)
	}
	restarted := NewAPI(Config{MaxDevices: 1, Auth: b.admin, DeviceState: reopened}).Handler()
	var detail contracts.DeviceStateV1
	if err := json.Unmarshal(get(restarted, "/console/api/devices/device:b"+scope, viewer, 200), &detail); err != nil || !reflect.DeepEqual(detail, first.Devices[1]) {
		t.Fatalf("detail after restart: %+v %v", detail, err)
	}
	if all := decodePage(get(restarted, "/console/api/devices"+scope, viewer, 200)); len(all.Devices) != 3 || all.NextAfter != nil ||
		!reflect.DeepEqual(all.Devices[:2], first.Devices) {
		t.Fatalf("list after restart: %+v", all)
	}

	// A probe result advances last_sequence without writing evidence; the
	// device must keep its current reading instead of looking unreported.
	if _, err := b.db.Exec(`UPDATE device_enrollments SET last_sequence=3 WHERE device_id='device:b'`); err != nil {
		t.Fatal(err)
	}
	var probed contracts.DeviceStateV1
	if err := json.Unmarshal(get(restarted, "/console/api/devices/device:b"+scope, viewer, 200), &probed); err != nil ||
		probed.LastSequence != 3 || probed.Latest == nil || probed.Latest.Sequence != 2 || probed.Latest.RequestSHA256 != digest {
		t.Fatalf("latest sample hidden by a non-evidence sequence: %+v %v", probed, err)
	}
}

// TestConsoleFreshnessFromSignedEvidence drives two enrolled devices through
// the signed evidence path, then stops one. Only that device leaves Current,
// and the JSON API reports the same observed times.
func TestConsoleFreshnessFromSignedEvidence(t *testing.T) {
	b := newEnrollmentTestBed(t)
	ctx := context.Background()
	devices := []meshTestDevice{enrollMeshTestDevice(t, b, "endpoint:a"), enrollMeshTestDevice(t, b, "endpoint:b")}
	accept := func(d meshTestDevice, sequence uint64) {
		t.Helper()
		if _, err := b.repo.AcceptEvidence(ctx, meshReplayEvidence(t, b, d, sequence)); err != nil {
			t.Fatalf("accept %s/%d: %v", d.id, sequence, err)
		}
	}
	newHandler := func(reader *PostgresRepository) http.Handler {
		console, err := auth.NewService(auth.Config{Issuer: "https://id.example.test", PublicOrigin: "https://console.example.test", Store: b.authStore,
			Provider: auth.NewGitHubProvider(auth.GitHubConfig{}),
			Now:      b.clock.Now, Logger: slog.New(slog.NewTextHandler(b.logs, nil)), Devices: reader.ConsoleDevices()})
		if err != nil {
			t.Fatal(err)
		}
		service, err := NewDeviceStateService(reader, console)
		if err != nil {
			t.Fatal(err)
		}
		return NewAPI(Config{MaxDevices: 1, Auth: console, DeviceState: service}).Handler()
	}
	handler := newHandler(b.repo)
	get := func(handler http.Handler, target string, want int) string {
		t.Helper()
		// A new session each read: the test clock outruns the idle expiry.
		session, _ := b.addSession(t, "viewer:freshness", auth.RoleViewer, 0)
		r := httptest.NewRequest("GET", target, nil)
		r.AddCookie(&http.Cookie{Name: "__Host-device-audit-session", Value: session})
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("GET %s: %d want %d: %s", target, w.Code, want, w.Body.String())
		}
		return w.Body.String()
	}
	states := func() map[string]string {
		t.Helper()
		var page webconsole.Page
		if err := json.Unmarshal([]byte(get(handler, "/console/api/views/devices", 200)), &page); err != nil || page.Inventory == nil {
			t.Fatalf("device list view did not decode: %v", err)
		}
		found := map[string]string{}
		for _, row := range page.Inventory.Rows {
			found[row.ID] = string(row.Freshness)
		}
		return found
	}
	requireStates := func(a, c string) {
		t.Helper()
		if got := states(); got["endpoint:a"] != a || got["endpoint:b"] != c {
			t.Fatalf("freshness: %v want endpoint:a=%s endpoint:b=%s", got, a, c)
		}
	}

	requireStates("no-sample", "no-sample")
	accept(devices[0], 2)
	accept(devices[1], 2)
	requireStates("current", "current")

	// endpoint:b stops; endpoint:a keeps reporting.
	b.clock.Advance(webconsole.StaleAfter)
	accept(devices[0], 3)
	requireStates("current", "stale")
	b.clock.Advance(webconsole.OfflineAfter - webconsole.StaleAfter)
	accept(devices[0], 4)
	requireStates("current", "offline")

	var detailPage webconsole.Page
	if err := json.Unmarshal([]byte(get(handler, "/console/api/views/devices/endpoint:b", 200)), &detailPage); err != nil ||
		detailPage.Inventory == nil || detailPage.Inventory.Detail == nil {
		t.Fatalf("offline detail view did not decode: %v", err)
	}
	detail := detailPage.Inventory.Detail
	if detail.Freshness != webconsole.FreshnessOffline || detail.FreshnessLabel != "Offline" ||
		detail.Measured != "Reported by the endpoint." || detail.Age != "15m ago" {
		t.Fatalf("offline detail = %+v", detail)
	}
	units := map[string]bool{}
	for _, sensor := range detail.Sensors {
		units[sensor.Unit] = true
	}
	if !units["percent"] {
		t.Fatalf("offline detail lost the percent sensor unit: %+v", detail.Sensors)
	}
	if detail.FixtureSource {
		t.Fatal("endpoint sample labelled as fixture source")
	}

	var page contracts.DeviceStatePageV1
	if err := json.Unmarshal([]byte(get(handler, "/console/api/devices?deployment_id="+b.repo.deploymentID, 200)), &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Devices) != 2 || page.Devices[0].Latest.Sequence != 4 || page.Devices[1].Latest.Sequence != 2 ||
		!page.Devices[1].Latest.CollectedAt.Equal(b.clock.Now().Add(-webconsole.OfflineAfter)) {
		t.Fatalf("API disagrees with console: %+v", page)
	}

	// A failed inventory read is an error page, never a stale or zero value.
	failing, err := database.Open(ctx, b.url)
	if err != nil {
		t.Fatal(err)
	}
	broken, err := NewPostgresRepository(ctx, failing, RepositoryConfig{DeploymentID: b.repo.deploymentID, Now: b.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	failing.Close()
	handler = newHandler(broken)
	for _, target := range []string{"/console/api/views/devices", "/console/api/views/devices/endpoint:a"} {
		var page webconsole.Page
		body := get(handler, target, 503)
		if err := json.Unmarshal([]byte(body), &page); err != nil || page.Inventory == nil {
			t.Fatalf("%s outage did not return an inventory view: %v", target, err)
		}
		if page.Inventory.State != "error" || len(page.Inventory.Rows) != 0 || page.Inventory.Detail != nil {
			t.Fatalf("%s outage rendered device data: %+v", target, page.Inventory)
		}
	}
	var missing webconsole.Page
	if err := json.Unmarshal([]byte(get(handler, "/console/api/views/devices/endpoint:missing", 503)), &missing); err != nil ||
		missing.Inventory == nil || missing.Inventory.State != "error" {
		t.Fatalf("device read outage state = %+v", missing.Inventory)
	}
	handler = newHandler(b.repo)
	missing = webconsole.Page{}
	if err := json.Unmarshal([]byte(get(handler, "/console/api/views/devices/endpoint:missing", 404)), &missing); err != nil ||
		missing.Inventory == nil || missing.Inventory.State != "not-found" {
		t.Fatalf("unknown device state = %+v", missing.Inventory)
	}
	var invalid webconsole.Page
	if err := json.Unmarshal([]byte(get(handler, "/console/api/views/devices?after=bad%20id", 400)), &invalid); err != nil ||
		invalid.Inventory == nil || invalid.Inventory.State != "invalid" {
		t.Fatalf("invalid cursor state = %+v", invalid.Inventory)
	}
	var fixture webconsole.Page
	if err := json.Unmarshal([]byte(get(handler, "/console/api/views/devices?fixture=live", 200)), &fixture); err != nil ||
		fixture.Devices == nil || len(fixture.Devices.Scenarios) == 0 {
		t.Fatalf("explicit fixture selection lost its fixture scenarios: %+v", fixture.Devices)
	}
}

func TestFilteredDeviceStatesSQLFilteringAndPagination(t *testing.T) {
	b := newEnrollmentTestBed(t)
	ctx := context.Background()
	for _, id := range []string{"device:01", "device:02", "device:03", "device:04", "device:05"} {
		enrollTestDevice(t, b, id)
	}
	writeInv := func(id string, expected uint64, maker, model string) {
		t.Helper()
		_, err := b.repo.UpdateInventory(ctx, contracts.InventoryUpdateV1{
			SchemaVersion:    contracts.InventoryUpdateV1Version,
			DeviceID:         id,
			ExpectedRevision: expected,
			ObservedAt:       b.clock.Now(),
			SourceReference:  "observation:filter",
			Inventory: contracts.InventoryV2{
				Manufacturer: maker,
				Model:        model,
				Components:   []contracts.ComponentV2{},
			},
		}, "https://id.example.test", "admin:filter")
		if err != nil {
			t.Fatalf("UpdateInventory(%s): %v", id, err)
		}
	}

	// device:01 changes from acer to dell so only its latest revision matches dell.
	writeInv("device:01", 0, "acer", "nitro v 15 anv15-51")
	writeInv("device:01", 1, "dell", "latitude 5450")
	writeInv("device:02", 0, "acer", "nitro v 15 anv15-51")
	writeInv("device:03", 0, "dell", "optiplex 7020")
	writeInv("device:04", 0, "dell", "latitude 5450")
	// device:05 has no inventory revision.

	page1, err := b.repo.FilteredDeviceStates(ctx, webconsole.DeviceHardwareFilter{Manufacturer: "dell"}, "", 2)
	if err != nil {
		t.Fatalf("FilteredDeviceStates page 1: %v", err)
	}
	if len(page1.Devices) != 2 || page1.Devices[0].DeviceID != "device:01" || page1.Devices[1].DeviceID != "device:03" ||
		page1.NextAfter == nil || *page1.NextAfter != "device:03" {
		t.Fatalf("page 1 = %+v", page1)
	}
	page2, err := b.repo.FilteredDeviceStates(ctx, webconsole.DeviceHardwareFilter{Manufacturer: "dell"}, *page1.NextAfter, 2)
	if err != nil {
		t.Fatalf("FilteredDeviceStates page 2: %v", err)
	}
	if len(page2.Devices) != 1 || page2.Devices[0].DeviceID != "device:04" || page2.NextAfter != nil {
		t.Fatalf("page 2 = %+v", page2)
	}

	// Manufacturer + model filters across non-matching rows in between.
	lat1, err := b.repo.FilteredDeviceStates(ctx, webconsole.DeviceHardwareFilter{Manufacturer: "dell", Model: "latitude 5450"}, "", 1)
	if err != nil || len(lat1.Devices) != 1 || lat1.Devices[0].DeviceID != "device:01" || lat1.NextAfter == nil || *lat1.NextAfter != "device:01" {
		t.Fatalf("latitude page 1 = %+v err=%v", lat1, err)
	}
	lat2, err := b.repo.FilteredDeviceStates(ctx, webconsole.DeviceHardwareFilter{Manufacturer: "dell", Model: "latitude 5450"}, *lat1.NextAfter, 1)
	if err != nil || len(lat2.Devices) != 1 || lat2.Devices[0].DeviceID != "device:04" || lat2.NextAfter != nil {
		t.Fatalf("latitude page 2 = %+v err=%v", lat2, err)
	}

	// Superseded revision must not match acer.
	acer, err := b.repo.FilteredDeviceStates(ctx, webconsole.DeviceHardwareFilter{Manufacturer: "acer"}, "", 10)
	if err != nil || len(acer.Devices) != 1 || acer.Devices[0].DeviceID != "device:02" || acer.NextAfter != nil {
		t.Fatalf("acer filter = %+v err=%v", acer, err)
	}

	// Console EnrolledDevices wires SQL filtering and batched inventory together.
	view, status, err := webconsole.EnrolledDevices(ctx, b.repo.ConsoleDevices(),
		url.Values{"manufacturer": {"dell"}, "model": {"latitude 5450"}}, "", b.clock.Now())
	if err != nil || status != http.StatusOK || view.State != "ready" || len(view.Rows) != 2 ||
		view.Rows[0].ID != "device:01" || view.Rows[0].Manufacturer != "dell" || view.Rows[0].HardwareModel != "latitude 5450" ||
		view.Rows[1].ID != "device:04" || view.FilterManufacturer != "dell" || view.FilterModel != "latitude 5450" {
		t.Fatalf("console filtered view: status=%d err=%v view=%+v", status, err, view)
	}
}
