package controller

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	webconsole "github.com/i-got-this-faa/device-audit/apps/web-console"
	"github.com/i-got-this-faa/device-audit/infra/database"
	"github.com/i-got-this-faa/device-audit/internal/controller/auth"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

func inventoryUpdate(device string, now time.Time) contracts.InventoryUpdateV1 {
	return contracts.InventoryUpdateV1{SchemaVersion: contracts.InventoryUpdateV1Version, DeviceID: device,
		ObservedAt: now, SourceReference: "observation:test", Inventory: contracts.InventoryV2{
			GroupID: "group:it", NetworkSegmentID: "segment:office", Components: []contracts.ComponentV2{{ID: "component:disk", Type: "storage", Model: "fixture-model"}}}}
}

func TestInventoryHistoryProvenanceAndReopen(t *testing.T) {
	db, databaseURL := openRepositoryTestDB(t)
	repo := fixtureRepository(t, db)
	enrolled := enrollRepositoryFixture(t, repo)
	update := inventoryUpdate(enrolled.DeviceID, repo.now())
	first, err := repo.UpdateInventory(context.Background(), update, "https://id.example.test", "admin:one")
	if err != nil {
		t.Fatal(err)
	}
	device, err := repo.Device(context.Background(), enrolled.DeviceID)
	if err != nil {
		t.Fatal(err)
	}
	if first.Revision != 1 || first.EnrollmentSHA256 != device.RequestSHA256 || first.ActorSubject != "admin:one" || device.LastSequence != 1 {
		t.Fatalf("lost provenance or changed evidence sequence: %+v %+v", first, device)
	}
	update.ExpectedRevision = 1
	update.Inventory = contracts.InventoryV2{Components: []contracts.ComponentV2{}}
	second, err := repo.UpdateInventory(context.Background(), update, "https://id.example.test", "admin:two")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := database.Open(context.Background(), databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	repo = fixtureRepository(t, reopened)
	for _, test := range []struct {
		revision uint64
		want     contracts.InventoryRecordV1
	}{{1, first}, {2, second}, {0, second}} {
		got, err := repo.Inventory(context.Background(), enrolled.DeviceID, test.revision)
		if err != nil || !reflect.DeepEqual(got, test.want) {
			t.Fatalf("revision %d: got=%+v want=%+v err=%v", test.revision, got, test.want, err)
		}
	}
	if _, err := repo.UpdateInventory(context.Background(), update, "https://id.example.test", "admin:stale"); !errors.Is(err, ErrInventoryConflict) {
		t.Fatalf("stale update: %v", err)
	}
}

func TestInventoryRejectsUnknownRevokedInvalidAndConcurrentUpdates(t *testing.T) {
	db, databaseURL := openRepositoryTestDB(t)
	repo := fixtureRepository(t, db)
	update := inventoryUpdate("device:unknown", repo.now())
	if _, err := repo.UpdateInventory(context.Background(), update, "issuer", "subject"); !errors.Is(err, ErrRepositoryNotFound) {
		t.Fatalf("unknown update: %v", err)
	}
	if _, err := repo.Inventory(context.Background(), update.DeviceID, 0); !errors.Is(err, ErrRepositoryNotFound) {
		t.Fatalf("unknown read: %v", err)
	}
	enrolled := enrollRepositoryFixture(t, repo)
	update.DeviceID = enrolled.DeviceID
	for _, change := range []func(*contracts.InventoryUpdateV1){
		func(u *contracts.InventoryUpdateV1) { u.Inventory.Components[0].ID = "" },
		func(u *contracts.InventoryUpdateV1) { u.ObservedAt = u.ObservedAt.Add(time.Second) },
	} {
		invalid := inventoryUpdate(enrolled.DeviceID, repo.now())
		change(&invalid)
		if _, err := repo.UpdateInventory(context.Background(), invalid, "issuer", "subject"); !errors.Is(err, ErrInventoryInvalid) {
			t.Fatalf("invalid accepted: %v", err)
		}
	}
	otherDB, err := database.Open(context.Background(), databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer otherDB.Close()
	other := fixtureRepository(t, otherDB)
	results := make(chan error, 2)
	var wg sync.WaitGroup
	gate := make(chan struct{})
	for _, writer := range []*PostgresRepository{repo, other} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-gate
			_, err := writer.UpdateInventory(context.Background(), update, "issuer", "subject")
			results <- err
		}()
	}
	close(gate)
	wg.Wait()
	close(results)
	success, conflicts := 0, 0
	for err := range results {
		if err == nil {
			success++
		} else if errors.Is(err, ErrInventoryConflict) {
			conflicts++
		} else {
			t.Fatal(err)
		}
	}
	if success != 1 || conflicts != 1 {
		t.Fatalf("success=%d conflicts=%d", success, conflicts)
	}
	if _, err := db.Exec(`UPDATE device_enrollments SET revoked_at=now()`); err != nil {
		t.Fatal(err)
	}
	update.ExpectedRevision = 1
	if _, err := repo.UpdateInventory(context.Background(), update, "issuer", "subject"); !errors.Is(err, ErrInventoryRevoked) {
		t.Fatalf("revoked update: %v", err)
	}
	got, err := repo.Inventory(context.Background(), enrolled.DeviceID, 0)
	if err != nil || got.Revision != 1 {
		t.Fatalf("denied updates altered history: %+v %v", got, err)
	}
}

func TestInventoryRollbackAndUnavailableStore(t *testing.T) {
	db, _ := openRepositoryTestDB(t)
	repo := fixtureRepository(t, db)
	enrolled := enrollRepositoryFixture(t, repo)
	update := inventoryUpdate(enrolled.DeviceID, repo.now())
	if _, err := db.Exec(`CREATE FUNCTION reject_inventory_commit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected commit failure'; END $$;
		CREATE CONSTRAINT TRIGGER reject_inventory_commit AFTER INSERT ON inventory_revisions DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION reject_inventory_commit()`); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.UpdateInventory(context.Background(), update, "issuer", "subject"); !errors.Is(err, ErrRepositoryUnavailable) {
		t.Fatalf("failed commit accepted: %v", err)
	}
	if _, err := repo.Inventory(context.Background(), enrolled.DeviceID, 0); !errors.Is(err, ErrRepositoryNotFound) {
		t.Fatalf("failed commit retained revision: %v", err)
	}
	if _, err := db.Exec(`DROP TRIGGER reject_inventory_commit ON inventory_revisions`); err != nil {
		t.Fatal(err)
	}
	if record, err := repo.UpdateInventory(context.Background(), update, "issuer", "subject"); err != nil || record.Revision != 1 {
		t.Fatalf("rollback consumed revision: %+v %v", record, err)
	}
	db.Close()
	if _, err := repo.UpdateInventory(context.Background(), update, "issuer", "subject"); !errors.Is(err, ErrRepositoryUnavailable) {
		t.Fatalf("closed write: %v", err)
	}
	if _, err := repo.Inventory(context.Background(), enrolled.DeviceID, 0); !errors.Is(err, ErrRepositoryUnavailable) {
		t.Fatalf("closed read: %v", err)
	}
}

func TestInventoryHTTPAuthorizationAndQueries(t *testing.T) {
	b := newEnrollmentTestBed(t)
	token := b.issue(t, "device:inventory")
	keys := newEnrollmentKeys(t)
	challenge := b.challenge(t, token, keys)
	b.submit(t, token, admissionForChallenge(t, b.clock, challenge, keys), http.StatusCreated)
	service, err := NewInventoryService(b.repo, b.admin)
	if err != nil {
		t.Fatal(err)
	}
	handler := NewAPI(Config{MaxDevices: 1, Auth: b.admin, Inventory: service}).Handler()
	viewer, viewerCSRF := b.addSession(t, "viewer:test", auth.RoleViewer, 0)
	oldAdmin, oldCSRF := b.addSession(t, "admin:old", auth.RoleAdmin, 6*time.Minute)
	update := inventoryUpdate(token.DeviceID, b.clock.Now())
	encoded, _ := json.Marshal(update)
	path := "/console/api/devices/" + token.DeviceID + "/inventory"
	call := func(method, target, body, session, csrf, origin string, want int) []byte {
		t.Helper()
		r := httptest.NewRequest(method, target, strings.NewReader(body))
		r.Header.Set("Accept", "application/json")
		r.Header.Set("Content-Type", "application/json")
		if session != "" {
			r.AddCookie(&http.Cookie{Name: "__Host-device-audit-session", Value: session})
		}
		r.Header.Set("X-CSRF-Token", csrf)
		r.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != want || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s %s: %d want %d: %s", method, target, w.Code, want, w.Body.String())
		}
		return w.Body.Bytes()
	}
	for _, method := range []string{"GET", "PUT"} {
		call(method, path, string(encoded), "", "", "", 401)
	}
	call("PUT", path, string(encoded), viewer, viewerCSRF, "https://console.example.test", 403)
	call("PUT", path, string(encoded), oldAdmin, oldCSRF, "https://console.example.test", 403)
	call("PUT", path, string(encoded), b.session, "wrong", "https://console.example.test", 403)
	call("PUT", path, string(encoded), b.session, b.csrf, "https://attacker.example", 403)
	call("GET", path, "", viewer, "", "", 404)
	call("PUT", strings.Replace(path, token.DeviceID, "device:other", 1), string(encoded), b.session, b.csrf, "https://console.example.test", 400)
	unknown := update
	unknown.DeviceID = "device:unknown"
	unknownBytes, _ := json.Marshal(unknown)
	call("PUT", strings.Replace(path, token.DeviceID, unknown.DeviceID, 1), string(unknownBytes), b.session, b.csrf, "https://console.example.test", 404)
	for _, bad := range []string{string(encoded) + "{}", strings.Repeat(" ", 64<<10) + string(encoded), strings.Replace(string(encoded), `"device_id":`, `"device_id":"wrong","device_id":`, 1), strings.Replace(string(encoded), `"inventory":`, `"actor_subject":"forged","inventory":`, 1)} {
		call("PUT", path, bad, b.session, b.csrf, "https://console.example.test", 400)
	}
	data := call("PUT", path, string(encoded), b.session, b.csrf, "https://console.example.test", 201)
	var record contracts.InventoryRecordV1
	if err := json.Unmarshal(data, &record); err != nil {
		t.Fatal(err)
	}
	if record.ActorSubject != "admin:test" || record.Revision != 1 {
		t.Fatalf("forged provenance: %+v", record)
	}
	call("PUT", path, string(encoded), b.session, b.csrf, "https://console.example.test", 409)
	for _, suffix := range []string{"", "?revision=1"} {
		data := call("GET", path+suffix, "", viewer, "", "", 200)
		var got contracts.InventoryRecordV1
		if err := json.Unmarshal(data, &got); err != nil || !reflect.DeepEqual(got, record) {
			t.Fatalf("read: %+v %v", got, err)
		}
	}
	for _, suffix := range []string{"?revision=0", "?revision=-1", "?revision=1&revision=2", "?other=x", "?revision=%zz", "?", "?revision=9007199254740992"} {
		call("GET", path+suffix, "", viewer, "", "", 400)
	}
	call("GET", path+"?revision=2", "", viewer, "", "", 404)
	if _, err := b.db.Exec(`UPDATE console_sessions SET idle_expires_at=$1`, b.clock.Now()); err != nil {
		t.Fatal(err)
	}
	data = call("GET", path, "", viewer, "", "", 401)
	if strings.Contains(string(data), record.DeviceID) || strings.Contains(string(data), record.SourceReference) {
		t.Fatal("expired read leaked inventory")
	}
}

// endpointInventoryEvidence signs a fixture-device sample at sequence that
// reports inventory from source, collected at collectedAt.
func endpointInventoryEvidence(t *testing.T, sequence uint64, source string, collectedAt time.Time, inventory contracts.InventoryV2) contracts.EvidenceEnvelopeV1 {
	t.Helper()
	_, evidence := repositoryEnvelopes(t)
	payload, err := base64.StdEncoding.DecodeString(evidence.PayloadBase64)
	if err != nil {
		t.Fatal(err)
	}
	var telemetry contracts.TelemetryV2
	if err := json.Unmarshal(payload, &telemetry); err != nil {
		t.Fatal(err)
	}
	telemetry.Source, telemetry.CollectedAt, telemetry.Inventory = source, collectedAt, inventory
	encoded, err := json.Marshal(telemetry)
	if err != nil {
		t.Fatal(err)
	}
	setMeshTestPayload(&evidence, encoded)
	evidence.Sequence = sequence
	signRepositoryEvidence(t, &evidence)
	return evidence
}

func requireInventoryRevisionCount(t *testing.T, db *sql.DB, device string, want int) {
	t.Helper()
	var count int
	if err := db.QueryRow(`SELECT count(*) FROM inventory_revisions WHERE device_id=$1`, device).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != want {
		t.Fatalf("inventory revisions=%d want %d", count, want)
	}
}

func TestEndpointInventoryRevisionsFromEvidence(t *testing.T) {
	db, _ := openRepositoryTestDB(t)
	repo := fixtureRepository(t, db)
	enrolled := enrollRepositoryFixture(t, repo)
	ctx, device := context.Background(), enrolled.DeviceID
	collected := repo.now().Add(-time.Hour)
	accept := func(sequence uint64, source string, inventory contracts.InventoryV2) contracts.EvidenceEnvelopeV1 {
		t.Helper()
		evidence := endpointInventoryEvidence(t, sequence, source, collected, inventory)
		if _, err := repo.AcceptEvidence(ctx, evidence); err != nil {
			t.Fatalf("accept sequence %d: %v", sequence, err)
		}
		return evidence
	}
	empty := contracts.InventoryV2{Components: []contracts.ComponentV2{}}
	report := endpointTestReport(endpointTestCPU, endpointTestDisk)

	accept(2, "endpoint", empty)
	requireInventoryRevisionCount(t, db, device, 0)
	first := accept(3, "endpoint", report)
	enrollment, err := repo.Device(ctx, device)
	if err != nil {
		t.Fatal(err)
	}
	got, err := repo.Inventory(ctx, device, 0)
	want := contracts.InventoryRecordV1{SchemaVersion: contracts.InventoryRecordV1Version, DeploymentID: enrolled.DeploymentID,
		DeviceID: device, Revision: 1, ObservedAt: collected, RecordedAt: repo.now(), SourceReference: "evidence:3",
		EnrollmentSHA256: enrollment.RequestSHA256, ActorIssuer: contracts.EndpointInventoryActorIssuer, ActorSubject: device, Inventory: report}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("first report:\n got %+v\nwant %+v\nerr %v", got, want, err)
	}

	// An exact retry and a replayed sequence never write inventory.
	if _, err := repo.AcceptEvidence(ctx, first); err != nil {
		t.Fatalf("exact retry: %v", err)
	}
	changed := endpointTestReport(endpointTestCPU, endpointTestDisk, endpointTestBattery)
	requireRepositoryRejection(t, evidenceErr(repo.AcceptEvidence(ctx, endpointInventoryEvidence(t, 3, "endpoint", collected, changed))),
		contracts.EnvelopeRejectionReplay)
	// The same components in another order, an empty sample and fixture
	// telemetry change nothing.
	accept(4, "endpoint", endpointTestReport(endpointTestDisk, endpointTestCPU))
	accept(5, "endpoint", empty)
	accept(6, "fixture", changed)
	requireInventoryRevisionCount(t, db, device, 1)

	accept(7, "endpoint", changed)
	got, err = repo.Inventory(ctx, device, 0)
	if err != nil || got.Revision != 2 || got.SourceReference != "evidence:7" || got.ActorIssuer != contracts.EndpointInventoryActorIssuer ||
		!reflect.DeepEqual(got.Inventory, changed) {
		t.Fatalf("changed components: %+v %v", got, err)
	}

	// An inventory that cannot form a valid record still admits the sample.
	accept(8, "endpoint", endpointTestReport(endpointTestCPU, endpointTestCPU))
	requireRepositoryState(t, db, 8, 7)
	requireInventoryRevisionCount(t, db, device, 2)
}

func TestEndpointInventoryKeepsAdministratorRevision(t *testing.T) {
	db, _ := openRepositoryTestDB(t)
	repo := fixtureRepository(t, db)
	enrolled := enrollRepositoryFixture(t, repo)
	ctx, device, now := context.Background(), enrolled.DeviceID, repo.now()
	update := inventoryUpdate(device, now.Add(-2*time.Hour))
	update.Inventory.Components = []contracts.ComponentV2{}
	update.Inventory.Manufacturer, update.Inventory.AcquisitionYear = "admin maker", 2025
	admin, err := repo.UpdateInventory(ctx, update, "https://id.example.test", "admin:one")
	if err != nil {
		t.Fatal(err)
	}
	accept := func(sequence uint64, collected time.Time, inventory contracts.InventoryV2) {
		t.Helper()
		if _, err := repo.AcceptEvidence(ctx, endpointInventoryEvidence(t, sequence, "endpoint", collected, inventory)); err != nil {
			t.Fatalf("accept sequence %d: %v", sequence, err)
		}
	}
	report := endpointTestReport(endpointTestCPU, endpointTestDisk)
	// Collected before the administrator's observation: stale.
	accept(2, now.Add(-3*time.Hour), report)
	requireInventoryRevisionCount(t, db, device, 1)

	accept(3, now.Add(-time.Hour), report)
	filled := report
	filled.GroupID, filled.NetworkSegmentID, filled.AcquisitionYear = "group:it", "segment:office", 2025
	filled.Manufacturer = "admin maker"
	got, err := repo.Inventory(ctx, device, 0)
	if err != nil || got.Revision != 2 || got.ActorIssuer != contracts.EndpointInventoryActorIssuer || got.ActorSubject != device ||
		!reflect.DeepEqual(got.Inventory, filled) {
		t.Fatalf("merged revision: %+v %v", got, err)
	}
	// The administrator's maker survives the next reports too.
	accept(4, now.Add(-time.Hour), report)
	requireInventoryRevisionCount(t, db, device, 2)
	other := endpointTestReport(endpointTestCPU, endpointTestDisk, endpointTestBattery)
	other.Manufacturer = "other maker"
	accept(5, now.Add(-30*time.Minute), other)
	filled.Components = slices.Clone(other.Components)
	if got, err := repo.Inventory(ctx, device, 0); err != nil || got.Revision != 3 || !reflect.DeepEqual(got.Inventory, filled) {
		t.Fatalf("filled components did not follow the endpoint: %+v %v", got, err)
	}
	if got, err := repo.Inventory(ctx, device, 1); err != nil || !reflect.DeepEqual(got, admin) {
		t.Fatalf("administrator revision changed: %+v %v", got, err)
	}
	// An administrator who read revision 1 must reload.
	update.ExpectedRevision = 1
	if _, err := repo.UpdateInventory(ctx, update, "https://id.example.test", "admin:one"); !errors.Is(err, ErrInventoryConflict) {
		t.Fatalf("stale administrator update: %v", err)
	}
}

func TestEndpointInventoryStorageFailureRejectsEvidence(t *testing.T) {
	db, _ := openRepositoryTestDB(t)
	repo := fixtureRepository(t, db)
	enrolled := enrollRepositoryFixture(t, repo)
	evidence := endpointInventoryEvidence(t, 2, "endpoint", repo.now().Add(-time.Hour), endpointTestReport(endpointTestCPU))
	if _, err := db.Exec(`CREATE FUNCTION reject_inventory_insert() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected inventory failure'; END $$;
		CREATE TRIGGER reject_inventory_insert BEFORE INSERT ON inventory_revisions FOR EACH ROW EXECUTE FUNCTION reject_inventory_insert()`); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.AcceptEvidence(context.Background(), evidence); !errors.Is(err, ErrRepositoryUnavailable) {
		t.Fatalf("inventory storage failure accepted: %v", err)
	}
	requireRepositoryState(t, db, contracts.EnrollmentSequenceV1, 0)
	if _, err := db.Exec(`DROP TRIGGER reject_inventory_insert ON inventory_revisions`); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.AcceptEvidence(context.Background(), evidence); err != nil {
		t.Fatalf("retry after rollback: %v", err)
	}
	requireRepositoryState(t, db, 2, 1)
	requireInventoryRevisionCount(t, db, enrolled.DeviceID, 1)
}
func TestInventoryPersistsAndValidatesComponentPartNumber(t *testing.T) {
	db, _ := openRepositoryTestDB(t)
	repo := fixtureRepository(t, db)
	enrolled := enrollRepositoryFixture(t, repo)

	update := contracts.InventoryUpdateV1{
		SchemaVersion:   contracts.InventoryUpdateV1Version,
		DeviceID:        enrolled.DeviceID,
		ObservedAt:      repo.now(),
		SourceReference: "observation:mpn-test",
		Inventory: contracts.InventoryV2{
			Components: []contracts.ComponentV2{
				{ID: "memory:dimm-0", Type: "memory", Manufacturer: "crucial", Model: "ddr4 16384 mib 3200 mts", PartNumber: "CT16G4SFRA32A.M8FR"},
				{ID: "storage:disk-0", Type: "storage", Manufacturer: "samsung", PartNumber: "MZVL2512HCJQ-00B00"},
			},
		},
	}
	stored, err := repo.UpdateInventory(context.Background(), update, "https://id.example.test", "admin:mpn")
	if err != nil {
		t.Fatalf("UpdateInventory with part_number: %v", err)
	}
	got, err := repo.Inventory(context.Background(), enrolled.DeviceID, 0)
	if err != nil {
		t.Fatalf("Inventory read: %v", err)
	}
	if !reflect.DeepEqual(got, stored) || len(got.Inventory.Components) != 2 ||
		got.Inventory.Components[0].PartNumber != "CT16G4SFRA32A.M8FR" ||
		got.Inventory.Components[1].PartNumber != "MZVL2512HCJQ-00B00" {
		t.Fatalf("persisted inventory lost part_number: %+v", got)
	}

	// Invalid part_number (dotted MAC bypass) must be rejected before commit.
	invalid := update
	invalid.ExpectedRevision = 1
	invalid.Inventory.Components = []contracts.ComponentV2{{ID: "memory:dimm-0", Type: "memory", PartNumber: "AB.CD.EF.01.23.45"}}
	if _, err := repo.UpdateInventory(context.Background(), invalid, "https://id.example.test", "admin:mpn"); !errors.Is(err, ErrInventoryInvalid) {
		t.Fatalf("invalid part_number err = %v, want ErrInventoryInvalid", err)
	}
}

func TestLatestInventoriesBatchesLatestRevisionPerDevice(t *testing.T) {
	b := newEnrollmentTestBed(t)
	ctx := context.Background()
	for _, id := range []string{"device:batch-a", "device:batch-b", "device:batch-c", "device:batch-d"} {
		enrollTestDevice(t, b, id)
	}
	writeInv := func(id string, expected uint64, maker, model string) contracts.InventoryRecordV1 {
		t.Helper()
		rec, err := b.repo.UpdateInventory(ctx, contracts.InventoryUpdateV1{
			SchemaVersion:    contracts.InventoryUpdateV1Version,
			DeviceID:         id,
			ExpectedRevision: expected,
			ObservedAt:       b.clock.Now(),
			SourceReference:  "observation:batch",
			Inventory: contracts.InventoryV2{
				Manufacturer: maker,
				Model:        model,
				Components:   []contracts.ComponentV2{{ID: "component:cpu-0", Type: "cpu", Model: "test-cpu"}},
			},
		}, "https://id.example.test", "admin:batch")
		if err != nil {
			t.Fatalf("UpdateInventory(%s, rev %d): %v", id, expected+1, err)
		}
		return rec
	}

	writeInv("device:batch-a", 0, "acer", "nitro v 15 anv15-51")
	wantA := writeInv("device:batch-a", 1, "dell", "latitude 5450")
	wantB := writeInv("device:batch-b", 0, "hp", "elitebook 840 g8")
	// device:batch-c intentionally has no inventory revision.
	writeInv("device:batch-d", 0, "lenovo", "thinkpad t14 gen 5")

	got, err := b.repo.LatestInventories(ctx, []string{"device:batch-a", "device:batch-b", "device:batch-c"})
	if err != nil {
		t.Fatalf("LatestInventories: %v", err)
	}
	if len(got) != 2 || !reflect.DeepEqual(got["device:batch-a"], wantA) || !reflect.DeepEqual(got["device:batch-b"], wantB) {
		t.Fatalf("LatestInventories = %+v, want a=%+v b=%+v", got, wantA, wantB)
	}
	if _, ok := got["device:batch-c"]; ok {
		t.Fatalf("device without inventory returned: %+v", got["device:batch-c"])
	}
	if _, ok := got["device:batch-d"]; ok {
		t.Fatalf("unrequested device returned: %+v", got["device:batch-d"])
	}

	empty, err := b.repo.LatestInventories(ctx, nil)
	if err != nil || len(empty) != 0 {
		t.Fatalf("empty LatestInventories = %+v %v", empty, err)
	}
	if _, err := b.repo.LatestInventories(ctx, []string{"bad id"}); !errors.Is(err, ErrInventoryInvalid) {
		t.Fatalf("invalid device ID err = %v, want ErrInventoryInvalid", err)
	}
	// A stored record that no longer validates is named on its own; the
	// readable record in the same batch is still returned.
	if _, err := b.repo.db.ExecContext(ctx, `UPDATE inventory_revisions SET inventory = jsonb_set(inventory, '{manufacturer}', '"HP"')
		WHERE deployment_id=$1 AND device_id='device:batch-b'`, b.repo.deploymentID); err != nil {
		t.Fatalf("corrupt stored inventory: %v", err)
	}
	got, err = b.repo.LatestInventories(ctx, []string{"device:batch-a", "device:batch-b"})
	var unreadable webconsole.InventoryLookupErrors
	if !errors.As(err, &unreadable) || len(unreadable) != 1 || unreadable["device:batch-b"] == nil {
		t.Fatalf("corrupt record err = %v, want InventoryLookupErrors for device:batch-b", err)
	}
	if len(got) != 1 || !reflect.DeepEqual(got["device:batch-a"], wantA) {
		t.Fatalf("readable record dropped beside a corrupt one: %+v", got)
	}
}
