package controller

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	c "github.com/i-got-this-faa/device-audit/packages/contracts"
)

// An installer's group becomes the device's group at admission, recorded as a
// revision by the installer after the device's own hardware report.
func TestInstallerGroupJoinsAtAdmission(t *testing.T) {
	b := newEnrollmentTestBed(t)
	ctx := context.Background()
	b.saveSettings(t, "https://audit.example.org")
	status, data := b.do(t, http.MethodPost, "/admin/enrollment-installers", c.EnrollmentInstallerRequestV1{SchemaVersion: c.EnrollmentInstallerRequestV1Version,
		Label: "CRIE lab 1", DevicePrefix: "crie", MaxUses: 2, LifetimeHours: 24, GroupID: "crie.lab-1"}, b.adminHeaders())
	var issued c.EnrollmentInstallerIssuedV1
	if status != http.StatusCreated || json.Unmarshal(data, &issued) != nil || issued.Installer.GroupID != "crie.lab-1" {
		t.Fatalf("create status=%d body=%s", status, data)
	}
	status, data = b.do(t, http.MethodGet, "/admin/enrollment-installers", nil, b.adminHeaders())
	var list c.EnrollmentInstallerListV1
	if status != http.StatusOK || json.Unmarshal(data, &list) != nil || len(list.Installers) != 1 || list.Installers[0].GroupID != "crie.lab-1" {
		t.Fatalf("list status=%d body=%s", status, data)
	}

	admit := func(hardware *c.HardwareProfileV1) string {
		keys := newEnrollmentKeys(t)
		status, token := b.redeem(t, issued.Config, keys)
		if status != http.StatusCreated {
			t.Fatalf("redeem status=%d", status)
		}
		request := admissionForChallenge(t, b.clock, b.challenge(t, token, keys), keys)
		if hardware != nil {
			request.Hardware = hardware
			signAdmission(t, &request, keys.signing)
		}
		b.submit(t, token, request, http.StatusCreated)
		return token.DeviceID
	}
	withHardware := admit(&c.HardwareProfileV1{Manufacturer: "dell", Model: "optiplex 7010", ManufactureYear: 2022, HardwareClass: "desktop"})
	first, err := b.repo.Inventory(ctx, withHardware, 1)
	if err != nil || first.ActorIssuer != c.EndpointInventoryActorIssuer || first.Inventory.GroupID != "" {
		t.Fatalf("revision 1 = %+v, %v; want the device's report without a group", first, err)
	}
	moved, err := b.repo.Inventory(ctx, withHardware, 0)
	if err != nil || moved.Revision != 2 || moved.Inventory.GroupID != "crie.lab-1" || moved.Inventory.Model != "optiplex 7010" ||
		moved.SourceReference != c.GroupAssignmentInstallerSource || moved.ActorIssuer != c.InstallerTokenIssuerV1 || moved.ActorSubject != issued.Installer.ID {
		t.Fatalf("revision 2 = %+v, %v; want the installer's group move", moved, err)
	}
	bare := admit(nil)
	only, err := b.repo.Inventory(ctx, bare, 0)
	if err != nil || only.Revision != 1 || only.Inventory.GroupID != "crie.lab-1" || len(only.Inventory.Components) != 0 {
		t.Fatalf("no-hardware admission = %+v, %v", only, err)
	}
}

func TestAssignDeviceGroup(t *testing.T) {
	b := newEnrollmentTestBed(t)
	ctx := context.Background()
	const reporting, silent = "device:lab-a", "device:lab-b"
	keys := enrollTestDevice(t, b, reporting)
	silentKeys := enrollTestDevice(t, b, silent)
	disk := c.ComponentV2{ID: "storage:disk-0", Type: "storage", Manufacturer: "kingston", PartNumber: "SA400S37/240G"}
	acceptTelemetrySampleWithCondition(t, b, reporting, keys, 2, b.clock.Now(), nil, nil, disk)
	b.clock.Advance(time.Second)

	assign := func(group string, devices ...string) (int, c.DeviceGroupAssignmentResultV1) {
		t.Helper()
		status, data := b.do(t, http.MethodPost, "/console/api/device-groups",
			c.DeviceGroupAssignmentV1{SchemaVersion: c.DeviceGroupAssignmentV1Version, GroupID: group, DeviceIDs: devices}, b.adminHeaders())
		var result c.DeviceGroupAssignmentResultV1
		if status == http.StatusOK && json.Unmarshal(data, &result) != nil {
			t.Fatalf("result %s", data)
		}
		return status, result
	}
	silentCollected := b.clock.Now()
	b.clock.Advance(time.Second)
	if status, result := assign("crie.lab-1", silent, reporting); status != http.StatusOK || result.Changed != 2 || result.Unchanged != 0 {
		t.Fatalf("assign status=%d result=%+v", status, result)
	}
	r, err := b.repo.Inventory(ctx, reporting, 0)
	if err != nil || r.Revision != 2 || r.Inventory.GroupID != "crie.lab-1" || r.Inventory.Components[0] != disk ||
		r.SourceReference != c.GroupAssignmentConsoleSource || r.ActorIssuer == c.EndpointInventoryActorIssuer {
		t.Fatalf("moved = %+v, %v", r, err)
	}
	if r, err := b.repo.Inventory(ctx, silent, 0); err != nil || r.Revision != 1 || r.Inventory.GroupID != "crie.lab-1" {
		t.Fatalf("device without inventory = %+v, %v", r, err)
	}
	// That first revision observes no hardware, so the device's first report,
	// collected before the move but received after it, still fills inventory.
	b.clock.Advance(time.Second)
	acceptTelemetryInventory(t, b, silent, silentKeys, 2, silentCollected, nil, nil,
		c.InventoryV2{Manufacturer: "acer", Model: "veriton m", ManufactureYear: 2023, HardwareClass: "desktop", Components: []c.ComponentV2{}})
	if r, err := b.repo.Inventory(ctx, silent, 0); err != nil || r.Revision != 2 || r.Inventory.Model != "veriton m" || r.Inventory.GroupID != "crie.lab-1" {
		t.Fatalf("first report collected before the move = %+v, %v", r, err)
	}
	if status, result := assign("crie.lab-1", reporting, silent); status != http.StatusOK || result.Changed != 0 || result.Unchanged != 2 {
		t.Fatalf("repeat status=%d result=%+v", status, result)
	}

	// A group move is not a hardware correction: a replaced disk still updates
	// the components, and the group stays.
	b.clock.Advance(time.Second)
	disk.PartNumber = "MZ-V8V1T0"
	acceptTelemetrySampleWithCondition(t, b, reporting, keys, 3, b.clock.Now(), nil, nil, disk)
	r, err = b.repo.Inventory(ctx, reporting, 0)
	if err != nil || r.Revision != 3 || r.ActorIssuer != c.EndpointInventoryActorIssuer || r.Inventory.Components[0] != disk || r.Inventory.GroupID != "crie.lab-1" {
		t.Fatalf("after replacement = %+v, %v", r, err)
	}

	// A hardware report after a group move replaces the hardware too: the move
	// copied the endpoint's values and is not an administrator correction.
	b.clock.Advance(time.Second)
	acceptTelemetryInventory(t, b, reporting, keys, 4, b.clock.Now(), nil, nil,
		c.InventoryV2{Manufacturer: "dell", Model: "optiplex 7010", ManufactureYear: 2022, HardwareClass: "desktop", Components: []c.ComponentV2{disk}})
	b.clock.Advance(time.Second)
	if status, _ := assign("crie.lab-2", reporting); status != http.StatusOK {
		t.Fatal("second move failed")
	}
	b.clock.Advance(time.Second)
	acceptTelemetryInventory(t, b, reporting, keys, 5, b.clock.Now(), nil, nil,
		c.InventoryV2{Manufacturer: "dell", Model: "optiplex 7020", ManufactureYear: 2024, HardwareClass: "desktop", Components: []c.ComponentV2{disk}})
	r, err = b.repo.Inventory(ctx, reporting, 0)
	if err != nil || r.Inventory.Model != "optiplex 7020" || r.Inventory.ManufactureYear != 2024 || r.Inventory.GroupID != "crie.lab-2" {
		t.Fatalf("hardware after move = %+v, %v", r.Inventory, err)
	}

	// A move observes no hardware: a report collected before the move but
	// received after it still updates the hardware, and the group stays.
	collected := b.clock.Now()
	b.clock.Advance(time.Second)
	if status, result := assign("crie.lab-4", reporting); status != http.StatusOK {
		t.Fatalf("third move failed: %d %+v", status, result)
	}
	b.clock.Advance(time.Second)
	acceptTelemetryInventory(t, b, reporting, keys, 6, collected, nil, nil,
		c.InventoryV2{Manufacturer: "dell", Model: "optiplex 7030", ManufactureYear: 2024, HardwareClass: "desktop", Components: []c.ComponentV2{disk}})
	r, err = b.repo.Inventory(ctx, reporting, 0)
	if err != nil || r.Inventory.Model != "optiplex 7030" || r.Inventory.GroupID != "crie.lab-4" {
		t.Fatalf("report collected before the move = %+v, %v", r.Inventory, err)
	}
	head := r.Revision

	// The group-move source namespace is the controller's alone.
	update := inventoryUpdate(reporting, b.clock.Now())
	update.ExpectedRevision, update.SourceReference = head, c.GroupAssignmentConsoleSource
	if _, err := b.repo.UpdateInventory(ctx, update, "test:issuer", "test:actor"); !errors.Is(err, ErrInventoryInvalid) {
		t.Fatalf("an administrator update used the group-move source: %v", err)
	}

	// One revoked or unknown device refuses the whole request.
	if _, _, err := b.repo.RevokeDevice(ctx, revocationRequest(silent, "reason:retired"), "https://id.example.test", "admin:groups"); err != nil {
		t.Fatal(err)
	}
	if status, _ := assign("crie.lab-3", reporting, silent); status != http.StatusConflict {
		t.Fatalf("revoked status=%d", status)
	}
	if status, _ := assign("crie.lab-3", reporting, "device:missing"); status != http.StatusNotFound {
		t.Fatalf("unknown status=%d", status)
	}
	if r, _ := b.repo.Inventory(ctx, reporting, 0); r.Revision != head || r.Inventory.GroupID != "crie.lab-4" {
		t.Fatalf("refused request changed %+v", r)
	}
	for _, bad := range []c.DeviceGroupAssignmentV1{
		{SchemaVersion: c.DeviceGroupAssignmentV1Version, GroupID: "lab one", DeviceIDs: []string{reporting}},
		{SchemaVersion: c.DeviceGroupAssignmentV1Version, GroupID: "lab", DeviceIDs: []string{reporting, reporting}},
		{SchemaVersion: c.DeviceGroupAssignmentV1Version, GroupID: "lab"},
	} {
		if status, _ := b.do(t, http.MethodPost, "/console/api/device-groups", bad, b.adminHeaders()); status != http.StatusBadRequest {
			t.Errorf("%+v status=%d", bad, status)
		}
	}
	// Only an explicit "" clears membership; an omitted or null group is refused.
	for _, bad := range []map[string]any{
		{"schema_version": c.DeviceGroupAssignmentV1Version, "device_ids": []string{reporting}},
		{"schema_version": c.DeviceGroupAssignmentV1Version, "group_id": nil, "device_ids": []string{reporting}},
	} {
		if status, _ := b.do(t, http.MethodPost, "/console/api/device-groups", bad, b.adminHeaders()); status != http.StatusBadRequest {
			t.Errorf("%v status=%d", bad, status)
		}
	}
	if status, _ := assign("", reporting); status != http.StatusOK {
		t.Fatal("clearing the group failed")
	}
	if r, _ := b.repo.Inventory(ctx, reporting, 0); r.Inventory.GroupID != "" || r.Revision != head+1 {
		t.Fatalf("cleared = %+v", r)
	}
}
