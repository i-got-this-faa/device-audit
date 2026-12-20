package controller

import (
	"context"
	"testing"

	webconsole "github.com/i-got-this-faa/device-audit/apps/web-console"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// SavedLifecycleCosts reads the requested devices' saved costs in one query,
// only from this deployment, and leaves devices without inputs out.
func TestSavedLifecycleCostsReadsRequestedDevices(t *testing.T) {
	b := newEnrollmentTestBed(t)
	ctx := context.Background()
	for _, id := range []string{"lab:a", "lab:b", "lab:c"} {
		enrollTestDevice(t, b, id)
	}
	adapter := b.repo.ConsoleLifecycle(nil, nil)
	actor := contracts.ModelActorV1{Issuer: "https://id.example.test", Subject: "admin:costs"}
	replacement, upgrade, other := 52000.0, 1800.5, 9.0
	for id, in := range map[string]contracts.CostAgeInputsV2{
		"lab:a": {Currency: "INR", ReplacementCostMajor: &replacement, UpgradeCostMajor: &upgrade},
		"lab:c": {Currency: "USD", RepairCostMajor: &other},
	} {
		if _, err := adapter.SaveDeviceLifecycleInputs(ctx, id, actor, webconsole.LifecycleInputUpdate{Inputs: in, LongevityWindowDays: 30}, b.clock.Now()); err != nil {
			t.Fatal(err)
		}
	}
	// The plan reader must be reachable from the console lifecycle the
	// controller hands to the auth service.
	reader, ok := adapter.(interface {
		SavedLifecycleCosts(context.Context, []string) (map[string]contracts.CostAgeInputsV2, error)
	})
	if !ok {
		t.Fatal("console lifecycle does not read saved costs")
	}
	got, err := reader.SavedLifecycleCosts(ctx, []string{"lab:a", "lab:b"})
	if err != nil {
		t.Fatal(err)
	}
	a, found := got["lab:a"]
	if len(got) != 1 || !found || a.Currency != "INR" || a.ReplacementCostMajor == nil || *a.ReplacementCostMajor != replacement ||
		a.UpgradeCostMajor == nil || *a.UpgradeCostMajor != upgrade || a.RepairCostMajor != nil {
		t.Fatalf("saved costs = %+v", got)
	}

	elsewhere := &PostgresRepository{db: b.repo.db, deploymentID: "deployment:other"}
	if got, err := (&LifecycleConsoleAdapter{repo: elsewhere}).SavedLifecycleCosts(ctx, []string{"lab:a", "lab:c"}); err != nil || len(got) != 0 {
		t.Fatalf("another deployment read %+v %v", got, err)
	}
	if _, err := reader.SavedLifecycleCosts(ctx, []string{"bad id"}); err == nil {
		t.Fatal("an invalid device ID was read")
	}
}
