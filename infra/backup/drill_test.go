package backup

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func completeInventory() Inventory {
	var inv Inventory
	for _, category := range drillCategories {
		for _, table := range category.tables {
			inv.Tables = append(inv.Tables, TableInventory{Name: table, Rows: 2, SHA256: strings.Repeat("ab", 32)})
		}
		for _, spec := range category.counters {
			inv.Counters = append(inv.Counters, Counter{Table: spec.table, Column: spec.column, Rows: 2, Max: "9", Sum: "12"})
		}
	}
	return inv
}

func TestDrillStateRequiresEveryCategory(t *testing.T) {
	for _, result := range drillState(completeInventory()) {
		if len(result.Missing) != 0 || result.Rows == 0 || result.BackupSHA256 == "" {
			t.Fatalf("complete inventory reported %+v", result)
		}
	}

	// Emptying any one required table, or zeroing a counter, names that category.
	for _, category := range drillCategories {
		for _, table := range category.tables {
			inv := completeInventory()
			for i := range inv.Tables {
				if inv.Tables[i].Name == table {
					inv.Tables[i].Rows = 0
				}
			}
			assertMissing(t, inv, category.name, table)
			inv = completeInventory()
			var kept []TableInventory
			for _, entry := range inv.Tables {
				if entry.Name != table {
					kept = append(kept, entry)
				}
			}
			inv.Tables = kept
			assertMissing(t, inv, category.name, table)
		}
		for _, spec := range category.counters {
			for _, max := range []string{"0", ""} {
				inv := completeInventory()
				for i := range inv.Counters {
					if inv.Counters[i].Table == spec.table && inv.Counters[i].Column == spec.column {
						inv.Counters[i].Max = max
					}
				}
				assertMissing(t, inv, category.name, spec.table+"."+spec.column)
			}
		}
	}

	// A digest change in any table changes its category digest and no other.
	before, after := drillState(completeInventory()), completeInventory()
	after.Tables[0].SHA256 = strings.Repeat("cd", 32)
	changed := drillState(after)
	for i := range before {
		if (before[i].BackupSHA256 != changed[i].BackupSHA256) != (i == 0) {
			t.Fatalf("category %s digest change = %v", before[i].Name, before[i].BackupSHA256 != changed[i].BackupSHA256)
		}
	}
}

func assertMissing(t *testing.T, inv Inventory, category, what string) {
	t.Helper()
	for _, result := range drillState(inv) {
		if result.Name != category {
			if len(result.Missing) != 0 {
				t.Fatalf("%s: unrelated category %s reported %v", what, result.Name, result.Missing)
			}
			continue
		}
		if len(result.Missing) != 1 || !strings.HasPrefix(result.Missing[0], what+" ") {
			t.Fatalf("%s: category %s missing = %v", what, category, result.Missing)
		}
		return
	}
	t.Fatalf("category %s not evaluated", category)
}

// The seeded deployment has identity, counters, a round and evidence, but no
// manifest, anchor or retirement. The drill must refuse it, name what is
// missing, and leave the clean host untouched.
func TestDrillFailsBeforeTouchingTheTargetWhenRequiredStateIsMissing(t *testing.T) {
	f := makeBackup(t)
	targetURL := scratchDatabase(t, f.sourceURL)
	options, target := f.restoreOptions(t, targetURL)
	drill := DrillOptions{BackupDir: options.BackupDir, PassphraseFile: options.PassphraseFile, DatabaseURL: targetURL,
		SecretsDir: options.SecretsDir, ConfigDir: options.ConfigDir, StateDir: options.StateDir, PGBinDir: options.PGBinDir}
	report, err := Drill(context.Background(), drill)
	if !errors.Is(err, ErrDrillFailed) || report == nil || report.Pass {
		t.Fatalf("drill of an incomplete deployment: pass=%v err=%v", report != nil && report.Pass, err)
	}
	for _, want := range []string{`"reports"`, `"receipts"`, `"denied_devices"`} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("failure does not name %s: %v", want, err)
		}
	}
	if report.Restore != nil || report.RestoreSeconds != 0 {
		t.Fatalf("the drill restored although state was missing: %+v", report)
	}
	assertNothingInstalled(t, target)
	if n := tableCount(t, openDB(t, targetURL)); n != 0 {
		t.Fatalf("the target database holds %d objects after a refused drill", n)
	}
}

func TestDrillFailsOnBackupOlderThanTheDataLossBound(t *testing.T) {
	f := makeBackup(t)
	targetURL := scratchDatabase(t, f.sourceURL)
	options, _ := f.restoreOptions(t, targetURL)
	manifest, err := Verify(context.Background(), VerifyOptions{BackupDir: f.backupDir, PassphraseFile: f.passphrase})
	if err != nil {
		t.Fatal(err)
	}
	created, err := time.Parse(time.RFC3339, manifest.CreatedAt)
	if err != nil {
		t.Fatal(err)
	}
	report, err := Drill(context.Background(), DrillOptions{BackupDir: options.BackupDir, PassphraseFile: options.PassphraseFile, DatabaseURL: targetURL,
		SecretsDir: options.SecretsDir, ConfigDir: options.ConfigDir, StateDir: options.StateDir, PGBinDir: options.PGBinDir,
		MaxBackupAge: 24 * time.Hour, Now: func() time.Time { return created.Add(48 * time.Hour) }})
	if !errors.Is(err, ErrDrillFailed) || !strings.Contains(err.Error(), "data-loss bound") || report.BackupAgeSeconds != (48*time.Hour).Seconds() {
		t.Fatalf("old backup: %v %+v", err, report)
	}
	// A backup dated after the drill is a clock error, not a fresh backup.
	report, err = Drill(context.Background(), DrillOptions{BackupDir: options.BackupDir, PassphraseFile: options.PassphraseFile, DatabaseURL: targetURL,
		SecretsDir: options.SecretsDir, ConfigDir: options.ConfigDir, StateDir: options.StateDir, PGBinDir: options.PGBinDir,
		Now: func() time.Time { return created.Add(-time.Hour) }})
	if !errors.Is(err, ErrDrillFailed) || !strings.Contains(err.Error(), "check both clocks") {
		t.Fatalf("future backup: %v", err)
	}
}
