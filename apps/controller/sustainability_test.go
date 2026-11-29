package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

func TestLoadSustainabilityFactorsRefusesBadFiles(t *testing.T) {
	good := "../../packages/contracts/fixtures/sustainability/factors-synthetic.json"
	factors, err := loadSustainabilityFactors(good)
	if err != nil || factors.Set.FactorSetVersion != "synthetic-test.v1" || len(factors.SHA256) != 64 {
		t.Fatalf("fixture: %+v %v", factors, err)
	}
	if _, err := loadSustainabilityFactors(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("missing file accepted")
	}
	data, err := os.ReadFile(good)
	if err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(bad, []byte(strings.Replace(string(data), `"unit": "kg_per_unit"`, `"unit": "lb_per_unit"`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadSustainabilityFactors(bad); !errors.Is(err, contracts.SustainabilityRejectionInvalidFactorSet) {
		t.Fatalf("bad unit: %v", err)
	}
}
