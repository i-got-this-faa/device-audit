package lifecycle

import (
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/peripherals"
)

func TestRecommendPeripheralsNeverAssumesHealthy(t *testing.T) {
	none := RecommendPeripherals("endpoint:a", nil, nil)
	if err := none.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, p := range none.Peripherals {
		if p.Status != contracts.PeripheralStatusUnknown || p.Basis != contracts.PeripheralBasisNoReport {
			t.Fatalf("unreported peripheral %+v", p)
		}
	}

	at := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	report := &PeripheralReport{ReceivedAt: at, Answer: peripherals.Submission{SurveyID: "s2", Monitor: peripherals.NotWorking,
		MonitorObserved: peripherals.ObservedLonger, Keyboard: peripherals.Intermittent, Mouse: peripherals.NotSure}}
	got := RecommendPeripherals("endpoint:a", report, []PeripheralReview{
		{SurveyID: "s2", Peripheral: "monitor", Decision: contracts.PeripheralDecisionReplace, ReviewedAt: at.Add(time.Hour)},
		// A review of an earlier response does not apply to the new report.
		{SurveyID: "s1", Peripheral: "keyboard", Decision: contracts.PeripheralDecisionRepair, ReviewedAt: at},
	})
	if err := got.Validate(); err != nil {
		t.Fatal(err)
	}
	want := []string{contracts.PeripheralStatusReplace, contracts.PeripheralStatusReviewRequired, contracts.PeripheralStatusUnknown}
	for i, p := range got.Peripherals {
		if p.Status != want[i] {
			t.Fatalf("%s status=%s want %s", p.Peripheral, p.Status, want[i])
		}
	}
	if got.Peripherals[0].Observed != "longer" || got.Peripherals[0].Basis != contracts.PeripheralBasisReview || got.Peripherals[2].Basis != contracts.PeripheralBasisSelfReport {
		t.Fatalf("evidence basis lost: %+v", got.Peripherals)
	}

	working := RecommendPeripherals("endpoint:a", &PeripheralReport{ReceivedAt: at, Answer: peripherals.Submission{SurveyID: "s3",
		Monitor: peripherals.Working, Keyboard: peripherals.NotPresent, Mouse: peripherals.Working}}, nil)
	if working.Peripherals[0].Status != contracts.PeripheralStatusReportedWorking || working.Peripherals[1].Status != contracts.PeripheralStatusReportedAbsent {
		t.Fatalf("self-reports %+v", working.Peripherals)
	}
}
