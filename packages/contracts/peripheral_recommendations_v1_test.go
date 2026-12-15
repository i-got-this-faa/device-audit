package contracts

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestPeripheralReviewV1Validate(t *testing.T) {
	ok := PeripheralReviewV1{SchemaVersion: PeripheralReviewV1Version, DeviceID: "endpoint:a", SurveyID: strings.Repeat("a", 32), Peripheral: "mouse", Decision: PeripheralDecisionRepair}
	if ok.Validate() != nil {
		t.Fatal("valid review refused")
	}
	for _, bad := range []func(*PeripheralReviewV1){
		func(r *PeripheralReviewV1) { r.SchemaVersion = "v0" },
		func(r *PeripheralReviewV1) { r.Peripheral = "webcam" },
		func(r *PeripheralReviewV1) { r.Decision = "ignore" },
		func(r *PeripheralReviewV1) { r.SurveyID = "short" },
		func(r *PeripheralReviewV1) { r.DeviceID = "" },
	} {
		r := ok
		bad(&r)
		if r.Validate() == nil {
			t.Fatalf("accepted %+v", r)
		}
	}
}

func TestPeripheralRecommendationsV1Invariants(t *testing.T) {
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	unknown := func(name string) PeripheralRecommendationV1 {
		return PeripheralRecommendationV1{Peripheral: name, Status: PeripheralStatusUnknown, Basis: PeripheralBasisNoReport}
	}
	ok := PeripheralRecommendationsV1{SchemaVersion: PeripheralRecommendationsV1Version, DeviceID: "endpoint:a",
		Peripherals: []PeripheralRecommendationV1{unknown("monitor"), unknown("keyboard"), unknown("mouse")}}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(ok.Peripherals[0])
	// Missing times are explicit nulls, not zero instants.
	if !strings.Contains(string(data), `"reported_at":null`) {
		t.Fatalf("encoded %s", data)
	}
	for _, bad := range []func(*PeripheralRecommendationsV1){
		func(p *PeripheralRecommendationsV1) { p.Peripherals = p.Peripherals[:2] },
		func(p *PeripheralRecommendationsV1) {
			p.Peripherals[0], p.Peripherals[1] = p.Peripherals[1], p.Peripherals[0]
		},
		func(p *PeripheralRecommendationsV1) { p.Peripherals[0].Status = PeripheralStatusReportedWorking }, // healthy without report
		func(p *PeripheralRecommendationsV1) {
			p.Peripherals[0].Status, p.Peripherals[0].ReportedAt = "replace", &at
		}, // no review
		func(p *PeripheralRecommendationsV1) { p.Peripherals[0].Status = "healthy" },
	} {
		p := ok
		p.Peripherals = append([]PeripheralRecommendationV1(nil), ok.Peripherals...)
		bad(&p)
		if p.Validate() == nil {
			t.Fatalf("accepted %+v", p.Peripherals)
		}
	}
}
