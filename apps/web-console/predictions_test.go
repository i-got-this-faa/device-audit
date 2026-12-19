package webconsole

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/health"
)

type fakePredictions struct {
	fakeReader
	history       contracts.PredictionHistoryV1
	historyErr    error
	latest        contracts.LatestPredictionV1
	latestErr     error
	from, to      time.Time
	after         string
	latestQueried bool
}

func (f *fakePredictions) PredictionHistory(_ context.Context, _ string, from, to time.Time, after string, _ int) (contracts.PredictionHistoryV1, error) {
	f.from, f.to, f.after = from, to, after
	return f.history, f.historyErr
}

func (f *fakePredictions) LatestPrediction(context.Context, string) (contracts.LatestPredictionV1, error) {
	f.latestQueried = true
	return f.latest, f.latestErr
}

func renderPredictions(t *testing.T, view *PredictionView, status int) string {
	t.Helper()
	w := httptest.NewRecorder()
	if err := WritePage(w, status, Page{Title: "Device predictions", Section: "devices", Subject: "viewer", Predictions: view}); err != nil {
		t.Fatal(err)
	}
	return w.Body.String()
}

func knownRecord(id uint64, asOf time.Time, probability float64) contracts.PredictionHistoryRecordV1 {
	horizon := uint32(72)
	expires := asOf.Add(time.Hour)
	sample := asOf.Add(-time.Minute)
	health := contracts.HealthV2{Status: "degraded", Probability: &probability, ProbabilityUnit: "probability", HorizonHours: &horizon}
	return contracts.PredictionHistoryRecordV1{ID: id, AsOf: asOf, RecordedAt: asOf.Add(time.Second), ExpiresAt: &expires,
		RulesVersion: "rules.v1", RuleReason: "smart_reallocated_sectors", ModelStatus: "ready",
		ModelProvenance: &contracts.PredictionModelProvenanceV1{Version: "ml06.v2", SHA256: strings.Repeat("aa", 32),
			PolicyVersion: "ml05.v1", PolicySHA256: strings.Repeat("bb", 32), EvaluationSHA256: strings.Repeat("cc", 32)},
		Evidence: &contracts.PredictionEvidenceRefV1{Sequence: 9, CollectedAt: sample, ReceivedAt: sample.Add(time.Second),
			PayloadSHA256: strings.Repeat("dd", 32), RequestSHA256: strings.Repeat("ee", 32), Source: "endpoint", TelemetrySchemaVersion: contracts.TelemetryV2Version},
		Features: contracts.PredictionFeatureRefV1{FeatureVersion: "ct03.v1", WindowStart: utc(sample.Add(-time.Hour)), WindowEnd: utc(sample),
			Status: contracts.FeatureStatusComplete, FeatureCount: 12, SamplesRead: 60, LastSequence: 9},
		FaultBaseline: contracts.PredictionFaultBaselineRefV1{Current: contracts.PredictionFaultWindowRefV1{Days: 7, SampledDays: 7, Sufficient: true},
			Baseline: contracts.PredictionFaultWindowRefV1{Days: 21, SampledDays: 20, Sufficient: true}, RecurrentTypes: 2, CurrentReports: 5},
		Health: health,
		Prediction: &contracts.PredictionV2{DeviceID: "device:a", GeneratedAt: asOf, ExpiresAt: expires, Health: health,
			Forecasts: []contracts.FaultForecastV2{{Category: "storage", Probability: probability, ProbabilityUnit: "probability", HorizonHours: horizon}}}}
}

func unknownRecord(id uint64, asOf time.Time, reason string) contracts.PredictionHistoryRecordV1 {
	return contracts.PredictionHistoryRecordV1{ID: id, AsOf: asOf, RecordedAt: asOf, RulesVersion: "rules.v1", RuleReason: "no_telemetry_evidence",
		ModelStatus: "unavailable", Features: contracts.PredictionFeatureRefV1{FeatureVersion: "ct03.v1", Status: "missing"},
		Health: contracts.HealthV2{Status: "unknown", ProbabilityUnit: "probability", UnknownReason: reason}}
}

func TestDevicePredictionsShowModelHorizonExplanationEvidence(t *testing.T) {
	asOf := evaluatedAt.Add(-30 * time.Minute)
	record := knownRecord(4, asOf, 0.125)
	next := "cursor"
	reader := &fakePredictions{history: contracts.PredictionHistoryV1{Records: []contracts.PredictionHistoryRecordV1{record}, NextAfter: &next},
		latest: contracts.LatestPredictionV1{EvaluatedAt: evaluatedAt, CurrentHealth: record.Health, Record: record}}
	view, status, err := DevicePredictions(context.Background(), reader, nil, "device:a", evaluatedAt)
	if err != nil || status != http.StatusOK || view.State != "ready" {
		t.Fatalf("predictions: %d %v %+v", status, err, view)
	}
	if !reader.to.Equal(evaluatedAt) || reader.to.Sub(reader.from) != DefaultPredictionWindow || !reader.latestQueried {
		t.Fatalf("default window: %s..%s", reader.from, reader.to)
	}
	body := renderPredictions(t, view, status)
	for _, want := range []string{"12.5% failure probability", "72 hours", "ml06.v2", strings.Repeat("aa", 32), strings.Repeat("cc", 32),
		"smart_reallocated_sectors", "ct03.v1", "12 features from 60 samples", "2 recurrent", `"Forecasts":[{"Category":"storage"`,
		`"Sequence":9`, strings.Repeat("dd", 32), "/console/devices/device:a/history?from=", "Degraded", `"NextURL":`} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q in:\n%s", want, body)
		}
	}
	if strings.Contains(body, "Expired reference") || strings.Contains(body, "Stale prediction") {
		t.Fatal("current record marked stale")
	}
}

func TestDevicePredictionsNeverDrawNullRiskAsZero(t *testing.T) {
	asOf := evaluatedAt.Add(-time.Hour)
	unknown := unknownRecord(1, asOf, "insufficient_evidence")
	reader := &fakePredictions{history: contracts.PredictionHistoryV1{Records: []contracts.PredictionHistoryRecordV1{unknown}},
		latest: contracts.LatestPredictionV1{EvaluatedAt: evaluatedAt, CurrentHealth: unknown.Health, Record: unknown}}
	view, status, _ := DevicePredictions(context.Background(), reader, nil, "device:a", evaluatedAt)
	body := renderPredictions(t, view, status)
	if strings.Contains(body, "0% failure") || strings.Contains(body, ">0<") || !strings.Contains(body, `"Risk":"Unknown"`) ||
		!strings.Contains(body, "Not enough evidence") || !strings.Contains(body, `"RuleReason":"no_telemetry_evidence"`) {
		t.Fatalf("unknown risk rendered unsafely:\n%s", body)
	}
	// A genuine zero probability stays a measurement, distinct from unknown.
	zero := knownRecord(2, asOf, 0)
	reader = &fakePredictions{history: contracts.PredictionHistoryV1{Records: []contracts.PredictionHistoryRecordV1{zero}},
		latest: contracts.LatestPredictionV1{EvaluatedAt: evaluatedAt.Add(-50 * time.Minute), CurrentHealth: zero.Health, Record: zero}}
	view, status, _ = DevicePredictions(context.Background(), reader, nil, "device:a", evaluatedAt.Add(-50*time.Minute))
	if body = renderPredictions(t, view, status); !strings.Contains(body, `"Risk":"0% failure probability"`) {
		t.Fatalf("measured zero lost:\n%s", body)
	}
}

func TestDevicePredictionsMarkStaleAndExpiredWithoutCurrentRisk(t *testing.T) {
	asOf := evaluatedAt.Add(-3 * time.Hour)
	record := knownRecord(3, asOf, 0.4)
	stale := unknownRecord(5, asOf.Add(time.Hour), "stale_evidence")
	reader := &fakePredictions{history: contracts.PredictionHistoryV1{Records: []contracts.PredictionHistoryRecordV1{record, stale}},
		latest: contracts.LatestPredictionV1{EvaluatedAt: evaluatedAt, Stale: true, Record: record,
			CurrentHealth: contracts.HealthV2{Status: "unknown", ProbabilityUnit: "probability", UnknownReason: "stale_evidence"}}}
	view, status, _ := DevicePredictions(context.Background(), reader, nil, "device:a", evaluatedAt)
	if !view.Current.Expired || view.Current.RiskKnown || view.Current.Status != "unknown" || !view.Records[0].Expired || !view.Records[1].StaleEvidence {
		t.Fatalf("staleness: %+v %+v", view.Current, view.Records)
	}
	body := renderPredictions(t, view, status)
	for _, want := range []string{`"Expired":true`, `"RiskKnown":false`, `"StaleEvidence":true`, "too old"} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q", want)
		}
	}
	// Even a stale latest that still carries a risk must not show it as current.
	reader.latest.CurrentHealth = record.Health
	view, _, _ = DevicePredictions(context.Background(), reader, nil, "device:a", evaluatedAt)
	if view.Current.RiskKnown || view.Current.Risk != "Unknown" || view.Current.Status != "unknown" {
		t.Fatalf("stale latest kept current risk: %+v", view.Current)
	}
}

func TestDevicePredictionsFailClosed(t *testing.T) {
	asOf := evaluatedAt.Add(-time.Hour)
	record := knownRecord(3, asOf, 0.4)
	for _, test := range []struct {
		name               string
		historyErr, latest error
		status             int
		state              string
		logged             bool
	}{
		{"unknown device", ErrDeviceNotFound, nil, 404, "not-found", false},
		{"bad cursor", ErrDeviceQueryInvalid, nil, 400, "invalid", false},
		{"denied history evidence", ErrPredictionEvidenceDenied, nil, 502, "denied", true},
		{"denied latest evidence", nil, ErrPredictionEvidenceDenied, 502, "denied", true},
		{"store outage", errors.New("down"), nil, 503, "error", true},
		{"latest outage", nil, errors.New("down"), 503, "error", true},
	} {
		reader := &fakePredictions{historyErr: test.historyErr, latestErr: test.latest,
			history: contracts.PredictionHistoryV1{Records: []contracts.PredictionHistoryRecordV1{record}},
			latest:  contracts.LatestPredictionV1{EvaluatedAt: evaluatedAt, CurrentHealth: record.Health, Record: record}}
		view, status, err := DevicePredictions(context.Background(), reader, nil, "device:a", evaluatedAt)
		if status != test.status || view.State != test.state || (err != nil) != test.logged || view.Current != nil || view.Records != nil {
			t.Fatalf("%s: %d %s %v", test.name, status, view.State, err)
		}
		body := renderPredictions(t, view, status)
		if strings.Contains(body, "failure probability") || strings.Contains(body, "ml06.v2") {
			t.Fatalf("%s leaked risk:\n%s", test.name, body)
		}
		if test.state == "denied" && !strings.Contains(body, `"State":"denied"`) {
			t.Fatalf("%s: denied state not explained", test.name)
		}
	}
}

func TestDevicePredictionsWithoutAssessmentOrConfiguration(t *testing.T) {
	reader := &fakePredictions{latestErr: ErrDeviceNotFound}
	view, status, err := DevicePredictions(context.Background(), reader, nil, "device:a", evaluatedAt)
	if err != nil || status != 200 || view.State != "empty" || view.Current != nil {
		t.Fatalf("no assessment: %d %v %+v", status, err, view)
	}
	if body := renderPredictions(t, view, status); !strings.Contains(body, `"State":"empty"`) || !strings.Contains(body, `"Current":null`) {
		t.Fatalf("no assessment body:\n%s", body)
	}
	for _, reader := range []DeviceReader{nil, &fakeReader{}} {
		view, status, err = DevicePredictions(context.Background(), reader, nil, "device:a", evaluatedAt)
		if err != nil || status != 200 || view.State != "not-configured" {
			t.Fatalf("not configured: %d %v %s", status, err, view.State)
		}
	}
}

func TestDevicePredictionsQueryValidationAndPaging(t *testing.T) {
	from, to := evaluatedAt.Add(-2*time.Hour), evaluatedAt
	for _, query := range []url.Values{{"from": {from.Format(time.RFC3339)}}, {"after": {"x"}}, {"x": {"1"}},
		{"from": {"bad"}, "to": {to.Format(time.RFC3339)}}, {"from": {"a", "b"}, "to": {"c"}}} {
		view, status, _ := DevicePredictions(context.Background(), &fakePredictions{}, query, "device:a", evaluatedAt)
		if status != 400 || view.State != "invalid" {
			t.Fatalf("query %v: %d", query, status)
		}
	}
	reader := &fakePredictions{latestErr: ErrDeviceNotFound}
	query := url.Values{"from": {from.Format(time.RFC3339)}, "to": {to.Format(time.RFC3339)}, "after": {"cur"}}
	view, _, _ := DevicePredictions(context.Background(), reader, query, "device:a", evaluatedAt)
	if !reader.from.Equal(from) || !reader.to.Equal(to) || reader.after != "cur" || !view.Paged {
		t.Fatalf("paging: %s %s %q", reader.from, reader.to, reader.after)
	}
	if !IsDevicePredictionsPath("/console/devices/device:a/predictions") || IsDevicePredictionsPath("/console/devices/device:a/predictions/x") ||
		IsDevicePredictionsPath("/console/devices/bad id/predictions") {
		t.Fatal("predictions path allowlist")
	}
}

type fakePredictionsWithFaults struct {
	fakePredictions
	faultHistory health.FaultHistory
	faultErr     error
}

func (f *fakePredictionsWithFaults) DeviceFaultHistory(context.Context, string, time.Time) (health.FaultHistory, error) {
	if f.faultErr != nil {
		return health.FaultHistory{}, f.faultErr
	}
	return f.faultHistory, nil
}

func TestDevicePredictionsSurfacesClassifiedFaultRecurrenceAndLayeredCondition(t *testing.T) {
	record := knownRecord(9, evaluatedAt.Add(-5*time.Minute), 0.72)
	reader := &fakePredictionsWithFaults{
		fakePredictions: fakePredictions{
			history: contracts.PredictionHistoryV1{Records: []contracts.PredictionHistoryRecordV1{record}},
			latest:  contracts.LatestPredictionV1{EvaluatedAt: evaluatedAt, CurrentHealth: record.Health, Record: record},
		},
		faultHistory: health.FaultHistory{
			AsOf:     evaluatedAt,
			Current:  health.FaultWindow{Days: 7, SampledDays: 7, Sufficient: true},
			Baseline: health.FaultWindow{Days: 21, SampledDays: 21, Sufficient: true},
			Faults: []health.FaultComparison{
				{
					Type:            "storage:stornvme:129:l2",
					Recurrence:      health.FaultRecurrent,
					CountChange:     health.FaultCountIncreased,
					CurrentReports:  3,
					BaselineReports: 1,
					CurrentDays:     2,
					BaselineDays:    1,
				},
			},
		},
	}
	view, status, err := DevicePredictions(context.Background(), reader, nil, "device:a", evaluatedAt)
	if err != nil || status != 200 || view.FaultRecurrence == nil {
		t.Fatalf("expected FaultRecurrence view, got status=%d err=%v view=%+v", status, err, view)
	}
	if view.FaultRecurrence.State != "ready" || view.FaultRecurrence.RecurrentCount != 1 ||
		len(view.FaultRecurrence.Rows) != 1 || view.FaultRecurrence.Rows[0].Type != "storage:stornvme:129:l2" ||
		view.FaultRecurrence.Rows[0].RecurrenceLabel != "Recurrent" {
		t.Fatalf("unexpected FaultRecurrence rows: %+v", view.FaultRecurrence)
	}
}

func TestDevicePredictionsDayOneCoverageAndBaselineBuildingOutcome(t *testing.T) {
	wear := 3.0
	diskUsed := 42.0
	freshState := contracts.DeviceStateV1{
		DeviceID: "device:day1",
		Latest: &contracts.LatestSampleV1{
			Sequence:    1,
			Source:      "endpoint",
			CollectedAt: evaluatedAt.Add(-2 * time.Minute),
			Metrics: contracts.MetricsV2{
				DiskUsedPercent: &contracts.MetricV2{Value: &diskUsed, Unit: "percent"},
			},
			Condition: &contracts.ConditionV1{
				SchemaVersion: contracts.ConditionV1Version,
				Storage: []contracts.StorageConditionV1{{
					ID:             "disk-0",
					MediaType:      "ssd",
					BusType:        "nvme",
					PercentageUsed: &contracts.MetricV2{Value: &wear, Unit: "percent"},
				}},
			},
		},
	}
	reader := &fakePredictionsWithFaults{
		fakePredictions: fakePredictions{
			fakeReader: fakeReader{state: freshState},
			latestErr:  ErrDeviceNotFound,
		},
		faultHistory: health.FaultHistory{
			AsOf:     evaluatedAt,
			Current:  health.FaultWindow{Days: 7, SampledDays: 1, Sufficient: false},
			Baseline: health.FaultWindow{Days: 21, SampledDays: 0, Sufficient: false},
		},
	}
	view, status, err := DevicePredictions(context.Background(), reader, nil, "device:day1", evaluatedAt)
	if err != nil || status != http.StatusOK || view.Assessment == nil {
		t.Fatalf("day-1 predictions: status=%d err=%v assessment=%+v", status, err, view.Assessment)
	}
	if view.Assessment.Status != health.HealthStatusUnknown ||
		view.Assessment.Reason != health.DeterministicReasonNoHardwareProblemsBaselineBuilding ||
		view.Assessment.StatusLabel != "Reported wear within limits (fault history building)" {
		t.Fatalf("unexpected day-1 assessment: %+v", view.Assessment)
	}
	wantSummary := "based on 2 of 4 signal groups; missing: fault history, model forecast"
	if view.Assessment.Coverage.Summary != wantSummary {
		t.Fatalf("coverage summary = %q, want %q", view.Assessment.Coverage.Summary, wantSummary)
	}
	if view.Assessment.Coverage.EvaluatedCount != 2 || view.Assessment.Coverage.ExpectedCount != 4 || len(view.Assessment.Coverage.Groups) != 4 {
		t.Fatalf("unexpected coverage groups: %+v", view.Assessment.Coverage)
	}

	// Stale telemetry must stay plain unknown even with healthy hardware counters.
	staleState := freshState
	staleSample := *freshState.Latest
	staleSample.CollectedAt = evaluatedAt.Add(-2 * time.Hour)
	staleState.Latest = &staleSample
	reader.fakeReader.state = staleState
	staleView, _, err := DevicePredictions(context.Background(), reader, nil, "device:day1", evaluatedAt)
	if err != nil || staleView.Assessment == nil {
		t.Fatalf("stale predictions: err=%v assessment=%+v", err, staleView.Assessment)
	}
	if !staleView.Condition.Stale || staleView.Assessment.Status != health.HealthStatusUnknown ||
		staleView.Assessment.Reason != "stale_telemetry_evidence" ||
		staleView.Assessment.StatusLabel != "Telemetry out of date" ||
		staleView.Assessment.Coverage.EvaluatedCount != 0 {
		t.Fatalf("stale device must stay unknown with 0 evaluated groups: %+v", staleView.Assessment)
	}

	// Failed fault-history query must stay plain Unknown, never "Reported wear within limits (fault history building)".
	reader.fakeReader.state = freshState
	reader.faultErr = errors.New("fault query failed")
	errView, _, err := DevicePredictions(context.Background(), reader, nil, "device:day1", evaluatedAt)
	if err != nil || errView.Assessment == nil || errView.FaultRecurrence == nil || errView.FaultRecurrence.State != "error" {
		t.Fatalf("fault error view: err=%v assessment=%+v faults=%+v", err, errView.Assessment, errView.FaultRecurrence)
	}
	if errView.Assessment.Status != health.HealthStatusUnknown ||
		errView.Assessment.Reason != "fault_history_unavailable" ||
		errView.Assessment.StatusLabel != "Fault history unavailable" {
		t.Fatalf("failed fault history must stay plain Unknown: %+v", errView.Assessment)
	}
}

func TestDevicePredictionsModelCoverageUsesAssessmentAndDistinguishesExpiry(t *testing.T) {
	wear := 3.0
	freshState := contracts.DeviceStateV1{
		DeviceID: "device:model-cov",
		Latest: &contracts.LatestSampleV1{
			Sequence:    10,
			Source:      "endpoint",
			CollectedAt: evaluatedAt.Add(-5 * time.Minute),
			Condition: &contracts.ConditionV1{
				SchemaVersion: contracts.ConditionV1Version,
				Storage: []contracts.StorageConditionV1{{
					ID:             "disk-0",
					MediaType:      "ssd",
					BusType:        "nvme",
					PercentageUsed: &contracts.MetricV2{Value: &wear, Unit: "percent"},
				}},
			},
		},
	}

	// 1. Model scored a complete feature vector, then insufficient fault baseline
	// suppressed the combined Health.Status to unknown. SignalCoverage must keep
	// model_forecast evaluated rather than misreporting incomplete features.
	asOf := evaluatedAt.Add(-2 * time.Minute)
	expires := asOf.Add(time.Hour)
	suppressed := contracts.PredictionHistoryRecordV1{
		ID: 7, AsOf: asOf, RecordedAt: asOf, ExpiresAt: &expires,
		RulesVersion: health.HealthRulesVersion,
		RuleReason:   "insufficient_fault_baseline_for_healthy",
		ModelStatus:  "ready",
		Features: contracts.PredictionFeatureRefV1{
			FeatureVersion: contracts.FeatureVersionNVMeHealth7DV1,
			Status:         contracts.FeatureStatusComplete,
			FeatureCount:   6,
		},
		Health: contracts.HealthV2{
			Status:          health.HealthStatusUnknown,
			ProbabilityUnit: "probability",
			UnknownReason:   health.UnknownReasonInsufficientEvidence,
		},
		SignalCoverage: &contracts.SignalCoverageV1{
			SchemaVersion:   contracts.SignalCoverageV1Version,
			EvaluatedGroups: []string{contracts.SignalGroupHardwareWear, contracts.SignalGroupModelForecast},
			ExpectedGroups: []string{
				contracts.SignalGroupHardwareWear,
				contracts.SignalGroupOperationalPressure,
				contracts.SignalGroupFaultHistory,
				contracts.SignalGroupModelForecast,
			},
			MissingGroups: []contracts.SignalCoverageMissingGroupV1{
				{Group: contracts.SignalGroupOperationalPressure, Reason: contracts.SignalMissingNotReported},
				{Group: contracts.SignalGroupFaultHistory, Reason: contracts.SignalMissingBaselineBuilding, Detail: "current 7/7d, baseline 3/21d"},
			},
		},
	}
	reader := &fakePredictionsWithFaults{
		fakePredictions: fakePredictions{
			fakeReader: fakeReader{state: freshState},
			history:    contracts.PredictionHistoryV1{Records: []contracts.PredictionHistoryRecordV1{suppressed}},
			latest:     contracts.LatestPredictionV1{EvaluatedAt: evaluatedAt, CurrentHealth: suppressed.Health, Record: suppressed},
		},
		faultHistory: health.FaultHistory{
			AsOf:     evaluatedAt,
			Current:  health.FaultWindow{Days: 7, SampledDays: 7, Sufficient: true},
			Baseline: health.FaultWindow{Days: 21, SampledDays: 3, Sufficient: false},
		},
	}
	view, status, err := DevicePredictions(context.Background(), reader, nil, "device:model-cov", evaluatedAt)
	if err != nil || status != http.StatusOK || view.Assessment == nil {
		t.Fatalf("suppressed model coverage: status=%d err=%v view=%+v", status, err, view)
	}
	findGroup := func(cov SignalCoverageView, group string) SignalCoverageGroupView {
		for _, g := range cov.Groups {
			if g.Group == group {
				return g
			}
		}
		t.Fatalf("missing group %q in %+v", group, cov)
		return SignalCoverageGroupView{}
	}
	if mg := findGroup(view.Assessment.Coverage, contracts.SignalGroupModelForecast); !mg.Evaluated {
		t.Fatalf("expected model_forecast evaluated when assessment scored complete vector, got %+v", mg)
	}

	// 2. Expired model prediction on fresh telemetry must report stale_evidence
	// ("latest model forecast expired"), never feature_vector_incomplete.
	expiredRec := knownRecord(8, evaluatedAt.Add(-3*time.Hour), 0.2)
	reader.latest = contracts.LatestPredictionV1{
		EvaluatedAt: evaluatedAt,
		Stale:       true,
		Record:      expiredRec,
		CurrentHealth: contracts.HealthV2{
			Status:          health.HealthStatusUnknown,
			ProbabilityUnit: "probability",
			UnknownReason:   health.UnknownReasonStaleEvidence,
		},
	}
	expView, _, err := DevicePredictions(context.Background(), reader, nil, "device:model-cov", evaluatedAt)
	if err != nil || expView.Assessment == nil {
		t.Fatalf("expired model coverage: err=%v view=%+v", err, expView)
	}
	mg := findGroup(expView.Assessment.Coverage, contracts.SignalGroupModelForecast)
	if mg.Evaluated || mg.Reason != contracts.SignalMissingStaleEvidence || !strings.Contains(mg.Detail, "expired") {
		t.Fatalf("expired model must report stale_evidence expiry, got %+v", mg)
	}

	// 3. An expired record from a deployment without a model still names the
	// missing model, not stale telemetry.
	noModel := expiredRec
	noModel.ModelStatus = "unavailable"
	noModel.Health = contracts.HealthV2{Status: health.HealthStatusUnknown, ProbabilityUnit: "probability", UnknownReason: health.UnknownReasonModelUnavailable}
	reader.latest = contracts.LatestPredictionV1{EvaluatedAt: evaluatedAt, Stale: true, Record: noModel, CurrentHealth: noModel.Health}
	noModelView, _, err := DevicePredictions(context.Background(), reader, nil, "device:model-cov", evaluatedAt)
	if err != nil || noModelView.Assessment == nil || noModelView.Current == nil {
		t.Fatalf("expired no-model coverage: err=%v view=%+v", err, noModelView)
	}
	if mg := findGroup(noModelView.Assessment.Coverage, contracts.SignalGroupModelForecast); mg.Reason != contracts.SignalMissingModelUnavailable {
		t.Fatalf("expired record without a model must report model_unavailable, got %+v", mg)
	}
	if noModelView.Current.UnknownReason != health.UnknownReasonModelUnavailable || noModelView.Current.RiskKnown {
		t.Fatalf("expired no-model current: %+v", noModelView.Current)
	}
}

func TestCurrentPredictionWithholdsUnsupportedRisk(t *testing.T) {
	for _, tc := range []struct {
		name, reason, action string
		change               func(*contracts.PredictionHistoryRecordV1)
	}{
		{"expired without stale flag", "stale_evidence", "fresh", func(r *contracts.PredictionHistoryRecordV1) { r.ExpiresAt = &evaluatedAt }},
		{"model unavailable", "model_unavailable", "hardware wear checks still run. To turn on forecasts, promote an approved model through the model registry API", func(r *contracts.PredictionHistoryRecordV1) { r.ModelStatus = "unavailable" }},
		{"expired while model unavailable", "model_unavailable", "hardware wear checks still run. To turn on forecasts, promote an approved model through the model registry API", func(r *contracts.PredictionHistoryRecordV1) {
			r.ModelStatus, r.ExpiresAt = "unavailable", &evaluatedAt
			r.Health = contracts.HealthV2{Status: health.HealthStatusUnknown, ProbabilityUnit: "probability", UnknownReason: health.UnknownReasonModelUnavailable}
		}},
		{"missing evidence", "insufficient_evidence", "telemetry", func(r *contracts.PredictionHistoryRecordV1) { r.Evidence = nil }},
		{"missing features", "insufficient_evidence", "telemetry", func(r *contracts.PredictionHistoryRecordV1) { r.Features.Status = contracts.FeatureStatusIncomplete }},
		{"missing probability", "insufficient_evidence", "telemetry", func(r *contracts.PredictionHistoryRecordV1) { r.Health.Probability = nil }},
		{"missing horizon", "insufficient_evidence", "telemetry", func(r *contracts.PredictionHistoryRecordV1) { r.Health.HorizonHours = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := knownRecord(1, evaluatedAt.Add(-time.Minute), 0.1)
			tc.change(&r)
			got := currentPrediction(contracts.LatestPredictionV1{EvaluatedAt: evaluatedAt, Record: r, CurrentHealth: r.Health}, "")
			if got.RiskKnown || got.Status != "unknown" || got.UnknownReason != tc.reason || !strings.Contains(got.UnknownExplanation, tc.action) {
				t.Fatalf("status=%s risk=%s reason=%s explanation=%s", got.Status, got.Risk, got.UnknownReason, got.UnknownExplanation)
			}
		})
	}
}

func TestMissingPredictionInputs(t *testing.T) {
	fresh := &contracts.LatestSampleV1{Source: "endpoint", CollectedAt: evaluatedAt}
	wear := &health.ConditionAssessment{HardwareStatus: health.ConditionHealthy}
	for _, tc := range []struct {
		name          string
		sample        *contracts.LatestSampleV1
		condition     *health.ConditionAssessment
		history       *health.FaultHistory
		label, detail string
	}{
		{"never reported", nil, nil, nil, "No retained telemetry", "no telemetry sample"},
		{"no graded counters", fresh, nil, nil, "No graded wear readings", "fault history unavailable"},
		{"no reader", fresh, wear, nil, "Fault history unavailable", "fault history unavailable"},
		{"zero days", fresh, wear, &health.FaultHistory{}, "Fault history unavailable", "no sampled fault days"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := buildDeterministicHealthView(tc.sample, tc.condition, tc.history, nil, nil, evaluatedAt)
			if v.Status != health.HealthStatusUnknown || v.StatusLabel != tc.label {
				t.Fatalf("verdict: %+v", v)
			}
			for _, g := range v.Coverage.Groups {
				if g.Group == contracts.SignalGroupFaultHistory && g.Detail != tc.detail {
					t.Errorf("fault coverage: %+v", g)
				}
				if g.Group == contracts.SignalGroupModelForecast && (g.Evaluated || g.Reason != contracts.SignalMissingNotReported) {
					t.Errorf("absent record inferred model state: %+v", g)
				}
			}
		})
	}
}

// An unknown verdict must say whether the admin has to act. A device that was
// off, or one still building fault history, needs no action; one that reported
// every day without storage readings needs SMART access.
func TestUnknownExplanationSeparatesWaitingFromFixing(t *testing.T) {
	window := func(days, sampled int) contracts.PredictionFaultWindowRefV1 {
		return contracts.PredictionFaultWindowRefV1{Days: days, SampledDays: sampled, Sufficient: sampled*3 >= days*2}
	}
	for _, tc := range []struct {
		name, rule        string
		current, baseline contracts.PredictionFaultWindowRefV1
		waiting           bool
		want, reject      []string
	}{
		{"young device building baseline", "insufficient_fault_baseline_for_healthy", window(7, 7), window(21, 5), true,
			[]string{"low risk so far", "9 more sampled days", "5 of 21", "No action needed"}, []string{"Check"}},
		{"one-off fault still classifying", "insufficient_fault_history_for_healthy", window(7, 7), window(21, 9), true,
			[]string{"low risk so far", "No action needed"}, []string{"Check"}},
		{"healthy score without recorded windows", "insufficient_fault_baseline_for_healthy", window(0, 0), window(0, 0), true,
			[]string{"low risk so far", "No action needed"}, []string{"Check"}},
		// A device that was off and an agent that stopped look the same.
		{"missing days, off or stopped agent", "incomplete_feature_vector", window(7, 5), window(21, 21), false,
			[]string{"5 of them", "check that the agent service is running", "7 days in a row"}, []string{"No action needed"}},
		{"reported daily without storage readings", "incomplete_feature_vector", window(7, 7), window(21, 21), false,
			[]string{"reported every day", "SMART data", "SATA SSDs"}, []string{"No action needed"}},
		{"feature gap without recorded windows", "incomplete_feature_vector", window(0, 0), window(0, 0), false,
			[]string{"Check storage telemetry"}, []string{"No action needed"}},
		{"sparse recent samples", "insufficient_current_fault_window", window(7, 3), window(21, 21), false,
			[]string{"Only 3 of the last 7 days", "agent service"}, []string{"No action needed"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := knownRecord(1, evaluatedAt.Add(-time.Minute), 0.1)
			r.RuleReason = tc.rule
			r.FaultBaseline.Current, r.FaultBaseline.Baseline = tc.current, tc.baseline
			r.Health = contracts.HealthV2{Status: health.HealthStatusUnknown, ProbabilityUnit: "probability", UnknownReason: health.UnknownReasonInsufficientEvidence}
			got := currentPrediction(contracts.LatestPredictionV1{EvaluatedAt: evaluatedAt, Record: r, CurrentHealth: r.Health}, "")
			if got.RiskKnown || got.Status != health.HealthStatusUnknown {
				t.Fatalf("an unknown verdict must withhold risk: %+v", got)
			}
			for _, want := range tc.want {
				if !strings.Contains(got.UnknownExplanation, want) {
					t.Errorf("explanation %q lacks %q", got.UnknownExplanation, want)
				}
			}
			for _, bad := range tc.reject {
				if strings.Contains(got.UnknownExplanation, bad) {
					t.Errorf("explanation %q must not contain %q", got.UnknownExplanation, bad)
				}
			}
			if got.UnknownWaiting != tc.waiting || got.Record.UnknownWaiting != tc.waiting {
				t.Errorf("waiting = %v (record %v), want %v", got.UnknownWaiting, got.Record.UnknownWaiting, tc.waiting)
			}
			if got.Record.UnknownExplanation != got.UnknownExplanation {
				t.Errorf("history row and current card disagree: %q vs %q", got.Record.UnknownExplanation, got.UnknownExplanation)
			}
		})
	}
}
