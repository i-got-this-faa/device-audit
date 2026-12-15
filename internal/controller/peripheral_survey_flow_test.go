package controller

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/lifecycle"
	"github.com/i-got-this-faa/device-audit/packages/peripherals"
)

// surveyFlowRepo is an in-memory stand-in for the Postgres survey storage
// (covered by TestPeripheralSurveyPostgres* when TEST_DATABASE_URL is set).
// It maps each mesh peer to its enrolled device, like NetworkPeerBinding.
type surveyFlowRepo struct {
	meshTestRepository
	mu        sync.Mutex
	now       time.Time
	peers     map[string]string
	cycle     peripherals.Assignment
	cohort    []string
	responses map[string]lifecycle.PeripheralReport
}

func (r *surveyFlowRepo) NetworkPeerBinding(_ context.Context, peer string) (DeviceNetworkBinding, error) {
	id, ok := r.peers[peer]
	if !ok {
		return DeviceNetworkBinding{}, errors.New("unadmitted")
	}
	return DeviceNetworkBinding{DeviceID: id, NetworkPublicKey: peer}, nil
}

func (r *surveyFlowRepo) inCohort(device string) bool {
	for _, id := range r.cohort {
		if id == device {
			return true
		}
	}
	return false
}

func (r *surveyFlowRepo) ActivePeripheralSurvey(_ context.Context, device string) (*peripherals.Assignment, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, answered := r.responses[device]; answered || !r.inCohort(device) {
		return nil, nil
	}
	a := r.cycle
	return &a, nil
}

func (r *surveyFlowRepo) AcceptPeripheralSurvey(_ context.Context, device string, in peripherals.Submission) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if in.SurveyID != r.cycle.SurveyID || !r.inCohort(device) {
		return false, errSurveyUnavailable
	}
	if prior, ok := r.responses[device]; ok {
		if prior.Answer.SameAnswer(in) {
			return false, nil
		}
		return false, errSurveyConflict
	}
	r.responses[device] = lifecycle.PeripheralReport{ReceivedAt: r.now, Answer: in}
	return true, nil
}

func (r *surveyFlowRepo) trend() (peripherals.CycleTrend, error) {
	var list []peripherals.Response
	for device, rep := range r.responses {
		a := rep.Answer
		list = append(list, peripherals.Response{SurveyID: a.SurveyID, ResponseID: a.ResponseID, DeviceID: device, ReceivedAt: rep.ReceivedAt,
			Monitor: a.Monitor, Keyboard: a.Keyboard, Mouse: a.Mouse})
	}
	return peripherals.SummarizeCycle(peripherals.Cycle{SurveyID: r.cycle.SurveyID, OpensAt: r.cycle.OpensAt, AsOf: r.now, EligibleDeviceIDs: r.cohort}, list)
}

// TestPeripheralSurveyFlowFromPromptToLifecycle follows one simulated answer
// from the user-session helper's JSON through the mesh endpoint into the
// campaign trend and the device's peripheral lifecycle evidence.
func TestPeripheralSurveyFlowFromPromptToLifecycle(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	schedule, err := peripherals.Schedule{DeviceIDs: []string{"endpoint:desk-1", "endpoint:desk-2"}, Days: 7}.Normalize()
	if err != nil {
		t.Fatal(err)
	}
	window := schedule.Windows(now)[0]
	repo := &surveyFlowRepo{now: now, peers: map[string]string{"peer-1": "endpoint:desk-1", "peer-2": "endpoint:desk-2", "peer-3": "endpoint:outside"},
		cycle:  peripherals.Assignment{SurveyID: strings.Repeat("e", 32), OpensAt: window[0], ClosesAt: window[1], DeferHours: schedule.DeferHours},
		cohort: schedule.DeviceIDs, responses: map[string]lifecycle.PeripheralReport{}}
	serv := newMeshTestServer(t, MeshConfig{Repository: repo, Node: &meshTestNode{}})
	call := func(method, peer, body string) int {
		t.Helper()
		r := httptest.NewRequest(method, "/v1/peripheral-survey", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r = r.WithContext(context.WithValue(r.Context(), meshPeerContextKey{}, peer))
		w := httptest.NewRecorder()
		serv.Handler.ServeHTTP(w, r)
		return w.Code
	}

	if got := call(http.MethodGet, "peer-1", ""); got != 200 {
		t.Fatalf("assignment status %d", got)
	}
	// Body as written by tools/service/show_peripheral_survey.py after the
	// user chose "Not working" for the monitor and "In the past week".
	helper := `{"schema_version":"device-audit.peripheral-survey-submission.v2","survey_id":"` + repo.cycle.SurveyID +
		`","response_id":"` + strings.Repeat("1", 32) + `","monitor":"not_working","monitor_observed":"past_week","keyboard":"working","mouse":"not_sure"}`
	for _, step := range []struct {
		peer, body string
		want       int
	}{
		{"peer-1", helper, 201},
		{"peer-1", helper, 204}, // offline retry of the saved answer
		{"peer-1", strings.Replace(helper, strings.Repeat("1", 32), strings.Repeat("2", 32), 1), 409}, // second account on a shared desk
		{"peer-3", helper, 404},     // enrolled but outside the cohort
		{"unadmitted", helper, 403}, // no enrollment binding
		{"peer-2", strings.Replace(helper, `"mouse"`, `"device_id":"endpoint:desk-2","mouse"`, 1), 400}, // cannot name a device
	} {
		if got := call(http.MethodPost, step.peer, step.body); got != step.want {
			t.Fatalf("%s: got %d want %d", step.peer, got, step.want)
		}
	}
	if got := call(http.MethodGet, "peer-1", ""); got != 204 {
		t.Fatalf("answered device still prompted: %d", got)
	}
	if _, ok := repo.responses["endpoint:desk-2"]; ok {
		t.Fatal("cross-device submission stored an answer for desk-2")
	}

	trend, err := repo.trend()
	if err != nil {
		t.Fatal(err)
	}
	if trend.RespondedDevices != 1 || trend.Nonrespondents != 1 || trend.Monitor.NotWorking != 1 || trend.Mouse.NotSure != 1 ||
		trend.ResponseRatePercent == nil || *trend.ResponseRatePercent != 50 {
		t.Fatalf("trend=%+v", trend)
	}

	latest := repo.responses["endpoint:desk-1"]
	rec := lifecycle.RecommendPeripherals("endpoint:desk-1", &latest, nil)
	if rec.Validate() != nil || rec.Peripherals[0].Status != contracts.PeripheralStatusReviewRequired || rec.Peripherals[0].Observed != "past_week" {
		t.Fatalf("before review: %+v", rec.Peripherals)
	}
	rec = lifecycle.RecommendPeripherals("endpoint:desk-1", &latest, []lifecycle.PeripheralReview{
		{SurveyID: repo.cycle.SurveyID, Peripheral: "monitor", Decision: contracts.PeripheralDecisionReplace, ReviewedAt: now.Add(time.Hour)}})
	if rec.Validate() != nil || rec.Peripherals[0].Status != contracts.PeripheralStatusReplace {
		t.Fatalf("after review: %+v", rec.Peripherals)
	}
	// The nonresponding device has no evidence, which is not a healthy state.
	silent := lifecycle.RecommendPeripherals("endpoint:desk-2", nil, nil)
	for _, p := range silent.Peripherals {
		if p.Status != contracts.PeripheralStatusUnknown {
			t.Fatalf("nonresponse treated as %s", p.Status)
		}
	}
}
