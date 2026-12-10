package controller

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/i-got-this-faa/device-audit/packages/peripherals"
)

type testMeshSurveyRepo struct {
	meshTestRepository
	lastDevice string
	answer     *peripherals.Submission
}

func (r *testMeshSurveyRepo) ActivePeripheralSurvey(_ context.Context, device string) (*peripherals.Assignment, error) {
	r.lastDevice = device
	if r.answer != nil {
		return nil, nil
	}
	return &peripherals.Assignment{SurveyID: strings.Repeat("a", 32)}, nil
}
func (r *testMeshSurveyRepo) AcceptPeripheralSurvey(_ context.Context, device string, in peripherals.Submission) (bool, error) {
	r.lastDevice = device
	if r.answer != nil {
		if *r.answer == in {
			return false, nil
		}
		return false, errSurveyConflict
	}
	r.answer = &in
	return true, nil
}

func TestMeshPeripheralSurveyUsesBoundIdentity(t *testing.T) {
	repo := &testMeshSurveyRepo{meshTestRepository: meshTestRepository{binding: DeviceNetworkBinding{DeviceID: "endpoint:one", NetworkPublicKey: "admitted"}}}
	serv := newMeshTestServer(t, MeshConfig{Repository: repo, Node: &meshTestNode{}})
	call := func(method, peer, body string, want int) {
		t.Helper()
		r := httptest.NewRequest(method, "/v1/peripheral-survey", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r = r.WithContext(context.WithValue(r.Context(), meshPeerContextKey{}, peer))
		w := httptest.NewRecorder()
		serv.Handler.ServeHTTP(w, r)
		if w.Code != want || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s got %d: %s", method, w.Code, w.Body)
		}
	}
	body := `{"schema_version":"device-audit.peripheral-survey-submission.v1","survey_id":"` + strings.Repeat("a", 32) + `","response_id":"` + strings.Repeat("b", 32) + `","monitor":"working","keyboard":"not_sure","mouse":"not_present"}`
	call(http.MethodGet, "other", "", 403)
	call(http.MethodPost, "other", body, 403)
	if repo.lastDevice != "" {
		t.Fatal("unadmitted peer reached survey repository")
	}
	call(http.MethodGet, "admitted", "", 200)
	call(http.MethodPost, "admitted", strings.TrimSuffix(body, "}")+`,"device_id":"endpoint:other"}`, 400)
	call(http.MethodPost, "admitted", body, 201)
	call(http.MethodPost, "admitted", body, 204)
	call(http.MethodPost, "admitted", strings.Replace(body, "not_sure", "not_working", 1), 409)
	call(http.MethodGet, "admitted", "", 204)
	if repo.lastDevice != "endpoint:one" {
		t.Fatalf("wrong mesh identity %q", repo.lastDevice)
	}
}
