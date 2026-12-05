package auth

import (
	"context"
	"strings"
	"testing"
	"time"

	webconsole "github.com/i-got-this-faa/device-audit/apps/web-console"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/federated"
)

// browserFederated is a test-only federated store: one round whose candidate
// was rejected, one that failed for too few participants, and a denied one.
type browserFederated struct{}

func browserFederatedRound(id string, now time.Time) webconsole.FederatedRoundSnapshot {
	opened := now.Add(-2 * time.Hour).UTC().Truncate(time.Second)
	reason := "not_authorized"
	admin := &federated.Actor{Issuer: "https://id.example.test", Subject: "admin:browser"}
	round := contracts.FederatedRoundV1{RoundID: id, CandidateID: "candidate:" + id, BaseModelVersion: "baseline:browser",
		BaseModelSHA256: strings.Repeat("ab", 32), FeatureVersion: contracts.FeatureVersionHDDSMART7DV1, MinParticipants: 2,
		OpenedAt: opened.Format(time.RFC3339), Deadline: opened.Add(time.Hour).Format(time.RFC3339),
		Participants: []contracts.FederatedParticipantV1{{DeviceID: "endpoint:browser-a", Eligibility: "eligible"},
			{DeviceID: "endpoint:browser-b", Eligibility: "eligible"}, {DeviceID: "endpoint:browser-c", Eligibility: "eligible"},
			{DeviceID: "endpoint:browser-d", Eligibility: "ineligible", Reason: &reason}}}
	s := webconsole.FederatedRoundSnapshot{Record: federated.RoundRecord{Round: round, Status: federated.RoundClosed,
		Transitions: []federated.Transition{{To: federated.RoundOpen, Reason: "opened", At: opened, By: admin},
			{From: federated.RoundOpen, To: federated.RoundClosed, Reason: "deadline", At: opened.Add(time.Hour)}},
		Accepted: []federated.Acceptance{{DeviceID: "endpoint:browser-a", AcceptedAt: opened}, {DeviceID: "endpoint:browser-b", AcceptedAt: opened},
			{DeviceID: "endpoint:browser-c", AcceptedAt: opened}}}}
	if id == "round:browser:short" {
		s.Updates = []webconsole.FederatedUpdateSummary{{DeviceID: "endpoint:browser-a", Sequence: 3, SampleCount: 12}}
		s.Aggregation = &federated.AggregationRecord{Status: federated.AggregationFailed, FailureReason: "insufficient_participants"}
		return s
	}
	s.Updates = []webconsole.FederatedUpdateSummary{{DeviceID: "endpoint:browser-a", Sequence: 2, SampleCount: 10}, {DeviceID: "endpoint:browser-b", Sequence: 2, SampleCount: 30}}
	s.Aggregation = &federated.AggregationRecord{Status: federated.AggregationSucceeded, CandidateModelVersion: round.CandidateID,
		CandidateModelSHA256: strings.Repeat("cd", 32), TotalSamples: 40, WeightingPolicy: federated.WeightingPolicySampleCountV1,
		Participants: []federated.AggregatedParticipant{{DeviceID: "endpoint:browser-a"}, {DeviceID: "endpoint:browser-b"}}}
	s.Evaluation = &contracts.ModelEvaluationV1{Verdict: contracts.ModelEvaluationFail, EvaluationSHA256: strings.Repeat("ef", 32), PolicyVersion: "ml05.v1",
		Reasons: []string{"brier_skill"}, Metrics: map[string]contracts.ModelMetricV1{"roc_auc": {Point: 0.82, Lower: 0.78, Upper: 0.86}}}
	s.Promotion = &contracts.ModelPromotionV1{Outcome: contracts.ModelPromotionRejected, Reasons: []string{"evaluation_failed"}, DecidedAt: opened.Add(90 * time.Minute),
		DecidedBy: contracts.ModelActorV1{Issuer: admin.Issuer, Subject: admin.Subject}}
	return s
}

func (browserFederated) FederatedRounds(_ context.Context, after string, _ int) ([]webconsole.FederatedRoundSummary, string, error) {
	if after != "" {
		return nil, "", webconsole.ErrFederatedCursorInvalid
	}
	var out []webconsole.FederatedRoundSummary
	for _, id := range []string{"round:browser:short", "round:browser:rejected", "round:browser:denied"} {
		r := browserFederatedRound(id, time.Now()).Record
		opened, _ := time.Parse(time.RFC3339, r.Round.OpenedAt)
		out = append(out, webconsole.FederatedRoundSummary{RoundID: id, Status: r.Status, BaseModelVersion: r.Round.BaseModelVersion,
			CandidateID: r.Round.CandidateID, OpenedAt: opened, Deadline: opened.Add(time.Hour), Listed: 4, Admitted: 3})
	}
	return out, "", nil
}

func (browserFederated) FederatedRound(_ context.Context, id string) (webconsole.FederatedRoundSnapshot, error) {
	switch id {
	case "round:browser:short", "round:browser:rejected":
		return browserFederatedRound(id, time.Now()), nil
	case "round:browser:denied":
		return webconsole.FederatedRoundSnapshot{}, webconsole.ErrFederatedEvidenceDenied
	}
	return webconsole.FederatedRoundSnapshot{}, federated.ErrRoundNotFound
}

func TestConsoleFederatedRoutesAuthorizeAndKeepArtifactsAdminOnly(t *testing.T) {
	s, store, clock, _ := newMiddlewareService(t)
	server := newTestServer(t, s)
	client := noRedirectClient()
	viewer, _ := addSession(t, store, clock, "viewer:private", RoleViewer)
	admin, _ := addSession(t, store, clock, "admin:private", RoleAdmin)

	// Without a store the pages say so instead of showing an empty list.
	r := request(t, client, server.URL+"/console/api/views/federated", "GET", "", nil, viewer)
	if body := readBody(r); r.StatusCode != 503 || !strings.Contains(body, `"State":"not-configured"`) {
		t.Fatalf("unconfigured list: %d\n%s", r.StatusCode, body)
	}
	s.federated = browserFederated{}

	for _, path := range []string{"/console/federated", "/console/federated/round:browser:rejected"} {
		r := request(t, client, server.URL+consoleViewPath(path), "GET", "", map[string]string{"Accept": "text/html"}, "")
		if r.StatusCode != 401 || r.Header.Get("Location") != "" || strings.Contains(readBody(r), "round:browser") {
			t.Fatalf("anonymous %s: %d", path, r.StatusCode)
		}
		if !allowedReturnTo(path) {
			t.Fatalf("return path %q refused", path)
		}
	}
	for _, target := range []string{"/console/federated/", "/console/federated/a/b", "/console/federated?after=x", "/console/federated/../access"} {
		if allowedReturnTo(target) {
			t.Fatalf("unsafe return path %q", target)
		}
	}

	r = request(t, client, server.URL+"/console/api/views/federated", "GET", "", nil, viewer)
	body := readBody(r)
	if r.StatusCode != 200 || !strings.Contains(body, `"URL":"/console/federated/round:browser:rejected"`) || !strings.Contains(body, `"Title":"Federated rounds"`) {
		t.Fatalf("viewer list: %d\n%s", r.StatusCode, body)
	}
	r = request(t, client, server.URL+"/console/api/views/federated/round:browser:rejected", "GET", "", nil, viewer)
	body = readBody(r)
	if r.StatusCode != 200 || !strings.Contains(body, "Candidate rejected") || !strings.Contains(body, "Artifact access denied") || strings.Contains(body, "/artifact") {
		t.Fatalf("viewer round: %d\n%s", r.StatusCode, body)
	}
	r = request(t, client, server.URL+"/console/api/views/federated/round:browser:rejected", "GET", "", nil, admin)
	body = readBody(r)
	if r.StatusCode != 200 || !strings.Contains(body, `"ArtifactURL":"/console/api/models/candidate:round:browser:rejected/artifact"`) {
		t.Fatalf("admin round: %d\n%s", r.StatusCode, body)
	}
	for path, want := range map[string]int{"/console/federated/round:browser:denied": 502, "/console/federated/round:browser:missing": 404,
		"/console/federated/round:browser:short?x=1": 400, "/console/federated?after=round:9": 400} {
		r := request(t, client, server.URL+consoleViewPath(path), "GET", "", nil, viewer)
		body := readBody(r)
		if r.StatusCode != want || strings.Contains(body, "endpoint:browser-a") {
			t.Fatalf("%s: %d\n%s", path, r.StatusCode, body)
		}
	}
	clock.Advance(15 * time.Minute)
	if r := request(t, client, server.URL+"/console/api/views/federated", "GET", "", nil, viewer); r.StatusCode != 401 {
		t.Fatalf("expired session: %d", r.StatusCode)
	}
}
