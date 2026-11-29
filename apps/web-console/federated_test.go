package webconsole

import (
	"context"
	"errors"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/federated"
)

type fakeFederated struct {
	rounds   []FederatedRoundSummary
	next     string
	listErr  error
	after    string
	snapshot FederatedRoundSnapshot
	roundErr error
}

func (f *fakeFederated) FederatedRounds(_ context.Context, after string, _ int) ([]FederatedRoundSummary, string, error) {
	f.after = after
	return f.rounds, f.next, f.listErr
}

func (f *fakeFederated) FederatedRound(context.Context, string) (FederatedRoundSnapshot, error) {
	return f.snapshot, f.roundErr
}

func renderFederated(t *testing.T, page Page, status int) string {
	t.Helper()
	page.Title, page.Section, page.Subject = "Federated rounds", "federated", "viewer"
	w := httptest.NewRecorder()
	if err := Render(w, status, page); err != nil {
		t.Fatal(err)
	}
	return w.Body.String()
}

var roundOpened = time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)

// federatedSnapshot is a closed round where a and b were aggregated, c was
// admitted and dropped, and d was ineligible.
func federatedSnapshot() FederatedRoundSnapshot {
	reason := "not_authorized"
	admin := &federated.Actor{Issuer: "https://id.example.test", Subject: "admin:test"}
	round := contracts.FederatedRoundV1{RoundID: "round:1", CandidateID: "candidate:round:1", BaseModelVersion: "baseline.1",
		BaseModelSHA256: strings.Repeat("ab", 32), FeatureVersion: "hdd-smart-7d.v1", MinParticipants: 2,
		OpenedAt: "2026-11-01T12:00:00Z", Deadline: "2026-11-01T13:00:00Z",
		Participants: []contracts.FederatedParticipantV1{{DeviceID: "device:b", Eligibility: "eligible"}, {DeviceID: "device:a", Eligibility: "eligible"},
			{DeviceID: "device:c", Eligibility: "eligible"}, {DeviceID: "device:d", Eligibility: "ineligible", Reason: &reason}}}
	return FederatedRoundSnapshot{
		Record: federated.RoundRecord{Round: round, Status: federated.RoundClosed,
			Transitions: []federated.Transition{{To: federated.RoundOpen, Reason: "opened", At: roundOpened, By: admin},
				{From: federated.RoundOpen, To: federated.RoundClosed, Reason: "deadline", At: roundOpened.Add(time.Hour)}},
			Accepted: []federated.Acceptance{{DeviceID: "device:a", AcceptedAt: roundOpened}, {DeviceID: "device:b", AcceptedAt: roundOpened},
				{DeviceID: "device:c", AcceptedAt: roundOpened}}},
		Updates: []FederatedUpdateSummary{{DeviceID: "device:a", Sequence: 2, SampleCount: 10}, {DeviceID: "device:b", Sequence: 2, SampleCount: 30}},
		Aggregation: &federated.AggregationRecord{Status: federated.AggregationSucceeded, CandidateModelVersion: "candidate:round:1",
			CandidateModelSHA256: strings.Repeat("cd", 32), TotalSamples: 40, WeightingPolicy: federated.WeightingPolicySampleCountV1,
			Participants: []federated.AggregatedParticipant{{DeviceID: "device:a"}, {DeviceID: "device:b"}}},
	}
}

func TestFederatedRoundListPagesAndFailsClosed(t *testing.T) {
	reader := &fakeFederated{next: "round:1", rounds: []FederatedRoundSummary{{RoundID: "round:2", Status: federated.RoundOpen, BaseModelVersion: "baseline.1",
		CandidateID: "candidate:round:2", OpenedAt: roundOpened, Deadline: roundOpened.Add(time.Hour), Listed: 3, Admitted: 1}}}
	view, status, err := FederatedRounds(context.Background(), reader, url.Values{"after": {"round:3"}})
	if err != nil || status != 200 || view.State != "ready" || reader.after != "round:3" || view.NextURL != "/console/federated?after=round%3A1" {
		t.Fatalf("list: %d %v %+v", status, err, view)
	}
	body := renderFederated(t, Page{FederatedRounds: view}, status)
	for _, want := range []string{`href="/console/federated/round:2"`, "1 admitted of 3 listed", "Older rounds", "2026-11-01T13:00:00Z"} {
		if !strings.Contains(body, want) {
			t.Fatalf("list body lacks %q:\n%s", want, body)
		}
	}

	for _, test := range []struct {
		name   string
		reader FederatedReader
		query  url.Values
		status int
		state  string
		logged bool
	}{
		{"empty", &fakeFederated{}, nil, 200, "empty", false},
		{"not configured", nil, nil, 503, "not-configured", false},
		{"unknown parameter", &fakeFederated{}, url.Values{"x": {"1"}}, 400, "invalid", false},
		{"repeated cursor", &fakeFederated{}, url.Values{"after": {"a", "b"}}, 400, "invalid", false},
		{"cursor not issued", &fakeFederated{listErr: ErrFederatedCursorInvalid}, url.Values{"after": {"round:9"}}, 400, "invalid", false},
		{"store outage", &fakeFederated{listErr: errors.New("down")}, nil, 503, "error", true},
	} {
		view, status, err := FederatedRounds(context.Background(), test.reader, test.query)
		if status != test.status || view.State != test.state || (err != nil) != test.logged || len(view.Rounds) != 0 {
			t.Fatalf("%s: %d %s %v", test.name, status, view.State, err)
		}
		renderFederated(t, Page{FederatedRounds: view}, status)
	}
}

func TestFederatedRoundKeepsStagesSeparate(t *testing.T) {
	snapshot := federatedSnapshot()
	reader := &fakeFederated{snapshot: snapshot}
	view, status, err := FederatedRound(context.Background(), reader, nil, "round:1", false)
	if err != nil || status != 200 || view.State != "ready" {
		t.Fatalf("round: %d %v %+v", status, err, view)
	}
	want := map[string]string{"device:a": "aggregated", "device:b": "aggregated", "device:c": "dropped", "device:d": "ineligible"}
	for _, p := range view.Participants {
		if want[p.DeviceID] != p.State {
			t.Fatalf("%s state %q, want %q", p.DeviceID, p.State, want[p.DeviceID])
		}
	}
	if view.Participants[0].DeviceID != "device:a" || view.Dropped != 1 {
		t.Fatalf("participants not sorted or dropout not counted: %+v", view.Participants)
	}
	// Aggregation success is a candidate, never a promotion.
	if view.Aggregation.State != "succeeded" || view.Evaluation.State != "none" || view.Promotion.State != "undecided" ||
		view.Outcome.State != "candidate" || view.Artifact.State != "denied" || view.ArtifactURL != "" {
		t.Fatalf("aggregated stages: %+v", view)
	}
	body := renderFederated(t, Page{FederatedRound: view}, status)
	for _, want := range []string{"Aggregation success is not a promotion", "Not promoted", "Artifact access denied", "1 participant(s) dropped",
		"Controller (deadline)", "admin:test", "Sequence 2, 30 samples", "not_authorized"} {
		if !strings.Contains(body, want) {
			t.Fatalf("aggregated body lacks %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "Promoted to active") || strings.Contains(body, "Download candidate artifact") {
		t.Fatalf("viewer saw a promotion or artifact link:\n%s", body)
	}

	admin, _, _ := FederatedRound(context.Background(), reader, nil, "round:1", true)
	if admin.Artifact.State != "available" || admin.ArtifactURL != "/console/api/models/candidate:round:1/artifact" {
		t.Fatalf("admin artifact: %+v %q", admin.Artifact, admin.ArtifactURL)
	}

	// A failing evaluation and rejected promotion.
	decided := roundOpened.Add(2 * time.Hour)
	snapshot.Evaluation = &contracts.ModelEvaluationV1{Verdict: contracts.ModelEvaluationFail, EvaluationSHA256: strings.Repeat("ef", 32), PolicyVersion: "ml05.v1",
		Reasons: []string{"brier_skill"}, Metrics: map[string]contracts.ModelMetricV1{"roc_auc": {Point: 0.8, Lower: 0.75, Upper: 0.85}}}
	snapshot.Promotion = &contracts.ModelPromotionV1{Outcome: contracts.ModelPromotionRejected, Reasons: []string{"evaluation_failed"}, DecidedAt: decided,
		DecidedBy: contracts.ModelActorV1{Issuer: "https://id.example.test", Subject: "admin:test"}}
	reader.snapshot = snapshot
	view, _, _ = FederatedRound(context.Background(), reader, nil, "round:1", false)
	if view.Evaluation.State != "fail" || view.Promotion.State != "rejected" || view.Outcome.State != "rejected" || len(view.Metrics) != 1 || view.Metrics[0].Point != "0.8" {
		t.Fatalf("rejected stages: %+v", view)
	}
	body = renderFederated(t, Page{FederatedRound: view}, 200)
	for _, want := range []string{"Held-out evaluation failed", "Candidate rejected", "roc_auc", "evaluation_failed", "No active model"} {
		if !strings.Contains(body, want) {
			t.Fatalf("rejected body lacks %q:\n%s", want, body)
		}
	}

	// A passing evaluation and recorded promotion.
	snapshot.Evaluation.Verdict = contracts.ModelEvaluationPass
	snapshot.Promotion.Outcome = contracts.ModelPromotionPromoted
	view, _, _ = FederatedRound(context.Background(), reader, nil, "round:1", false)
	if view.Evaluation.State != "pass" || view.Promotion.State != "promoted" || view.Outcome.State != "promoted" {
		t.Fatalf("promoted stages: %+v", view)
	}
}

func TestFederatedRoundFailedAndUnfinishedRounds(t *testing.T) {
	for _, test := range []struct {
		name                   string
		edit                   func(*FederatedRoundSnapshot)
		aggregation, outcome   string
		explains, participantC string
	}{
		{"open", func(s *FederatedRoundSnapshot) { s.Record.Status, s.Aggregation = federated.RoundOpen, nil }, "pending", "open", "Aggregation runs only after the deadline", "awaiting"},
		{"closed without aggregation", func(s *FederatedRoundSnapshot) { s.Aggregation = nil }, "not-run", "not-run", "no aggregation has been recorded", "dropped"},
		{"cancelled", func(s *FederatedRoundSnapshot) { s.Record.Status, s.Aggregation = federated.RoundCancelled, nil }, "failed", "failed", "cancelled the round", "dropped"},
		{"insufficient participants", func(s *FederatedRoundSnapshot) {
			s.Aggregation = &federated.AggregationRecord{Status: federated.AggregationFailed, FailureReason: "insufficient_participants"}
		}, "failed", "failed", "minimum of 2 participants", "dropped"},
		{"no updates", func(s *FederatedRoundSnapshot) {
			s.Updates, s.Aggregation = nil, &federated.AggregationRecord{Status: federated.AggregationFailed, FailureReason: "no_updates"}
		}, "failed", "failed", "no accepted updates", "dropped"},
	} {
		snapshot := federatedSnapshot()
		test.edit(&snapshot)
		view, status, err := FederatedRound(context.Background(), &fakeFederated{snapshot: snapshot}, nil, "round:1", true)
		if err != nil || status != 200 || view.Aggregation.State != test.aggregation || view.Outcome.State != test.outcome ||
			view.Evaluation.State != "none" || view.Promotion.State != "none" || view.Artifact.State != "none" || view.ArtifactURL != "" {
			t.Fatalf("%s: %d %v agg=%s outcome=%s eval=%s promo=%s", test.name, status, err, view.Aggregation.State, view.Outcome.State, view.Evaluation.State, view.Promotion.State)
		}
		for _, p := range view.Participants {
			if p.DeviceID == "device:c" && p.State != test.participantC {
				t.Fatalf("%s: device:c is %s, want %s", test.name, p.State, test.participantC)
			}
		}
		if body := renderFederated(t, Page{FederatedRound: view}, status); !strings.Contains(body, test.explains) || strings.Contains(body, "Download candidate artifact") {
			t.Fatalf("%s body:\n%s", test.name, body)
		}
	}
}

func TestFederatedRoundFailsClosed(t *testing.T) {
	for _, test := range []struct {
		name   string
		reader FederatedReader
		id     string
		query  url.Values
		status int
		state  string
		logged bool
	}{
		{"unknown round", &fakeFederated{roundErr: federated.ErrRoundNotFound}, "round:9", nil, 404, "not-found", false},
		{"denied evidence", &fakeFederated{roundErr: ErrFederatedEvidenceDenied, snapshot: federatedSnapshot()}, "round:1", nil, 502, "denied", false},
		{"store outage", &fakeFederated{roundErr: errors.New("down")}, "round:1", nil, 503, "error", true},
		{"not configured", nil, "round:1", nil, 503, "not-configured", false},
		{"bad id", &fakeFederated{}, "../x", nil, 400, "invalid", false},
		{"query", &fakeFederated{}, "round:1", url.Values{"x": {"1"}}, 400, "invalid", false},
	} {
		view, status, err := FederatedRound(context.Background(), test.reader, test.query, test.id, true)
		if status != test.status || view.State != test.state || (err != nil) != test.logged || view.Participants != nil || view.Metrics != nil || view.ArtifactURL != "" {
			t.Fatalf("%s: %d %s %v", test.name, status, view.State, err)
		}
		body := renderFederated(t, Page{FederatedRound: view}, status)
		if strings.Contains(body, "candidate:round:1") || strings.Contains(body, "device:a") {
			t.Fatalf("%s leaked round evidence:\n%s", test.name, body)
		}
		if test.state == "denied" && !strings.Contains(body, "Evidence denied") {
			t.Fatalf("%s: denied state not explained", test.name)
		}
	}
}

func TestIsFederatedPath(t *testing.T) {
	for path, want := range map[string]bool{"/console/federated": true, "/console/federated/round:1": true,
		"/console/federated/": false, "/console/federated/a/b": false, "/console/federatedx": false} {
		if got := IsFederatedPath(path); got != want {
			t.Fatalf("IsFederatedPath(%q) = %v", path, got)
		}
	}
}
