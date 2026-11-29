package controller

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net/url"
	"testing"
	"time"

	webconsole "github.com/i-got-this-faa/device-audit/apps/web-console"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/federated"
)

// WEB04 #49 at the repository boundary with real PostgreSQL: the console
// reads the stored round, update, aggregation, evaluation and promotion
// records and keeps each stage separate.

func TestConsoleFederatedRoundsShowEachStageSeparately(t *testing.T) {
	b := newRoundBed(t)
	ctx := context.Background()
	reader := b.repo.ConsoleFederated()
	weights := []float64{1, 2, 3, 4, 5, 6}

	// A round where a and b submit, c is admitted but never submits, and d is
	// ineligible. Its candidate fails held-out evaluation and is rejected.
	rejected := b.round("round:console:rejected")
	rejected.Participants = append(rejected.Participants, contracts.FederatedParticipantV1{DeviceID: b.devices[2].id, SigningKeyID: b.devices[2].keyID, Eligibility: "eligible"})
	if _, _, err := b.repo.OpenRound(ctx, rejected, b.actor); err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.repo.AcceptParticipant(ctx, rejected.RoundID, b.devices[2].id, b.devices[2].keyID); err != nil {
		t.Fatal(err)
	}
	now := b.clock.Now()
	for i, samples := range []uint32{10, 30} {
		u := signFederatedUpdate(t, b.repo.deploymentID, b.devices[i], rejected, 2, now, now.Add(time.Hour), weights, samples)
		if _, _, err := b.repo.AcceptUpdate(ctx, u); err != nil {
			t.Fatal(err)
		}
	}

	// While open, nothing past the round is shown.
	snapshot, err := reader.FederatedRound(ctx, rejected.RoundID)
	if err != nil || snapshot.Aggregation != nil || snapshot.Evaluation != nil || snapshot.Promotion != nil || len(snapshot.Updates) != 2 {
		t.Fatalf("open snapshot = %+v, err=%v", snapshot, err)
	}
	view, status, err := webconsole.FederatedRound(ctx, reader, url.Values{}, rejected.RoundID, false)
	if err != nil || status != 200 || view.Outcome.State != "open" || view.Aggregation.State != "pending" || participantState(view, "device:c") != "awaiting" {
		t.Fatalf("open view = %+v status=%d err=%v", view, status, err)
	}

	b.clock.Advance(time.Hour)
	agg, _, err := b.repo.AggregateRound(ctx, rejected.RoundID, b.publisher, b.actor)
	if err != nil || agg.Status != federated.AggregationSucceeded {
		t.Fatalf("aggregate = %+v, err=%v", agg, err)
	}
	view, _, err = webconsole.FederatedRound(ctx, reader, url.Values{}, rejected.RoundID, false)
	if err != nil || view.Aggregation.State != "succeeded" || view.Evaluation.State != "none" || view.Promotion.State != "undecided" ||
		view.Outcome.State != "candidate" || view.CandidateModelSHA256 != agg.CandidateModelSHA256 || view.TotalSamples != 40 {
		t.Fatalf("aggregated view = %+v err=%v", view, err)
	}

	candidate, _, err := b.repo.ModelArtifactBytes(ctx, agg.CandidateModelVersion)
	if err != nil {
		t.Fatal(err)
	}
	report, reportSHA := reportWith(t, candidate, func(_ map[string]any, metrics map[string]any) {
		metrics["brier_skill_vs_prevalence"] = metric(-0.4, -0.6, -0.2)
		metrics["calibration_slope"] = metric(0.4, 0.3, 0.5)
	})
	actor := contracts.ModelActorV1(b.actor)
	if _, _, err := b.repo.PutModelEvaluation(ctx, signEvaluation(candidate, report, b.publisher), b.publisher.Public().(ed25519.PublicKey), actor); err != nil {
		t.Fatal(err)
	}
	view, _, err = webconsole.FederatedRound(ctx, reader, url.Values{}, rejected.RoundID, false)
	if err != nil || view.Evaluation.State != "fail" || view.EvaluationSHA256 != reportSHA || len(view.Metrics) == 0 ||
		view.Promotion.State != "undecided" || view.Outcome.State != "candidate" {
		t.Fatalf("evaluated view = %+v err=%v", view, err)
	}
	promotion, _, err := b.repo.PromoteModel(ctx, promotionRequestFor(candidate, reportSHA), actor)
	if err != nil || promotion.Outcome != contracts.ModelPromotionRejected {
		t.Fatalf("promotion = %+v err=%v", promotion, err)
	}

	view, _, err = webconsole.FederatedRound(ctx, reader, url.Values{}, rejected.RoundID, false)
	if err != nil || view.Promotion.State != "rejected" || view.Outcome.State != "rejected" || view.Artifact.State != "denied" || view.ArtifactURL != "" ||
		view.DecidedBy != b.actor.Subject || len(view.PromotionReasons) == 0 {
		t.Fatalf("rejected view = %+v err=%v", view, err)
	}
	rejectedView := view
	for device, want := range map[string]string{"device:a": "aggregated", "device:b": "aggregated", "device:c": "dropped", "device:d": "ineligible"} {
		if got := participantState(view, device); got != want {
			t.Fatalf("%s state = %q, want %q", device, got, want)
		}
	}
	if view.Dropped != 1 {
		t.Fatalf("dropped = %d, want 1", view.Dropped)
	}
	admin, _, err := webconsole.FederatedRound(ctx, reader, url.Values{}, rejected.RoundID, true)
	if err != nil || admin.Artifact.State != "available" || admin.ArtifactURL != "/console/api/models/"+url.PathEscape(agg.CandidateModelVersion)+"/artifact" {
		t.Fatalf("admin artifact = %+v err=%v", admin.Artifact, err)
	}

	// A round that ends with one update fails for too few participants.
	b.clock.Advance(time.Minute)
	short := b.round("round:console:short")
	if _, _, err := b.repo.OpenRound(ctx, short, b.actor); err != nil {
		t.Fatal(err)
	}
	now = b.clock.Now()
	if _, _, err := b.repo.AcceptUpdate(ctx, signFederatedUpdate(t, b.repo.deploymentID, b.devices[0], short, 3, now, now.Add(time.Hour), weights, 12)); err != nil {
		t.Fatal(err)
	}
	b.clock.Advance(time.Hour)
	if _, _, err := b.repo.AggregateRound(ctx, short.RoundID, b.publisher, b.actor); !errors.Is(err, federated.ErrInsufficientParticipants) {
		t.Fatalf("short round aggregation err=%v", err)
	}
	view, _, err = webconsole.FederatedRound(ctx, reader, url.Values{}, short.RoundID, true)
	if err != nil || view.Aggregation.State != "failed" || view.Outcome.State != "failed" || view.Evaluation.State != "none" ||
		view.Promotion.State != "none" || view.Artifact.State != "none" || participantState(view, "device:a") != "update" || participantState(view, "device:b") != "dropped" {
		t.Fatalf("short round view = %+v err=%v", view, err)
	}

	// A cancelled round has no aggregation and says so.
	b.clock.Advance(time.Minute)
	cancelled := b.round("round:console:cancelled")
	if _, _, err := b.repo.OpenRound(ctx, cancelled, b.actor); err != nil {
		t.Fatal(err)
	}
	if _, err := b.repo.CancelRound(ctx, cancelled.RoundID, b.actor); err != nil {
		t.Fatal(err)
	}
	view, _, err = webconsole.FederatedRound(ctx, reader, url.Values{}, cancelled.RoundID, false)
	if err != nil || view.Status != string(federated.RoundCancelled) || view.Aggregation.State != "failed" || view.Outcome.State != "failed" ||
		len(view.Transitions) != 2 || view.Transitions[1].By != b.actor.Subject {
		t.Fatalf("cancelled view = %+v err=%v", view, err)
	}

	// Rounds list newest first and page by cursor.
	page, next, err := reader.FederatedRounds(ctx, "", 2)
	if err != nil || len(page) != 2 || page[0].RoundID != cancelled.RoundID || page[1].RoundID != short.RoundID || next != short.RoundID {
		t.Fatalf("first page = %+v next=%q err=%v", page, next, err)
	}
	page, next, err = reader.FederatedRounds(ctx, next, 2)
	if err != nil || len(page) != 1 || page[0].RoundID != rejected.RoundID || next != "" || page[0].Listed != 4 || page[0].Admitted != 3 {
		t.Fatalf("second page = %+v next=%q err=%v", page, next, err)
	}
	for _, cursor := range []string{"round:console:unknown", "bad cursor"} {
		if _, _, err := reader.FederatedRounds(ctx, cursor, 2); !errors.Is(err, webconsole.ErrFederatedCursorInvalid) {
			t.Fatalf("cursor %q err=%v", cursor, err)
		}
	}
	list, status, err := webconsole.FederatedRounds(ctx, reader, url.Values{})
	if err != nil || status != 200 || list.State != "ready" || len(list.Rounds) != 3 || list.NextURL != "" {
		t.Fatalf("list view = %+v status=%d err=%v", list, status, err)
	}
	if _, err := reader.FederatedRound(ctx, "round:console:missing"); !errors.Is(err, federated.ErrRoundNotFound) {
		t.Fatalf("missing round err=%v", err)
	}

	// The same records read after a restart give the same page.
	restarted, err := NewPostgresRepository(ctx, b.db, RepositoryConfig{DeploymentID: b.repo.deploymentID, Now: b.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	again, _, err := webconsole.FederatedRound(ctx, restarted.ConsoleFederated(), url.Values{}, rejected.RoundID, false)
	if err != nil || again.Outcome != rejectedView.Outcome || len(again.Participants) != len(rejectedView.Participants) || again.EvaluationSHA256 != reportSHA {
		t.Fatalf("restarted view = %+v err=%v", again, err)
	}

	// A stored aggregation that fails its integrity check denies the whole round.
	if _, err := b.db.Exec(`ALTER TABLE federated_aggregations DISABLE TRIGGER federated_aggregations_immutable`); err != nil {
		t.Fatal(err)
	}
	if _, err := b.db.Exec(`UPDATE federated_aggregations SET participants = jsonb_set(participants, '{0,sample_count}', '99'::jsonb) WHERE round_id=$1`, rejected.RoundID); err != nil {
		t.Fatal(err)
	}
	if _, err := b.db.Exec(`ALTER TABLE federated_aggregations ENABLE TRIGGER federated_aggregations_immutable`); err != nil {
		t.Fatal(err)
	}
	if _, err := reader.FederatedRound(ctx, rejected.RoundID); !errors.Is(err, webconsole.ErrFederatedEvidenceDenied) {
		t.Fatalf("corrupt aggregation err=%v", err)
	}
	denied, status, err := webconsole.FederatedRound(ctx, reader, url.Values{}, rejected.RoundID, true)
	if err != nil || status != 502 || denied.State != "denied" || len(denied.Metrics) != 0 || denied.Promotion.State != "" {
		t.Fatalf("denied view = %+v status=%d err=%v", denied, status, err)
	}
}

func participantState(view *webconsole.FederatedRoundView, device string) string {
	for _, p := range view.Participants {
		if p.DeviceID == device {
			return p.State
		}
	}
	return ""
}
