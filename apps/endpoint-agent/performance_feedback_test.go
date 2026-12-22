package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

func TestFeedbackPrompter(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.Local)
	id := func(c string) string { return strings.Repeat(c, 32) }
	asks := []contracts.PerformanceFeedbackAskV1{
		{ScheduleID: id("a"), Round: 3, ClosesAt: now.Add(24 * time.Hour), Times: []string{"15:00"}},
		{ScheduleID: id("b"), Round: 1, ClosesAt: now.Add(24 * time.Hour), Times: []string{}},
	}
	var sent []contracts.PerformanceFeedbackAnswerV1
	online, answerCode := true, 201
	p := newFeedbackPrompter(func(_ context.Context, path string, payload []byte) (int, []byte, bool) {
		if path != feedbackPath {
			t.Fatalf("path %q", path)
		}
		if !online {
			return 0, nil, false
		}
		if payload == nil {
			body, _ := json.Marshal(contracts.PerformanceFeedbackAsksV1{SchemaVersion: contracts.PerformanceFeedbackAsksV1Version, Asks: asks})
			return 200, body, true
		}
		var a contracts.PerformanceFeedbackAnswerV1
		if json.Unmarshal(payload, &a) != nil || a.Validate() != nil {
			t.Fatalf("payload %s", payload)
		}
		sent = append(sent, a)
		return answerCode, nil, true
	})
	p.now = func() time.Time { return now }
	do := func(in feedbackBridgeRequest, want string) {
		t.Helper()
		if got := p.handle(t.Context(), in); got.Status != want {
			t.Fatalf("%+v: %q want %q", in, got.Status, want)
		}
	}

	do(feedbackBridgeRequest{Rating: 4}, "unavailable") // nothing was asked
	do(feedbackBridgeRequest{Rating: 9}, "invalid")
	do(feedbackBridgeRequest{Rating: 2, Issue: "free text"}, "invalid")
	do(feedbackBridgeRequest{Rating: 2, Later: true}, "invalid")

	// The first ask is set for 15:00, so the second one is shown.
	do(feedbackBridgeRequest{}, "ask")
	// A second user is not asked while the first one's prompt is open. A
	// prompt that never reports back does not block for good.
	do(feedbackBridgeRequest{}, "none")
	now = now.Add(feedbackOpen)
	do(feedbackBridgeRequest{}, "ask")
	now = now.Add(-feedbackOpen)
	do(feedbackBridgeRequest{Later: true}, "accepted")
	do(feedbackBridgeRequest{}, "none")
	// "Not now" for one schedule does not hold back another.
	now = now.Add(3*time.Hour + 5*time.Minute)
	do(feedbackBridgeRequest{}, "ask")

	// An answer given offline is delivered before the next question, once.
	online = false
	do(feedbackBridgeRequest{Rating: 2, Issue: "freezes"}, "accepted")
	do(feedbackBridgeRequest{}, "none")
	online = true
	asks = asks[1:]
	do(feedbackBridgeRequest{}, "none")
	if len(sent) != 1 || sent[0].ScheduleID != id("a") || sent[0].Round != 3 || sent[0].Rating != 2 || sent[0].Issue != "freezes" {
		t.Fatalf("sent=%+v", sent)
	}
	now = now.Add(time.Hour)
	do(feedbackBridgeRequest{}, "ask")
	// Another user answered first: drop this answer instead of retrying.
	answerCode = 409
	do(feedbackBridgeRequest{Rating: 5}, "accepted")
	do(feedbackBridgeRequest{}, "ask")
	if len(sent) != 2 || sent[1].AnswerID == sent[0].AnswerID {
		t.Fatalf("sent=%+v", sent)
	}
}
