package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// feedbackDeferral is how long "Not now", or a prompt nobody answered, keeps
// the same question away from this device.
const feedbackDeferral = 4 * time.Hour

const (
	// feedbackOpen is longer than any helper keeps its prompt open.
	feedbackOpen  = 20 * time.Minute
	feedbackRetry = 5 * time.Minute
)

// feedbackBridgeRequest is what a user's desktop helper may send. Empty asks
// whether to show the prompt. The helper never sees or chooses identifiers.
type feedbackBridgeRequest struct {
	Rating int    `json:"rating,omitempty"`
	Issue  string `json:"issue,omitempty"`
	Later  bool   `json:"later,omitempty"`
}

func (r feedbackBridgeRequest) valid() bool {
	if r.Later {
		return r.Rating == 0 && r.Issue == ""
	}
	if r.Rating == 0 {
		return r.Issue == ""
	}
	return r.Rating >= 1 && r.Rating <= 5 && (r.Issue == "" || slices.Contains(contracts.FeedbackIssues, r.Issue))
}

// feedbackPrompter decides when users are asked, and delivers their answers.
// It keeps its state in memory: after a restart an unanswered question may
// appear again, and nothing about a user is written to disk.
type feedbackPrompter struct {
	call func(ctx context.Context, path string, payload []byte) (int, []byte, bool)
	now  func() time.Time

	mu          sync.Mutex
	shown       *contracts.PerformanceFeedbackAskV1
	shownUntil  time.Time
	unsent      *contracts.PerformanceFeedbackAnswerV1
	unsentUntil time.Time
	deferred    map[string]time.Time // schedule ID to the end of its deferral
}

func newFeedbackPrompter(call func(context.Context, string, []byte) (int, []byte, bool)) *feedbackPrompter {
	return &feedbackPrompter{call: call, now: time.Now, deferred: map[string]time.Time{}}
}

const feedbackPath = "/v1/performance-feedback"

func (p *feedbackPrompter) handle(ctx context.Context, in feedbackBridgeRequest) surveyBridgeReply {
	if !in.valid() {
		return surveyBridgeReply{Status: "invalid"}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case in.Later:
		if p.shown != nil {
			p.deferred[p.shown.ScheduleID] = p.now().Add(feedbackDeferral)
			p.shown = nil
		}
		return surveyBridgeReply{Status: "accepted"}
	case in.Rating == 0:
		// One prompt at a time, so two users of a shared computer are not
		// both asked and an answer always belongs to the open question.
		if p.shown != nil && p.now().Before(p.shownUntil) {
			return surveyBridgeReply{Status: "none"}
		}
		return surveyBridgeReply{Status: p.next(ctx)}
	}
	if p.shown == nil {
		return surveyBridgeReply{Status: "unavailable"}
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return surveyBridgeReply{Status: "retry"}
	}
	p.unsent = &contracts.PerformanceFeedbackAnswerV1{SchemaVersion: contracts.PerformanceFeedbackAnswerV1Version,
		ScheduleID: p.shown.ScheduleID, Round: p.shown.Round, AnswerID: hex.EncodeToString(id[:]), Rating: in.Rating, Issue: in.Issue}
	p.unsentUntil = p.shown.ClosesAt
	p.shown = nil
	// An answer that cannot leave now is sent by retry, or before the next question.
	p.deliver(ctx)
	return surveyBridgeReply{Status: "accepted"}
}

// deliver reports whether no answer is left waiting.
func (p *feedbackPrompter) deliver(ctx context.Context) bool {
	if p.unsent == nil {
		return true
	}
	if p.now().Before(p.unsentUntil) {
		payload, err := json.Marshal(p.unsent)
		if err != nil {
			return false
		}
		code, _, ok := p.call(ctx, feedbackPath, payload)
		// The controller stored it, already had one, or will never take it.
		if !ok || !slices.Contains([]int{http.StatusCreated, http.StatusNoContent, http.StatusConflict, http.StatusNotFound, http.StatusBadRequest}, code) {
			return false
		}
	}
	p.unsent = nil
	return true
}

// retry sends an answer that was given offline, without waiting for the next
// time a user is signed in.
func (p *feedbackPrompter) retry(ctx context.Context) {
	ticker := time.NewTicker(feedbackRetry)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			call, stop := context.WithTimeout(ctx, 8*time.Second)
			p.mu.Lock()
			p.deliver(call)
			p.mu.Unlock()
			stop()
		}
	}
}

func (p *feedbackPrompter) next(ctx context.Context) string {
	if !p.deliver(ctx) {
		return "none"
	}
	code, body, ok := p.call(ctx, feedbackPath, nil)
	// An older controller answers 404: there is nothing to ask.
	if !ok || code != http.StatusOK {
		return "none"
	}
	var list contracts.PerformanceFeedbackAsksV1
	if json.Unmarshal(body, &list) != nil || list.Validate() != nil {
		return "none"
	}
	now := p.now()
	for _, ask := range list.Asks {
		if ask.DueAt(now.Local()) && !now.Before(p.deferred[ask.ScheduleID]) {
			p.shown, p.shownUntil = &ask, now.Add(feedbackOpen)
			return "ask"
		}
	}
	return "none"
}
