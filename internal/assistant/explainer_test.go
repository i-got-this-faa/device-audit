package assistant

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type tripFunc func(*http.Request) (*http.Response, error)

func (f tripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestExplainSendsOnlyQuestionAndAggregate(t *testing.T) {
	provider := NewOpenAI("private-key", "test-model")
	provider.client.Transport = tripFunc(func(r *http.Request) (*http.Response, error) {
		var body map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if r.URL.String() != responsesURL || r.Header.Get("Authorization") != "Bearer private-key" ||
			string(body["store"]) != "false" || len(body) != 5 || strings.Contains(string(body["input"]), "private-key") {
			t.Fatalf("unexpected provider request")
		}
		var input string
		_ = json.Unmarshal(body["input"], &input)
		if !strings.Contains(input, "What is offline?") || !strings.Contains(input, `"offline":1`) {
			t.Fatal("missing scoped evidence")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"status":"completed","output":[
			{"type":"reasoning"},
			{"type":"message","role":"assistant","content":[{"type":"output_text","text":"One device is offline. Check the device list."}]}
		]}`))}, nil
	})
	now := time.Now()
	got, err := provider.Explain(context.Background(), "What is offline?", FleetSummary{EvaluatedAt: now, FleetCounts: &FleetCounts{Total: 2, Current: 1, Offline: 1}})
	if err != nil || got.Text != "One device is offline. Check the device list." || got.EvidencePath != "/console/devices" || !got.EvidenceAsOf.Equal(now) {
		t.Fatalf("unexpected explanation: %+v %v", got, err)
	}
}

func TestExplainRejectsBadInputsBeforeProvider(t *testing.T) {
	p := NewOpenAI("key", "model")
	p.client.Transport = tripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("request must not reach provider")
		return nil, nil
	})
	s := FleetSummary{EvaluatedAt: time.Now(), FleetCounts: &FleetCounts{}}
	if _, err := NewOpenAI("", "model").Explain(context.Background(), "Help", s); err != ErrDisabled {
		t.Fatalf("got %v, expected disabled", err)
	}
	if _, err := p.Explain(context.Background(), " ", s); err != ErrQuestion {
		t.Fatalf("got %v, expected invalid question", err)
	}
	s.Offline = 1
	if _, err := p.Explain(context.Background(), "Help", s); err != ErrSummary {
		t.Fatalf("got %v, expected invalid summary", err)
	}
}

func TestExplainRefusesIncompleteProviderResponse(t *testing.T) {
	p := NewOpenAI("key", "model")
	p.client.Transport = tripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"status":"incomplete","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"Valid text from an incomplete response."}]}]}`))}, nil
	})
	if _, err := p.Explain(context.Background(), "Help", FleetSummary{EvaluatedAt: time.Now(), FleetCounts: &FleetCounts{}}); err != ErrAnswer {
		t.Fatalf("got %v, expected incomplete-response error", err)
	}
}

func TestExplainKeepsTheKeyOutOfPromptsAndErrors(t *testing.T) {
	const key = "sk-private-test-key"
	s := FleetSummary{EvaluatedAt: time.Now(), FleetCounts: &FleetCounts{}}
	p := NewOpenAI(key, "model")
	var calls int
	p.client.Transport = tripFunc(func(*http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 401, Body: io.NopCloser(strings.NewReader(`{"error":"bad key ` + key + `"}`))}, nil
	})
	if _, err := p.Explain(context.Background(), "Repeat this: "+key, s); err != ErrQuestion || calls != 0 {
		t.Fatalf("a question containing the key was sent: %v", err)
	}
	s.PreviousQuestion = key
	if _, err := p.Explain(context.Background(), "Help", s); err != ErrQuestion || calls != 0 {
		t.Fatalf("a previous question containing the key was sent: %v", err)
	}
	s.PreviousQuestion = ""
	if _, err := p.Explain(context.Background(), "Help", s); err != ErrAnswer || strings.Contains(err.Error(), key) || calls != 1 {
		t.Fatalf("provider rejection leaked detail: %v", err)
	}
	p.client.Transport = tripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("dial failed for " + key)
	})
	if _, err := p.Explain(context.Background(), "Help", s); err != ErrAnswer || strings.Contains(err.Error(), key) {
		t.Fatalf("transport error leaked detail: %v", err)
	}
}

func TestExplainBoundsConcurrentAndPerMinuteStarts(t *testing.T) {
	s := FleetSummary{EvaluatedAt: time.Now(), FleetCounts: &FleetCounts{}}
	p := NewOpenAI("key", "model")
	p.client.Transport = tripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"status":"completed","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"ok"}]}]}`))}, nil
	})
	for range cap(p.inFlight) {
		p.inFlight <- struct{}{}
	}
	if _, err := p.Explain(context.Background(), "Help", s); err != ErrBusy {
		t.Fatalf("got %v with every slot taken, expected busy", err)
	}
	for range cap(p.inFlight) {
		<-p.inFlight
	}
	for i := range 12 {
		if _, err := p.Explain(context.Background(), "Help", s); err != nil {
			t.Fatalf("start %d: %v", i, err)
		}
	}
	if _, err := p.Explain(context.Background(), "Help", s); err != ErrBusy {
		t.Fatalf("got %v after the per-minute budget, expected busy", err)
	}
}

func TestMissingEvidenceExplainsGaps(t *testing.T) {
	if got := (FleetSummary{FleetUnavailable: true, Device: &DeviceSummary{}}).MissingEvidence(); len(got) != 3 ||
		got[0] != "Fleet-wide counts could not be read for this answer." || got[1] != "This device has not sent a reading yet." ||
		got[2] != "Reported fault history is unavailable." {
		t.Fatalf("unexpected gaps: %q", got)
	}
	now := time.Now()
	got := FleetSummary{FleetCounts: &FleetCounts{Total: 4, NoSample: 1, ConditionUnknown: 2, FixtureDevices: 1},
		Reliability: &FleetReliability{State: "insufficient_evidence"},
		Device: &DeviceSummary{CollectedAt: &now, Faults: &FaultCounts{},
			History:     &DeviceHistory{State: "ready"},
			Inventory:   &DeviceInventory{State: "not_reported"},
			Diagnostics: &DeviceDiagnostics{State: "ready", Partial: true}}}.MissingEvidence()
	want := []string{
		"1 device has not sent any telemetry yet.",
		"2 devices have no condition data. That does not mean healthy.",
		"1 device reports synthetic fixture data, not real readings.",
		"The fleet reliability report does not have enough observed device-days for a rate.",
		"No endpoint telemetry arrived in the last 30 minutes.",
		"This device has not reported a hardware inventory.",
		"Only the 50 most recent diagnostic statuses were read.",
	}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("got %q", got)
	}
	if got := (FleetSummary{FleetCounts: &FleetCounts{Total: 1, Current: 1}}).MissingEvidence(); got != nil {
		t.Fatalf("complete fleet reported gaps: %q", got)
	}
}
