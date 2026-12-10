package assistant

import (
	"context"
	"encoding/json"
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
