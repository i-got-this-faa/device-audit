package main

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/peripherals"
)

func TestSurveyBridgeStatusMapping(t *testing.T) {
	open := `{"survey_id":"` + strings.Repeat("a", 32) + `","opens_at":"2026-12-01T00:00:00Z","closes_at":"2026-12-03T00:00:00Z","quiet_from":21,"quiet_until":7,"defer_hours":4}`
	for _, tc := range []struct {
		submit bool
		code   int
		body   string
		want   string
	}{
		{false, 200, open, "open"},
		{false, 200, strings.Replace(open, `"quiet_until":7,`, "", 1), "retry"},
		{false, 200, strings.Replace(open, `"defer_hours":4`, `"defer_hours":99`, 1), "retry"},
		{false, 200, open + `{}`, "retry"},
		{false, 204, "", "none"},
		{false, 201, "", "retry"},
		{true, 200, open, "retry"},
		{true, 201, "", "accepted"},
		// An identical retry is acknowledged so the helper drops its copy.
		{true, 204, "", "accepted"},
		// Another account on a shared workstation answered first.
		{true, 409, "", "unavailable"},
		{true, 404, "", "unavailable"},
		{true, 400, "", "invalid"},
		{true, 503, "", "retry"},
		{true, 403, "", "retry"},
	} {
		got := surveyBridgeStatus(tc.submit, tc.code, strings.NewReader(tc.body))
		if got.Status != tc.want {
			t.Errorf("submit=%t code=%d: got %q want %q", tc.submit, tc.code, got.Status, tc.want)
		}
		if tc.want == "open" && (got.Assignment == nil || *got.Assignment.QuietFrom != 21 || got.Assignment.DeferHours != 4) {
			t.Errorf("assignment settings not passed to helper: %+v", got.Assignment)
		}
	}
}

func TestSurveyBridgeRejectsUnknownFieldsAndRateLimits(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	seen := make(chan surveyBridgeRequest, 4)
	stop := servePeripheralSurveyBridge(context.Background(), listener, func(_ context.Context, in surveyBridgeRequest) surveyBridgeReply {
		seen <- in
		return surveyBridgeReply{Status: "accepted"}
	})
	defer stop()
	call := func(line string) (surveyBridgeReply, bool) {
		t.Helper()
		conn, err := net.DialTimeout("tcp", listener.Addr().String(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := conn.Write([]byte(line + "\n")); err != nil {
			t.Fatal(err)
		}
		var out surveyBridgeReply
		reply, err := bufio.NewReader(conn).ReadBytes('\n')
		if err != nil {
			return out, false
		}
		return out, json.Unmarshal(reply, &out) == nil
	}
	submit := `{"submit":{"schema_version":"` + peripherals.SubmissionV2Version + `","survey_id":"` + strings.Repeat("a", 32) +
		`","response_id":"` + strings.Repeat("b", 32) + `","monitor":"not_working","monitor_observed":"today","keyboard":"working","mouse":"not_sure"}}`
	// A helper cannot choose the device: an extra field closes the connection
	// without reaching the controller.
	if _, ok := call(strings.Replace(submit, `"mouse"`, `"device_id":"endpoint:other","mouse"`, 1)); ok {
		t.Fatal("bridge answered a request carrying device_id")
	}
	if got, ok := call(submit); !ok || got.Status != "accepted" {
		t.Fatalf("submission reply=%+v ok=%t", got, ok)
	}
	if in := <-seen; in.Submit == nil || in.Submit.MonitorObserved != peripherals.ObservedToday || in.Submit.Validate() != nil {
		t.Fatalf("bridge forwarded %+v", in.Submit)
	}
	if got, ok := call(`{}`); !ok || got.Status != "retry" {
		t.Fatalf("second request within two seconds=%+v ok=%t", got, ok)
	}
	select {
	case in := <-seen:
		t.Fatalf("rate-limited request reached the controller: %+v", in)
	default:
	}
}
