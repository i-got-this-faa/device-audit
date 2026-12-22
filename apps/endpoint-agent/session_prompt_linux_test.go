package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"
)

func TestSessionPrompt(t *testing.T) {
	for name, tc := range map[string]struct {
		tools   []string
		replies map[string]string // tool to output; a missing tool call fails
		notify  int
		want    feedbackBridgeRequest
		silent  bool
	}{
		"rates well":      {tools: []string{"notify-send", "zenity"}, replies: map[string]string{"notify-send": "rate", "zenity": "Fast"}, want: feedbackBridgeRequest{Rating: 4}},
		"rates badly":     {tools: []string{"notify-send", "kdialog"}, replies: map[string]string{"notify-send": "rate", "kdialog": "4"}, want: feedbackBridgeRequest{Rating: 1, Issue: "network"}},
		"dismissed":       {tools: []string{"notify-send", "zenity"}, replies: map[string]string{"notify-send": ""}, want: feedbackBridgeRequest{Later: true}},
		"not now":         {tools: []string{"notify-send", "zenity"}, replies: map[string]string{"notify-send": "later"}, want: feedbackBridgeRequest{Later: true}},
		"old notify-send": {tools: []string{"notify-send", "zenity"}, notify: 1, replies: map[string]string{"notify-send": "", "zenity": "Very fast"}, want: feedbackBridgeRequest{Rating: 5}},
		"nothing chosen":  {tools: []string{"zenity"}, replies: map[string]string{"zenity": ""}, want: feedbackBridgeRequest{Later: true}},
		"no way to ask":   {tools: []string{"notify-send"}, silent: true},
	} {
		t.Run(name, func(t *testing.T) {
			var calls []feedbackBridgeRequest
			sessionPrompt{
				bridge: func(in feedbackBridgeRequest) string {
					calls = append(calls, in)
					if len(calls) == 1 {
						return "ask"
					}
					if len(calls) == 2 {
						return "retry"
					}
					return "accepted"
				},
				have: func(tool string) bool { return slices.Contains(tc.tools, tool) },
				run: func(_ context.Context, tool string, _ ...string) (string, int) {
					out, ok := tc.replies[tool]
					if !ok {
						t.Fatalf("ran %s", tool)
					}
					if tool == "notify-send" {
						return out, tc.notify
					}
					return out, 0
				},
				pause: func(time.Duration) {},
			}.show(t.Context())
			if tc.silent {
				if len(calls) != 0 {
					t.Fatalf("calls=%+v", calls)
				}
				return
			}
			if len(calls) != 3 || calls[0] != (feedbackBridgeRequest{}) || calls[1] != tc.want || calls[2] != tc.want {
				t.Fatalf("calls=%+v want %+v", calls, tc.want)
			}
		})
	}
}

func TestDaemonBridgeServesOnlyLoggedInUsers(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root is never a desktop user")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	saved := loginState
	loginState = t.TempDir()
	defer func() { loginState = saved }()
	login := func(name, state string) {
		t.Helper()
		path := filepath.Join(loginState, name)
		if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0755), os.WriteFile(path, []byte(state), 0644)); err != nil {
			t.Fatal(err)
		}
	}
	uid := strconv.Itoa(os.Geteuid())
	stop, err := startDaemonSurveyBridge(t.Context(), dir, func(_ context.Context, in surveyBridgeRequest) surveyBridgeReply {
		if in.Feedback == nil {
			return surveyBridgeReply{Status: "none"}
		}
		return surveyBridgeReply{Status: "ask"}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	socket := filepath.Join(dir, "submit.sock")
	if got := callSessionBridge(socket, feedbackBridgeRequest{}); got != "retry" {
		t.Fatalf("a user without a session got %q", got)
	}
	for name, session := range map[string]string{
		"ssh":        "ACTIVE=1\nREMOTE=1\nTYPE=tty\n",
		"background": "ACTIVE=0\nTYPE=wayland\nSEAT=seat0\n",
		"lingering":  "",
	} {
		login("sessions/1", session)
		login("users/"+uid, map[bool]string{true: "STATE=lingering\nSESSIONS=\n", false: "SESSIONS=1\n"}[session == ""])
		if atDesktop(uid) {
			t.Fatalf("%s session counted as a desktop", name)
		}
	}
	login("users/"+uid, "SESSIONS=1\n")
	login("sessions/1", "ACTIVE=1\nREMOTE=1\nTYPE=x11\n")
	if !atDesktop(uid) {
		t.Fatal("refused a remote desktop")
	}
	login("sessions/1", "ACTIVE=1\nTYPE=unspecified\nCLASS=manager\n")
	login("sessions/3", "ACTIVE=1\nTYPE=tty\nSEAT=seat0\n")
	login("users/"+uid, "SESSIONS=1 3\n")
	if got := callSessionBridge(socket, feedbackBridgeRequest{}); got != "ask" {
		t.Fatalf("a logged-in user got %q", got)
	}
	if _, err := startDaemonSurveyBridge(t.Context(), dir, nil); err == nil {
		t.Fatal("a second daemon took over the socket")
	}
	if err := os.Chmod(dir, 0777); err != nil {
		t.Fatal(err)
	}
	if _, err := startDaemonSurveyBridge(t.Context(), dir, nil); err == nil {
		t.Fatal("accepted a directory others can write")
	}
}
