package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// notificationTime replaces the few seconds that some desktops show a
// notification by default. GNOME and KDE keep it in their list after that.
const notificationTime = 5 * time.Minute

const sessionPromptSocket = "/run/device-audit-survey/submit.sock"

var (
	feedbackRatings = []string{"Very fast", "Fast", "Okay", "Slow", "Very slow"} // ratings 5 to 1
	feedbackReasons = []struct{ issue, label string }{
		{"slow_start", "Slow to start or sign in"}, {"slow_apps", "Apps open or respond slowly"}, {"freezes", "It freezes or stops responding"},
		{"heat_or_noise", "It gets hot or loud"}, {"network", "Slow network or internet"}, {"", "Something else"},
	}
)

// sessionPrompt asks the user of this desktop session for a rating when the
// daemon says one is due. It runs as that user and reads no agent files.
type sessionPrompt struct {
	bridge func(feedbackBridgeRequest) string
	have   func(tool string) bool
	run    func(ctx context.Context, tool string, args ...string) (output string, code int)
	pause  func(time.Duration)
}

func runSessionPrompt(ctx context.Context) {
	if os.Geteuid() == 0 || os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
		return
	}
	sessionPrompt{
		bridge: func(in feedbackBridgeRequest) string { return callSessionBridge(sessionPromptSocket, in) },
		have:   func(tool string) bool { _, err := exec.LookPath(tool); return err == nil },
		run: func(ctx context.Context, tool string, args ...string) (string, int) {
			cmd := exec.CommandContext(ctx, tool, args...)
			// notify-send takes its notification down when it is interrupted.
			cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
			cmd.WaitDelay = 2 * time.Second
			out, err := cmd.Output()
			var exit *exec.ExitError
			switch {
			case errors.As(err, &exit):
				return strings.TrimSpace(string(out)), exit.ExitCode()
			case err != nil:
				return "", -1
			}
			return strings.TrimSpace(string(out)), 0
		},
		pause: time.Sleep,
	}.show(ctx)
}

func callSessionBridge(path string, in feedbackBridgeRequest) string {
	conn, err := net.DialTimeout("unix", path, 2*time.Second)
	if err != nil {
		return "retry"
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(9 * time.Second))
	line, err := json.Marshal(surveyBridgeRequest{Feedback: &in})
	if err != nil {
		return "retry"
	}
	if _, err := conn.Write(append(line, '\n')); err != nil {
		return "retry"
	}
	var reply surveyBridgeReply
	if json.NewDecoder(bufio.NewReader(io.LimitReader(conn, 2048))).Decode(&reply) != nil {
		return "retry"
	}
	return reply.Status
}

func (p sessionPrompt) show(ctx context.Context) {
	if !p.have("zenity") && !p.have("kdialog") || p.bridge(feedbackBridgeRequest{}) != "ask" {
		return
	}
	answer := p.ask(ctx)
	// The daemon serves one request every two seconds and gives way to
	// evidence, so it can ask for a retry.
	for range 5 {
		p.pause(3 * time.Second)
		if p.bridge(answer) != "retry" {
			return
		}
	}
}

func (p sessionPrompt) ask(ctx context.Context) feedbackBridgeRequest {
	later := feedbackBridgeRequest{Later: true}
	// A notification takes no focus. Only a user who wants to answer gets a
	// window. Older notify-send versions have no actions and exit with an
	// error; the window is then the first thing shown.
	if p.have("notify-send") {
		waiting, stop := context.WithTimeout(ctx, 10*time.Minute)
		choice, code := p.run(waiting, "notify-send", "--app-name=Device Audit", "--icon=computer", "--expire-time="+strconv.Itoa(int(notificationTime.Milliseconds())), "--action=rate=Rate", "--action=later=Not now",
			"How is this computer performing?", "One quick question from IT. The answer is linked to this computer, not your name.")
		expired := waiting.Err() != nil
		stop()
		if expired || code == 0 && choice != "rate" {
			return later
		}
	}
	index, ok := p.choose(ctx, "How is this computer performing today?\nThe answer is linked to this computer, not your name.", feedbackRatings)
	if !ok {
		return later
	}
	answer := feedbackBridgeRequest{Rating: len(feedbackRatings) - index}
	if answer.Rating <= 3 {
		labels := make([]string, len(feedbackReasons))
		for i, r := range feedbackReasons {
			labels[i] = r.label
		}
		// A user who closes this window has still given a rating.
		if index, ok := p.choose(ctx, "What got in the way most?", labels); ok {
			answer.Issue = feedbackReasons[index].issue
		}
	}
	return answer
}

// choose shows one list and returns the chosen index. Closing it, choosing
// nothing and running out of time all count as no answer.
func (p sessionPrompt) choose(ctx context.Context, question string, labels []string) (int, bool) {
	ctx, stop := context.WithTimeout(ctx, 4*time.Minute)
	defer stop()
	const title = "--title=Device Audit"
	if p.have("zenity") {
		args := []string{"--list", "--radiolist", "--hide-header", title, "--text=" + question, "--column=", "--column=", "--ok-label=Send", "--cancel-label=Not now", "--width=420", "--height=340"}
		for _, label := range labels {
			args = append(args, "FALSE", label)
		}
		chosen, code := p.run(ctx, "zenity", args...)
		if code == 0 {
			for i, label := range labels {
				if label == chosen {
					return i, true
				}
			}
		}
		return 0, false
	}
	args := []string{title, "--ok-label", "Send", "--cancel-label", "Not now", "--radiolist", question}
	for i, label := range labels {
		args = append(args, strconv.Itoa(i), label, "off")
	}
	chosen, code := p.run(ctx, "kdialog", args...)
	index, err := strconv.Atoi(chosen)
	return index, code == 0 && err == nil && index >= 0 && index < len(labels)
}
