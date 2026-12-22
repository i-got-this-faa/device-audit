package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/i-got-this-faa/device-audit/networking/mesh"
	"github.com/i-got-this-faa/device-audit/packages/peripherals"
)

// surveyBridgeRequest is one line from a desktop helper. Empty asks for an open
// peripheral survey.
type surveyBridgeRequest struct {
	Submit   *peripherals.Submission `json:"submit,omitempty"`
	Feedback *feedbackBridgeRequest  `json:"feedback,omitempty"`
}

type surveyBridgeReply struct {
	Status     string                  `json:"status"`
	Assignment *peripherals.Assignment `json:"assignment,omitempty"`
}

// sessionCall makes one mesh request for a desktop helper. It gives way to
// evidence delivery: ok is false when the transport is busy or unreachable.
func (s *meshEvidenceSender) sessionCall(ctx context.Context, path string, payload []byte) (code int, body []byte, ok bool) {
	if s.sessionReady != nil && !s.sessionReady() || !s.mu.TryLock() {
		return 0, nil, false
	}
	defer s.mu.Unlock()
	if ctx.Err() != nil || s.connect(ctx) != nil {
		return 0, nil, false
	}
	defer func() {
		if ctx.Err() != nil {
			s.resetOnRetry(errDeliveryRetry)
		}
	}()
	method := http.MethodGet
	if payload != nil {
		method = http.MethodPost
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://"+mesh.ApplicationHost+path, bytes.NewReader(payload))
	if err != nil {
		return 0, nil, false
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := s.client.HTTPClient().Do(req)
	if err != nil {
		s.resetOnRetry(errDeliveryRetry)
		return 0, nil, false
	}
	defer resp.Body.Close()
	body, err = io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	return resp.StatusCode, body, err == nil
}

// sessionBridge routes one helper request. Peripheral surveys stay opt-in.
func sessionBridge(ctx context.Context, s *meshEvidenceSender, peripheralSurveys bool) func(context.Context, surveyBridgeRequest) surveyBridgeReply {
	feedback := newFeedbackPrompter(s.sessionCall)
	go feedback.retry(ctx)
	return func(ctx context.Context, in surveyBridgeRequest) surveyBridgeReply {
		switch {
		case in.Feedback != nil && in.Submit != nil:
			return surveyBridgeReply{Status: "invalid"}
		case in.Feedback != nil:
			return feedback.handle(ctx, *in.Feedback)
		case !peripheralSurveys:
			return surveyBridgeReply{Status: "none"}
		}
		return s.peripheralSurvey(ctx, in)
	}
}

func (s *meshEvidenceSender) peripheralSurvey(ctx context.Context, in surveyBridgeRequest) surveyBridgeReply {
	var payload []byte
	if in.Submit != nil {
		if in.Submit.Validate() != nil {
			return surveyBridgeReply{Status: "invalid"}
		}
		payload, _ = json.Marshal(in.Submit)
	}
	code, body, ok := s.sessionCall(ctx, "/v1/peripheral-survey", payload)
	if !ok {
		return surveyBridgeReply{Status: "retry"}
	}
	return surveyBridgeStatus(in.Submit != nil, code, bytes.NewReader(body))
}

// surveyBridgeStatus maps a controller reply to the helper protocol. Only
// "accepted", "unavailable" and "invalid" let a helper drop a saved answer.
func surveyBridgeStatus(submit bool, code int, body io.Reader) surveyBridgeReply {
	switch code {
	case http.StatusOK:
		if submit {
			return surveyBridgeReply{Status: "retry"}
		}
		var a peripherals.Assignment
		d := json.NewDecoder(io.LimitReader(body, 2048))
		if d.Decode(&a) != nil || d.Decode(&struct{}{}) != io.EOF || !a.Valid() {
			return surveyBridgeReply{Status: "retry"}
		}
		return surveyBridgeReply{Status: "open", Assignment: &a}
	case http.StatusNoContent:
		if !submit {
			return surveyBridgeReply{Status: "none"}
		}
		return surveyBridgeReply{Status: "accepted"}
	case http.StatusCreated:
		if submit {
			return surveyBridgeReply{Status: "accepted"}
		}
	case http.StatusConflict, http.StatusNotFound:
		return surveyBridgeReply{Status: "unavailable"}
	case http.StatusBadRequest:
		return surveyBridgeReply{Status: "invalid"}
	}
	return surveyBridgeReply{Status: "retry"}
}

func servePeripheralSurveyBridge(ctx context.Context, listener net.Listener, transport func(context.Context, surveyBridgeRequest) surveyBridgeReply) func() {
	bg, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		go func() { <-bg.Done(); _ = listener.Close() }()
		var next time.Time
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			if bg.Err() == nil {
				_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
				// Keep interactive probes from monopolizing the service or
				// producing more than one mesh request every two seconds.
				if time.Now().Before(next) {
					// Read the request first: on Windows, closing a socket
					// with unread input resets it, and the helper would see
					// a reset instead of this reply.
					_, _ = readSurveyBridgeRequest(conn)
					_ = json.NewEncoder(conn).Encode(surveyBridgeReply{Status: "retry"})
				} else if in, ok := readSurveyBridgeRequest(conn); ok {
					next = time.Now().Add(2 * time.Second)
					call, stop := context.WithTimeout(bg, 5*time.Second)
					_ = json.NewEncoder(conn).Encode(transport(call, in))
					stop()
				}
			}
			_ = conn.Close()
		}
	}()
	return func() { cancel(); <-done }
}

func readSurveyBridgeRequest(conn net.Conn) (surveyBridgeRequest, bool) {
	var in surveyBridgeRequest
	line, err := bufio.NewReaderSize(io.LimitReader(conn, 2048), 2048).ReadBytes('\n')
	if err != nil {
		return in, false
	}
	d := json.NewDecoder(bytes.NewReader(line))
	d.DisallowUnknownFields()
	if d.Decode(&in) != nil || d.Decode(&struct{}{}) != io.EOF {
		return in, false
	}
	return in, true
}
