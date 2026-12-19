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

type surveyBridgeRequest struct {
	Submit *peripherals.Submission `json:"submit,omitempty"`
}

type surveyBridgeReply struct {
	Status     string                  `json:"status"`
	Assignment *peripherals.Assignment `json:"assignment,omitempty"`
}

func (s *meshEvidenceSender) peripheralSurvey(ctx context.Context, in surveyBridgeRequest) surveyBridgeReply {
	if !s.mu.TryLock() {
		return surveyBridgeReply{Status: "retry"}
	}
	defer s.mu.Unlock()
	if ctx.Err() != nil || s.connect(ctx) != nil {
		return surveyBridgeReply{Status: "retry"}
	}
	defer func() {
		if ctx.Err() != nil {
			s.resetOnRetry(errDeliveryRetry)
		}
	}()
	method := http.MethodGet
	var payload []byte
	if in.Submit != nil {
		if in.Submit.Validate() != nil {
			return surveyBridgeReply{Status: "invalid"}
		}
		method = http.MethodPost
		payload, _ = json.Marshal(in.Submit)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://"+mesh.ApplicationHost+"/v1/peripheral-survey", bytes.NewReader(payload))
	if err != nil {
		return surveyBridgeReply{Status: "retry"}
	}
	if in.Submit != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := s.client.HTTPClient().Do(req)
	if err != nil {
		s.resetOnRetry(errDeliveryRetry)
		return surveyBridgeReply{Status: "retry"}
	}
	defer resp.Body.Close()
	return surveyBridgeStatus(in.Submit != nil, resp.StatusCode, resp.Body)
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
