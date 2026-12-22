//go:build windows

package main

import (
	"context"
	"errors"

	winio "github.com/tailscale/go-winio"
)

const surveyPipe = `\\.\pipe\DeviceAuditPeripheralSurvey.v1`

func startPeripheralSurveyBridge(ctx context.Context, s *meshEvidenceSender, peripheralSurveys bool) (func(), error) {
	// The listener rejects remote clients. Only SYSTEM and an interactive
	// desktop session can talk to it. The user never reads enrollment files.
	listener, err := winio.ListenPipe(surveyPipe, &winio.PipeConfig{
		SecurityDescriptor: "D:P(A;;GA;;;SY)(A;;0x0012019b;;;IU)",
		InputBufferSize:    4096, OutputBufferSize: 4096,
	})
	if err != nil {
		return nil, err
	}
	return servePeripheralSurveyBridge(ctx, listener, sessionBridge(ctx, s, peripheralSurveys)), nil
}

func startDaemonSurveyBridge(context.Context, string, func(context.Context, surveyBridgeRequest) surveyBridgeReply) (func(), error) {
	return nil, errors.New("Unix desktop survey broker unavailable")
}
