//go:build !windows && !linux && !darwin

package main

import (
	"context"
	"errors"
)

func startPeripheralSurveyBridge(context.Context, *meshEvidenceSender) (func(), error) {
	return nil, errors.New("user-session surveys are supported on Windows, Linux, and macOS desktops")
}

func startDaemonSurveyBridge(context.Context, func(context.Context, surveyBridgeRequest) surveyBridgeReply) (func(), error) {
	return nil, errors.New("Unix desktop survey broker unavailable")
}
