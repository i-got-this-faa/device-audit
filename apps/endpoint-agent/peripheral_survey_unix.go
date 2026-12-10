//go:build linux || darwin

package main

import (
	"context"
	"errors"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

func surveyRuntimeDir() string {
	if runtime.GOOS == "darwin" {
		return "/var/run/device-audit-survey"
	}
	return "/run/device-audit-survey"
}

func startPeripheralSurveyBridge(context.Context, *meshEvidenceSender) (func(), error) {
	return nil, errors.New("Unix desktop surveys use the endpoint daemon in a desktop deployment")
}

func startDaemonSurveyBridge(ctx context.Context, transport func(context.Context, surveyBridgeRequest) surveyBridgeReply) (func(), error) {
	groupName := strings.TrimSpace(os.Getenv("DEVICE_AUDIT_SURVEY_GROUP"))
	if groupName == "" || os.Geteuid() != 0 {
		return nil, errors.New("a root daemon and an explicit survey group are required")
	}
	g, err := user.LookupGroup(groupName)
	if err != nil {
		return nil, errors.New("survey group not found")
	}
	gid, err := strconv.Atoi(g.Gid)
	if err != nil || gid < 1 {
		return nil, errors.New("use a non-root survey group")
	}
	// Never bind beneath a directory that non-root users can change or a symlink.
	runtimeDir := surveyRuntimeDir()
	if err = os.Mkdir(runtimeDir, 0755); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	info, err := os.Lstat(runtimeDir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 || info.Sys().(*syscall.Stat_t).Uid != 0 {
		return nil, errors.New("survey socket directory is not root-owned and protected")
	}
	path := filepath.Join(runtimeDir, "submit.sock")
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 || info.Sys().(*syscall.Stat_t).Uid != 0 {
			return nil, errors.New("unexpected survey socket path")
		}
		if active, err := net.Dial("unix", path); err == nil {
			_ = active.Close()
			return nil, errors.New("survey broker is already running")
		}
		if err = os.Remove(path); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	// Set explicit group before serving. Until then no application reads or
	// network requests are accepted from the local socket.
	if err = os.Chown(path, 0, gid); err != nil {
		_ = listener.Close()
		return nil, err
	}
	if err = os.Chmod(path, 0660); err != nil {
		_ = listener.Close()
		return nil, err
	}
	return servePeripheralSurveyBridge(ctx, listener, transport), nil
}
