//go:build linux || darwin

package main

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"syscall"
)

func startPeripheralSurveyBridge(context.Context, *meshEvidenceSender, bool) (func(), error) {
	return nil, errors.New("Unix desktop prompts use the endpoint daemon")
}

// sessionListener drops callers that have no desktop or terminal session on
// this machine, so another service account cannot answer for a user.
type sessionListener struct{ net.Listener }

func (l sessionListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if peer, ok := conn.(*net.UnixConn); ok && sessionPeer(peer) {
			return conn, nil
		}
		_ = conn.Close()
	}
}

// startDaemonSurveyBridge serves desktop helpers on submit.sock in dir, which
// the service manager creates for the daemon (RuntimeDirectory= in systemd).
func startDaemonSurveyBridge(ctx context.Context, dir string, transport func(context.Context, surveyBridgeRequest) surveyBridgeReply) (func(), error) {
	// Never bind beneath a directory that another user can change.
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode().Perm()&0022 != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, errors.New("the prompt socket directory is not private to the service user")
	}
	path := filepath.Join(dir, "submit.sock")
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, errors.New("unexpected prompt socket path")
		}
		if active, err := net.Dial("unix", path); err == nil {
			_ = active.Close()
			return nil, errors.New("another daemon already serves desktop prompts")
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
	// Any user may connect; sessionListener decides whom to serve.
	if err = os.Chmod(path, 0666); err != nil {
		_ = listener.Close()
		return nil, err
	}
	return servePeripheralSurveyBridge(ctx, sessionListener{listener}, transport), nil
}
