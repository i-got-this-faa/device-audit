package main

import (
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// systemd-logind keeps its users and sessions here. The daemon cannot see
// /run/user, because its unit sets ProtectHome.
var loginState = "/run/systemd"

func sessionPeer(conn *net.UnixConn) bool {
	raw, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	var peer *unix.Ucred
	if raw.Control(func(fd uintptr) { peer, err = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }) != nil || err != nil {
		return false
	}
	return peer.Uid != 0 && atDesktop(strconv.FormatUint(uint64(peer.Uid), 10))
}

// atDesktop reports whether the user has a session in the foreground of a local
// seat, or an active graphical one. A compositor started from a terminal keeps
// the type "tty", so a seat is enough. SSH logins and lingering users have
// neither.
func atDesktop(uid string) bool {
	for _, id := range strings.Fields(loginValue(filepath.Join(loginState, "users", uid), "SESSIONS")) {
		path := filepath.Join(loginState, "sessions", filepath.Base(id))
		if loginValue(path, "ACTIVE") == "1" &&
			(loginValue(path, "SEAT") != "" || slices.Contains([]string{"x11", "wayland", "mir"}, loginValue(path, "TYPE"))) {
			return true
		}
	}
	return false
}

func loginValue(path, key string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	for line := range strings.Lines(string(data)) {
		if value, ok := strings.CutPrefix(line, key+"="); ok {
			return strings.TrimSpace(value)
		}
	}
	return ""
}
