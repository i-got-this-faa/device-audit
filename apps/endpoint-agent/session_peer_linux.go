package main

import (
	"net"
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

// systemd-logind keeps one file here for each user who is logged in. The
// daemon cannot see /run/user, because its unit sets ProtectHome.
var loginUsers = "/run/systemd/users"

func sessionPeer(conn *net.UnixConn) bool {
	raw, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	var peer *unix.Ucred
	if raw.Control(func(fd uintptr) { peer, err = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }) != nil || err != nil {
		return false
	}
	if peer.Uid == 0 {
		return false
	}
	_, err = os.Lstat(loginUsers + "/" + strconv.FormatUint(uint64(peer.Uid), 10))
	return err == nil
}
