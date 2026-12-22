package main

import (
	"net"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// The user at the screen owns /dev/console.
func sessionPeer(conn *net.UnixConn) bool {
	raw, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	var peer *unix.Xucred
	if raw.Control(func(fd uintptr) { peer, err = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED) }) != nil || err != nil {
		return false
	}
	console, err := os.Stat("/dev/console")
	return err == nil && peer.Uid != 0 && console.Sys().(*syscall.Stat_t).Uid == peer.Uid
}
