//go:build unix

package main

import "golang.org/x/sys/unix"

// dirWritable reports whether the controller user may create files in dir,
// without writing anything.
func dirWritable(dir string) error {
	return unix.Access(dir, unix.W_OK|unix.X_OK)
}
