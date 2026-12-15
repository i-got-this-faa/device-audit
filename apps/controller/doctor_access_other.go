//go:build !unix

package main

import (
	"errors"
	"os"
)

// dirWritable reports whether the controller user may create files in dir.
// Without access(2) it creates and removes a probe file, as startup would.
func dirWritable(dir string) error {
	f, err := os.CreateTemp(dir, ".device-audit-check-*")
	if err != nil {
		return err
	}
	name := f.Name()
	return errors.Join(f.Close(), os.Remove(name))
}
