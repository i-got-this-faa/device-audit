//go:build windows

package revocationjournal

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// lockDir opens the lock file with no sharing, so a second opener fails while
// the first holds it. The controller is a Linux service; this keeps the package
// correct for tests and cross-compiled tools.
func lockDir(dir string) (*os.File, error) {
	path := filepath.Join(dir, ".lock")
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_ALWAYS, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, fmt.Errorf("revocation journal in %s is in use by another process: %w", dir, err)
	}
	return os.NewFile(uintptr(handle), path), nil
}
