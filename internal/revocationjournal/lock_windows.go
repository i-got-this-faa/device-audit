//go:build windows

package revocationjournal

import (
	"fmt"
	"os"
	"path/filepath"
)

// lockDir opens a lock file exclusively. The controller is a Linux service; this
// only keeps the package building for cross-compiled tools.
func lockDir(dir string) (*os.File, error) {
	file, err := os.OpenFile(filepath.Join(dir, ".lock"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("revocation journal lock: %w", err)
	}
	return file, nil
}
