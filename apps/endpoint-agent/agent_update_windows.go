package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/i-got-this-faa/device-audit/internal/releasekeys"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"golang.org/x/sys/windows"
)

func startWindowsUpdates(ctx context.Context, state string, receipt contracts.EnrollmentAcceptedV1, sender *meshEvidenceSender, logf func(string, ...any)) {
	trusted := releasekeys.Trusted()
	if runtime.GOARCH != "amd64" || len(trusted) == 0 {
		return
	}
	data, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil || !strings.EqualFold(state, filepath.Join(data, "DeviceAudit", "Endpoint", "identity")) {
		return
	}
	programs, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return
	}
	exe, err := os.Executable()
	if err != nil {
		return
	}
	base := filepath.Join(programs, "DeviceAudit")
	slot := filepath.Dir(exe)
	if !strings.EqualFold(slot, base) && !(strings.EqualFold(filepath.Dir(slot), base) && strings.HasPrefix(filepath.Base(slot), "release-")) {
		return
	}
	if _, err := os.Stat(filepath.Join(slot, "provenance.p7s")); err != nil {
		return
	}
	shell := filepath.Join(programs, "PowerShell", "7", "pwsh.exe")
	if _, err := os.Stat(shell); err != nil {
		logf("agent updates require PowerShell 7 in Program Files")
		return
	}
	u := newAgentUpdater(state, receipt, trusted, sender, logf)
	u.install = windowsPackageInstaller(state, base, shell)
	go u.run(ctx)
}

func windowsPackageInstaller(state, base, shell string) func(*os.Root, updateRequest) error {
	return func(dir *os.Root, request updateRequest) error {
		if _, err := os.Stat(filepath.Join(base, "upgrade-pending.json")); !errors.Is(err, os.ErrNotExist) {
			return errors.New("another Windows upgrade is pending")
		}
		// No update is running, so these come from an interrupted one.
		downloads := filepath.Join(state, updateDownloadDir)
		old, _ := filepath.Glob(filepath.Join(downloads, "package-*"))
		for _, path := range old {
			if err := os.RemoveAll(path); err != nil {
				return &updateFailure{contracts.AgentUpdateStorage, err}
			}
		}
		stage, err := os.MkdirTemp(downloads, "package-")
		if err != nil {
			return &updateFailure{contracts.AgentUpdateStorage, err}
		}
		defer os.RemoveAll(stage)
		listed, _ := request.Release.File("windows-amd64")
		if err := unpackWindowsUpdate(dir, listed, stage); err != nil {
			reason := contracts.AgentUpdateUntrusted
			if _, ok := errors.AsType[*os.PathError](err); ok {
				reason = contracts.AgentUpdateStorage
			}
			return &updateFailure{reason, err}
		}
		// The installer stops this service. It must survive cancellation and
		// finish the trial or restore the previous SCM registration on its own.
		cmd := exec.Command(shell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", filepath.Join(stage, "Start-AgentUpdate.ps1"), "-Commit", request.Release.SourceCommit, "-Attempt", request.AttemptID)
		cmd.Dir = state
		if err := cmd.Run(); err != nil {
			return &updateFailure{contracts.AgentUpdateStartFailed, err}
		}
		return nil
	}
}
