//go:build unix

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/i-got-this-faa/device-audit/internal/version"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

const (
	updateJournalFile = "journal.json"
	// Each try ends in a working agent or a rollback, unless the computer
	// stops. After this many stops, the old agent comes back.
	maxUpdateTries = 3
	// A new agent must still run this long after it said that it is ready.
	updateSettleTime    = 20 * time.Second
	updateRestartBudget = 6 * time.Minute
)

// updateJournal exists from just before the agent is replaced until the
// update is finished or rolled back.
type updateJournal struct {
	AttemptID string `json:"attempt_id"`
	Version   string `json:"version"`
	SHA256    string `json:"sha256"`
	Tries     int    `json:"tries"`
}

// updateInstaller runs as root, from the copy of the last agent that worked.
type updateInstaller struct {
	linuxInstall
	trusted []ed25519.PublicKey
	current string // this copy's version
	run     commandRunner
	running func(context.Context) (string, error) // the service's invocation, or an error if it is not active
	settle  time.Duration
	// stopping reports that the computer shuts down, which also ends a start.
	stopping func(context.Context) bool
	logf     func(string, ...any)
}

func (u updateInstaller) apply(ctx context.Context) error {
	if u.running == nil {
		u.running, u.settle, u.stopping = serviceInvocation, updateSettleTime, systemStopping
	}
	journalPath := filepath.Join(u.updateDir(), updateJournalFile)
	var journal updateJournal
	switch data, err := os.ReadFile(journalPath); {
	case err == nil:
		if json.Unmarshal(data, &journal) != nil {
			// replaceFile never leaves a part of a file, so this is damage.
			u.logf("the update journal is damaged; restoring agent %s", u.current)
			return u.rollback(ctx, journal, contracts.AgentUpdateInterrupted)
		}
		u.logf("continuing the interrupted update to %s", journal.Version)
	case errors.Is(err, os.ErrNotExist):
		request, err := u.takeRequest()
		if err != nil {
			return err
		}
		journal, err = u.replaceAgent(ctx, request)
		if err != nil {
			reason := contracts.AgentUpdateStorage
			if f, ok := errors.AsType[*updateFailure](err); ok {
				reason = f.reason
			}
			u.logf("update to %q refused: %v", request.Release.Version, err)
			return errors.Join(err, u.saveResult(request.AttemptID, reason))
		}
	default:
		return err
	}
	return u.finish(ctx, journal)
}

// takeRequest reads and removes the daemon's request. The service user owns
// that directory, so nothing in it is trusted and no link can lead out of it.
func (u updateInstaller) takeRequest() (updateRequest, error) {
	var request updateRequest
	state, err := os.OpenRoot(u.stateDir)
	if err != nil {
		return request, err
	}
	defer state.Close()
	data, readErr := func() ([]byte, error) {
		file, err := openRegular(state, filepath.Join(updateDownloadDir, updateRequestFile))
		if err != nil {
			return nil, err
		}
		defer file.Close()
		return io.ReadAll(io.LimitReader(file, maxUpdateRequestBytes))
	}()
	// Remove it even when it is unreadable, or systemd would start this
	// command again at once.
	if err := state.Remove(filepath.Join(updateDownloadDir, updateRequestFile)); err != nil {
		return request, fmt.Errorf("remove the update request: %w", err)
	}
	if readErr != nil {
		return request, fmt.Errorf("read the update request: %w", readErr)
	}
	if json.Unmarshal(data, &request) != nil || !contracts.ValidAgentUpdateAttemptV1(request.AttemptID) {
		return request, errors.New("the update request is invalid")
	}
	return request, nil
}

// openRegular opens a file without waiting on a pipe or a device.
func openRegular(root *os.Root, name string) (*os.File, error) {
	file, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	if info, err := file.Stat(); err != nil || !info.Mode().IsRegular() {
		file.Close()
		return nil, errors.New("not a regular file")
	}
	return file, nil
}

func (u updateInstaller) replaceAgent(ctx context.Context, request updateRequest) (updateJournal, error) {
	refuse := func(reason string, err error) (updateJournal, error) {
		return updateJournal{}, &updateFailure{reason, err}
	}
	release := request.Release
	if err := release.Verify(u.trusted); err != nil {
		return refuse(contracts.AgentUpdateUntrusted, err)
	}
	if err := u.verifyPermit(request); err != nil {
		return refuse(contracts.AgentUpdateUntrusted, fmt.Errorf("check controller approval: %w", err))
	}
	if !version.Older(u.current, release.Version) {
		return refuse(contracts.AgentUpdateUntrusted, fmt.Errorf("agent %s is not newer than %s", release.Version, u.current))
	}
	listed, ok := release.File(runtime.GOOS + "-" + runtime.GOARCH)
	if !ok {
		return refuse(contracts.AgentUpdateUntrusted, errors.New("the release has no agent for this platform"))
	}
	state, err := os.OpenRoot(u.stateDir)
	if err != nil {
		return updateJournal{}, err
	}
	defer state.Close()
	download, err := openRegular(state, filepath.Join(updateDownloadDir, updateAgentFile))
	if err != nil {
		return updateJournal{}, err
	}
	defer download.Close()
	// Hash the copy that will run. The service user can still change its own.
	stage := filepath.Join(filepath.Dir(u.agent), "."+filepath.Base(u.agent)+".update")
	defer os.Remove(stage)
	digest := sha256.New()
	if err := writeStage(stage, io.TeeReader(io.LimitReader(download, listed.Size+1), digest), 0o755); err != nil {
		return updateJournal{}, err
	}
	if hex.EncodeToString(digest.Sum(nil)) != listed.SHA256 {
		return refuse(contracts.AgentUpdateUntrusted, errors.New("the downloaded agent does not match the signed release"))
	}
	check, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(check, stage, "--version").Output(); err != nil || strings.TrimSpace(string(out)) != release.Version {
		return refuse(contracts.AgentUpdateStartFailed, fmt.Errorf("the new agent does not run on this computer: %v", err))
	}
	if err := os.Remove(filepath.Join(u.updateDir(), updateResultFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return updateJournal{}, err
	}
	journal := updateJournal{AttemptID: request.AttemptID, Version: release.Version, SHA256: listed.SHA256}
	if err := u.saveJournal(journal); err != nil {
		return journal, err
	}
	if err := renameDurable(stage, u.agent); err != nil {
		// Only the journal tells finish that a new agent is in place.
		if installed, _ := fileSHA256(u.agent); installed != listed.SHA256 {
			return journal, errors.Join(err, u.removeJournal())
		}
	}
	return journal, nil
}

// finish starts the new agent and keeps it only if it works.
func (u updateInstaller) finish(ctx context.Context, journal updateJournal) error {
	if u.current == journal.Version {
		// The computer stopped after the update was complete.
		return u.removeJournal()
	}
	installed, err := fileSHA256(u.agent)
	if err != nil {
		u.logf("read the installed agent: %v", err)
		return u.rollback(ctx, journal, contracts.AgentUpdateInterrupted)
	}
	if installed != journal.SHA256 {
		// The computer stopped before the agent was replaced or after it was
		// put back. The daemon asks again.
		return u.removeJournal()
	}
	if journal.Tries >= maxUpdateTries {
		return u.rollback(ctx, journal, contracts.AgentUpdateInterrupted)
	}
	journal.Tries++
	if err := u.saveJournal(journal); err != nil {
		u.logf("save the update journal: %v", err)
		return u.rollback(ctx, journal, contracts.AgentUpdateStorage)
	}
	if err := u.startAgent(ctx); err != nil {
		if u.stopping(ctx) {
			// The journal stays, so the next start of the computer continues.
			return fmt.Errorf("the update to %s was interrupted: %w", journal.Version, err)
		}
		u.logf("agent %s did not start: %v", journal.Version, err)
		return u.rollback(ctx, journal, contracts.AgentUpdateStartFailed)
	}
	// From here on the new agent installs the next update.
	if err := copyFile(u.agent, u.updater()); err != nil {
		u.logf("keep a copy of the new agent: %v", err)
		return u.rollback(ctx, journal, contracts.AgentUpdateStorage)
	}
	u.logf("updated the agent from %s to %s", u.current, journal.Version)
	return u.removeJournal()
}

// startAgent restarts the service with the installed agent's own units. The
// restart returns once the agent says that it is ready.
func (u updateInstaller) startAgent(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, updateRestartBudget)
	defer cancel()
	if err := u.run(ctx, u.agent, append([]string{"--install-units"}, u.arguments()...)...); err != nil {
		return err
	}
	if err := u.run(ctx, "systemctl", "restart", endpointUnit); err != nil {
		return err
	}
	before, err := u.running(ctx)
	if err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(u.settle):
	}
	if after, err := u.running(ctx); err != nil {
		return err
	} else if after != before {
		return errors.New("the agent stopped soon after it started")
	}
	return nil
}

func (u updateInstaller) rollback(ctx context.Context, journal updateJournal, reason string) error {
	if err := copyFile(u.updater(), u.agent); err != nil {
		// The journal stays, so the next start tries again.
		return fmt.Errorf("put agent %s back: %w", u.current, err)
	}
	err := u.saveResult(journal.AttemptID, reason)
	if startErr := u.startAgent(ctx); startErr != nil {
		err = errors.Join(err, fmt.Errorf("start agent %s again: %w", u.current, startErr))
	} else {
		u.logf("put agent %s back", u.current)
	}
	return errors.Join(err, u.removeJournal())
}

func (u updateInstaller) saveJournal(journal updateJournal) error {
	return replaceJSON(filepath.Join(u.updateDir(), updateJournalFile), journal)
}

func (u updateInstaller) removeJournal() error {
	err := os.Remove(filepath.Join(u.updateDir(), updateJournalFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// saveResult tells the daemon, which reports it to the controller.
func (u updateInstaller) saveResult(attempt, reason string) error {
	if !contracts.ValidAgentUpdateAttemptV1(attempt) {
		return nil
	}
	return replaceJSON(filepath.Join(u.updateDir(), updateResultFile), contracts.AgentUpdateFailureV1{AttemptID: attempt, Reason: reason})
}

func replaceJSON(path string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return replaceFile(path, strings.NewReader(string(data)), 0o644)
}

func copyFile(from, to string) error {
	file, err := os.Open(from)
	if err != nil {
		return err
	}
	defer file.Close()
	return replaceFile(to, file, 0o755)
}

func fileSHA256(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	digest := sha256.New()
	if _, err := io.Copy(digest, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
}

// systemStopping tells a shutdown, or a stop of the update service, from an
// agent that does not start. Both end the restart that this command waits for,
// and the news of the stop can arrive a moment later.
func systemStopping(ctx context.Context) bool {
	select {
	case <-ctx.Done():
		return true
	case <-time.After(time.Second):
	}
	// It also exits with an error for a degraded system, which still runs.
	out, _ := exec.CommandContext(ctx, "systemctl", "is-system-running").Output()
	switch strings.TrimSpace(string(out)) {
	case "initializing", "starting", "running", "degraded", "maintenance":
		return ctx.Err() != nil
	}
	return true
}

func serviceInvocation(ctx context.Context) (string, error) {
	out, err := exec.CommandContext(ctx, "systemctl", "show", "--property=ActiveState", "--property=InvocationID", endpointUnit).Output()
	if err != nil {
		return "", err
	}
	invocation := ""
	active := false
	for line := range strings.Lines(string(out)) {
		key, value, _ := strings.Cut(strings.TrimSpace(line), "=")
		switch key {
		case "ActiveState":
			active = value == "active"
		case "InvocationID":
			invocation = value
		}
	}
	if !active || invocation == "" {
		return "", errors.New("the agent service is not active")
	}
	return invocation, nil
}

const updateAuthorityFile = "authority.json"

// pinUpdateAuthority takes the enrollment identity and controller key once
// during privileged installation. The service cannot replace this snapshot
// by changing its own delivery files later.
func (l linuxInstall) pinUpdateAuthority() error {
	path := filepath.Join(l.updateDir(), updateAuthorityFile)
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	root, err := os.OpenRoot(l.stateDir)
	if err != nil {
		return err
	}
	defer root.Close()
	read := func(name string) ([]byte, error) {
		f, err := openRegular(root, name)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		return io.ReadAll(io.LimitReader(f, 64<<10))
	}
	data, err := read(receiptFile)
	if err != nil {
		return err
	}
	var receipt contracts.EnrollmentAcceptedV1
	if json.Unmarshal(data, &receipt) != nil || receipt.Validate() != nil {
		return errors.New("invalid update admission")
	}
	data, err = read(provisionedAckKeyFile)
	if err != nil {
		return err
	}
	controller, err := parsePinnedEd25519Key(data)
	if err != nil {
		return err
	}
	return replaceJSON(path, updateAuthority{receipt.DeploymentID, receipt.DeviceID, controller})
}

func (u updateInstaller) verifyPermit(request updateRequest) error {
	data, err := os.ReadFile(filepath.Join(u.updateDir(), updateAuthorityFile))
	if err != nil {
		return err
	}
	var a updateAuthority
	if err := json.Unmarshal(data, &a); err != nil {
		return err
	}
	return request.Permit.Verify(a.Controller, time.Now(), a.Deployment, a.Device, runtime.GOOS+"-"+runtime.GOARCH, u.current, request.AttemptID, request.Release.Signature)
}
