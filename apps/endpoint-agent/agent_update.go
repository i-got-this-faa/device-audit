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
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/i-got-this-faa/device-audit/internal/version"
	"github.com/i-got-this-faa/device-audit/networking/mesh"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// The daemon downloads into its own state directory and asks the root updater
// to install. The updater answers in a directory that only root can write.
const (
	updateDownloadDir = "update"
	updateAgentFile   = "agent"
	updatePartFile    = "agent.part"
	updateRequestFile = "request.json"
	updateResultFile  = "result.json"

	maxUpdateRequestBytes = 16 << 10
	updateChunkBytes      = 1 << 20
	updateChunkTimeout    = time.Minute
	updateChunkTries      = 5

	updateFirstCheck    = time.Minute
	updateCheckInterval = 10 * time.Minute
)

func updateResultDir(stateDir string) string { return filepath.Join(filepath.Dir(stateDir), "update") }

type updateAuthority struct {
	Deployment string
	Device     string
	Controller ed25519.PublicKey
}

type updateRequest struct {
	Permit    *contracts.AgentInstallPermitV1 `json:"permit"`
	AttemptID string                          `json:"attempt_id"`
	Release   contracts.AgentReleaseV1        `json:"release"`
}

// updateFailure is a reason that the console shows.
type updateFailure struct {
	reason string
	err    error
}

func (f *updateFailure) Error() string { return f.err.Error() }
func (f *updateFailure) Unwrap() error { return f.err }

// agentUpdater asks the controller for an approved release, downloads it and
// hands it to the root updater. It installs nothing itself.
type agentUpdater struct {
	authority updateAuthority
	stateDir  string
	current   string
	target    string
	trusted   []ed25519.PublicKey
	call      func(ctx context.Context, path string, payload []byte) (int, []byte, bool)
	client    func() *http.Client
	logf      func(string, ...any)
	pause     time.Duration // between tries of one chunk
	// failure is one that the root updater did not see.
	failure *contracts.AgentUpdateFailureV1
	install func(*os.Root, updateRequest) error
}

func newAgentUpdater(stateDir string, receipt contracts.EnrollmentAcceptedV1, trusted []ed25519.PublicKey, sender *meshEvidenceSender, logf func(string, ...any)) *agentUpdater {
	return &agentUpdater{authority: updateAuthority{receipt.DeploymentID, receipt.DeviceID, sender.controllerKey}, stateDir: stateDir, current: version.Current(), target: runtime.GOOS + "-" + runtime.GOARCH, trusted: trusted,
		call: sender.sessionCall, client: sender.borrowHTTPClient, logf: logf, pause: 10 * time.Second}
}

func (u *agentUpdater) run(ctx context.Context) {
	// The root updater has its own copy by the time that it starts this agent.
	_ = os.Remove(filepath.Join(u.stateDir, updateDownloadDir, updateAgentFile))
	// Spread the checks of devices that started together.
	wait := updateFirstCheck + rand.N(updateFirstCheck)
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		if err := u.check(ctx); err != nil && ctx.Err() == nil {
			u.logf("agent update: %v", err)
		}
		wait = updateCheckInterval*9/10 + rand.N(updateCheckInterval/5)
	}
}

func (u *agentUpdater) check(ctx context.Context) error {
	if failure := u.lastFailure(); failure != nil {
		u.failure = failure
	}
	offer, err := u.ask(ctx, "")
	if err != nil || offer == nil || u.failure != nil && offer.AttemptID == u.failure.AttemptID {
		return err
	}
	err = u.prepare(ctx, offer)
	if f, ok := errors.AsType[*updateFailure](err); ok {
		u.failure = &contracts.AgentUpdateFailureV1{AttemptID: offer.AttemptID, Reason: f.reason}
		_, askErr := u.ask(ctx, "")
		return errors.Join(err, askErr)
	}
	return err
}

func (u *agentUpdater) lastFailure() *contracts.AgentUpdateFailureV1 {
	data, err := os.ReadFile(filepath.Join(updateResultDir(u.stateDir), updateResultFile))
	var failure contracts.AgentUpdateFailureV1
	if err != nil || json.Unmarshal(data, &failure) != nil || !failure.Valid() {
		return nil
	}
	return &failure
}

// ask returns nil when there is nothing to install now.
func (u *agentUpdater) ask(ctx context.Context, installing string) (*contracts.AgentUpdateOfferV1, error) {
	payload, err := json.Marshal(contracts.AgentUpdateCheckV1{SchemaVersion: contracts.AgentUpdateCheckV1Version, Target: u.target, Version: u.current,
		Installing: installing, Failure: u.failure})
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	code, body, ok := u.call(ctx, contracts.AgentUpdatePathV1, payload)
	// An older controller answers 404. An unreachable one is asked again later.
	if !ok || code != http.StatusOK {
		return nil, nil
	}
	var offer contracts.AgentUpdateOfferV1
	if json.Unmarshal(body, &offer) != nil || offer.Validate() != nil {
		return nil, errors.New("the controller sent an invalid offer")
	}
	return &offer, nil
}

func (u *agentUpdater) prepare(ctx context.Context, offer *contracts.AgentUpdateOfferV1) error {
	release := offer.Release
	if err := release.Verify(u.trusted); err != nil {
		return &updateFailure{contracts.AgentUpdateUntrusted, err}
	}
	listed, ok := release.File(u.target)
	if !ok || !version.Older(u.current, release.Version) {
		return &updateFailure{contracts.AgentUpdateUntrusted, fmt.Errorf("release %s is not an update for agent %s", release.Version, u.current)}
	}
	state, err := os.OpenRoot(u.stateDir)
	if err != nil {
		return err
	}
	defer state.Close()
	if err := state.Mkdir(updateDownloadDir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return &updateFailure{contracts.AgentUpdateStorage, err}
	}
	dir, err := state.OpenRoot(updateDownloadDir)
	if err != nil {
		return &updateFailure{contracts.AgentUpdateStorage, err}
	}
	defer dir.Close()
	if err := u.download(ctx, dir, listed); err != nil {
		return err
	}
	// The approval may have ended during the download.
	confirmed, err := u.ask(ctx, offer.AttemptID)
	if err != nil {
		return err
	}
	if confirmed == nil || confirmed.AttemptID != offer.AttemptID || confirmed.Release.Signature != release.Signature {
		return errors.New("the update is no longer offered")
	}
	a := u.authority
	if err := confirmed.Permit.Verify(a.Controller, time.Now(), a.Deployment, a.Device, u.target, u.current, offer.AttemptID, release.Signature); err != nil {
		return &updateFailure{contracts.AgentUpdateUntrusted, err}
	}
	request := updateRequest{AttemptID: offer.AttemptID, Release: release, Permit: confirmed.Permit}
	if u.install != nil {
		return u.install(dir, request)
	}
	data, err := json.Marshal(request)
	if err != nil {
		return err
	}
	// systemd starts the updater as soon as the request has its final name.
	const stage = updateRequestFile + ".new"
	if err := dir.WriteFile(stage, data, 0o600); err != nil {
		return &updateFailure{contracts.AgentUpdateStorage, err}
	}
	u.logf("agent %s is downloaded and verified; installing it", release.Version)
	return dir.Rename(stage, updateRequestFile)
}

// download continues an earlier part of the same agent.
func (u *agentUpdater) download(ctx context.Context, dir *os.Root, listed contracts.AgentReleaseFileV1) error {
	if matchesAgent(dir, updateAgentFile, listed) {
		return nil
	}
	_ = dir.Remove(updateAgentFile)
	for {
		resumed, err := u.downloadPart(ctx, dir, listed)
		if err != nil {
			return err
		}
		if matchesAgent(dir, updatePartFile, listed) {
			if err := dir.Rename(updatePartFile, updateAgentFile); err != nil {
				return &updateFailure{contracts.AgentUpdateStorage, err}
			}
			return nil
		}
		_ = dir.Remove(updatePartFile)
		if !resumed {
			return &updateFailure{contracts.AgentUpdateUntrusted, errors.New("the downloaded agent does not match the signed release")}
		}
		// The earlier part came from another release or was damaged.
	}
}

func matchesAgent(dir *os.Root, name string, listed contracts.AgentReleaseFileV1) bool {
	file, err := dir.Open(name)
	if err != nil {
		return false
	}
	defer file.Close()
	digest := sha256.New()
	size, err := io.Copy(digest, io.LimitReader(file, listed.Size+1))
	return err == nil && size == listed.Size && hex.EncodeToString(digest.Sum(nil)) == listed.SHA256
}

func (u *agentUpdater) downloadPart(ctx context.Context, dir *os.Root, listed contracts.AgentReleaseFileV1) (resumed bool, err error) {
	file, err := dir.OpenFile(updatePartFile, os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return false, &updateFailure{contracts.AgentUpdateStorage, err}
	}
	defer file.Close()
	offset, err := file.Seek(0, io.SeekEnd)
	if err != nil {
		return false, &updateFailure{contracts.AgentUpdateStorage, err}
	}
	resumed = offset > 0
	for tries := 0; offset < listed.Size; {
		chunk, err := u.fetchChunk(ctx, listed, offset)
		if err != nil {
			if tries++; tries >= updateChunkTries || ctx.Err() != nil {
				return resumed, fmt.Errorf("download stopped at %d of %d bytes: %w", offset, listed.Size, err)
			}
			select {
			case <-ctx.Done():
			case <-time.After(u.pause):
			}
			continue
		}
		tries = 0
		if _, err := file.Write(chunk); err != nil {
			return resumed, &updateFailure{contracts.AgentUpdateStorage, err}
		}
		offset += int64(len(chunk))
	}
	if err := file.Sync(); err != nil {
		return resumed, &updateFailure{contracts.AgentUpdateStorage, err}
	}
	return resumed, nil
}

func (u *agentUpdater) fetchChunk(ctx context.Context, listed contracts.AgentReleaseFileV1, offset int64) ([]byte, error) {
	client := u.client()
	if client == nil {
		return nil, errors.New("not connected to the controller")
	}
	ctx, cancel := context.WithTimeout(ctx, updateChunkTimeout)
	defer cancel()
	want := min(updateChunkBytes, listed.Size-offset)
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+mesh.ApplicationHost+contracts.AgentUpdateBinaryPathV1+listed.Target, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", offset, offset+want-1))
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusPartialContent {
		return nil, fmt.Errorf("the controller answered HTTP %d", response.StatusCode)
	}
	chunk, err := io.ReadAll(io.LimitReader(response.Body, want+1))
	if err == nil && int64(len(chunk)) != want {
		err = errors.New("the controller sent a wrong range")
	}
	return chunk, err
}
