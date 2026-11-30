package controller

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// SEC13 #312: relay admission follows the device lifecycle.
//
// The relay admits only the network public keys in relay-admission.json and has
// no database. The controller owns that file: it regenerates it from the
// database, which holds the controller's own node key plus the current network
// key of every enrolled device that is not revoked or retired. A rotated network
// key replaces the old one in place, so the superseded key leaves the set at the
// same time the new one enters it. The relay still reads only the file, so it
// needs no database access and no application secret.
//
// The file is replaced atomically (temp file in the same directory, fsync,
// rename, directory fsync), so a relay never reads a partial file. A change is
// published right after the commit that made it; a reconcile on an interval also
// repairs a missed or failed publication. A publication that fails leaves the
// previous complete file in place, and the relay_admission dependency fails and
// its alert fires until a publication succeeds.

// RelayAdmissionVersion is the file's schema version; it matches the relay's.
const RelayAdmissionVersion = "device-audit.relay-admission.v1"

type relayAdmissionFile struct {
	Version           string   `json:"version"`
	NetworkPublicKeys []string `json:"network_public_keys"`
}

// RelayAdmission publishes the relay admission file.
type RelayAdmission struct {
	repository    *PostgresRepository
	path          string
	controllerKey string
	now           func() time.Time
	notify        chan struct{}

	mu       sync.Mutex
	lastErr  error
	lastOK   time.Time
	interval time.Duration
}

// NewRelayAdmission binds the file at path. controllerKey is the controller's
// own mesh node public key, 64 hex digits, which the relay must always admit.
func NewRelayAdmission(repository *PostgresRepository, path, controllerKey string) (*RelayAdmission, error) {
	if repository == nil || !filepath.IsAbs(path) {
		return nil, errors.New("relay admission needs a durable repository and an absolute file path")
	}
	if _, err := contracts.NetworkPublicKeyV1(controllerKey); err != nil {
		return nil, errors.New("relay admission needs the controller's mesh network public key")
	}
	info, err := os.Stat(filepath.Dir(path))
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("relay admission directory %s does not exist", filepath.Dir(path))
	}
	a := &RelayAdmission{repository: repository, path: path, controllerKey: controllerKey, now: time.Now, notify: make(chan struct{}, 1), interval: 30 * time.Second}
	repository.admission = a
	return a, nil
}

// Keys returns the admitted set, sorted: the controller's key and the current
// network key of every device that is neither revoked nor retired.
func (a *RelayAdmission) Keys(ctx context.Context) ([]string, error) {
	rows, err := a.repository.db.QueryContext(ctx, `SELECT n.network_public_key FROM device_network_bindings n
		JOIN device_enrollments d USING (deployment_id, device_id)
		WHERE n.deployment_id=$1 AND d.revoked_at IS NULL`, a.repository.deploymentID)
	if err != nil {
		return nil, repositoryUnavailable(err)
	}
	defer rows.Close()
	seen := map[string]bool{a.controllerKey: true}
	for rows.Next() {
		var key []byte
		if err := rows.Scan(&key); err != nil {
			return nil, repositoryUnavailable(err)
		}
		seen[hex.EncodeToString(key)] = true
	}
	if err := rows.Err(); err != nil {
		return nil, repositoryUnavailable(err)
	}
	keys := make([]string, 0, len(seen))
	for key := range seen {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys, nil
}

// Sync publishes the current set. It writes nothing when the file already holds
// exactly that set. A failure leaves the previous file untouched.
func (a *RelayAdmission) Sync(ctx context.Context) (changed bool, err error) {
	defer func() {
		a.mu.Lock()
		defer a.mu.Unlock()
		a.lastErr = err
		if err == nil {
			a.lastOK = a.now()
		}
	}()
	keys, err := a.Keys(ctx)
	if err != nil {
		return false, err
	}
	data, err := json.Marshal(relayAdmissionFile{Version: RelayAdmissionVersion, NetworkPublicKeys: keys})
	if err != nil {
		return false, err
	}
	data = append(data, '\n')
	current, readErr := os.ReadFile(a.path)
	if readErr == nil && bytes.Equal(current, data) {
		return false, nil
	}
	mode := os.FileMode(0o600)
	if info, statErr := os.Stat(a.path); statErr == nil {
		mode = info.Mode().Perm()
	}
	dir := filepath.Dir(a.path)
	temp, err := os.CreateTemp(dir, ".relay-admission-*")
	if err != nil {
		return false, fmt.Errorf("relay admission file is not writable: %w", err)
	}
	tempName := temp.Name()
	cleanup := func() { _ = os.Remove(tempName) }
	if _, err := temp.Write(data); err != nil {
		temp.Close()
		cleanup()
		return false, fmt.Errorf("write relay admission file: %w", err)
	}
	if err := temp.Chmod(mode); err != nil {
		temp.Close()
		cleanup()
		return false, err
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		cleanup()
		return false, err
	}
	if err := temp.Close(); err != nil {
		cleanup()
		return false, err
	}
	if err := os.Rename(tempName, a.path); err != nil {
		cleanup()
		return false, fmt.Errorf("publish relay admission file: %w", err)
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return true, nil
}

// Notify asks Run to publish now. It never blocks.
func (a *RelayAdmission) Notify() {
	select {
	case a.notify <- struct{}{}:
	default:
	}
}

// Run publishes on a notification and every interval until ctx ends. Failures
// are logged once per change of state and retried on the next tick.
func (a *RelayAdmission) Run(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	a.mu.Lock()
	a.interval = interval
	a.mu.Unlock()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	failing := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.notify:
		case <-ticker.C:
		}
		changed, err := a.Sync(ctx)
		switch {
		case err != nil && !failing:
			slog.Error("relay admission could not be published; the relay keeps the previous file", "error", err)
		case err == nil && failing:
			slog.Info("relay admission published again")
		case err == nil && changed:
			slog.Info("relay admission updated")
		}
		failing = err != nil
	}
}

// Probe is the relay_admission dependency: it fails after a failed publication
// and when no publication has succeeded within three intervals.
func (a *RelayAdmission) Probe(context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	switch {
	case a.lastErr != nil:
		return a.lastErr
	case a.lastOK.IsZero():
		return errors.New("relay admission has not been published")
	case a.now().Sub(a.lastOK) > 3*a.interval:
		return errors.New("relay admission has not been refreshed")
	}
	return nil
}

// admissionChanged tells the publisher that an enrollment, rotation, revocation,
// retirement or removal committed. It does nothing without a publisher.
func (s *PostgresRepository) admissionChanged() {
	if s.admission != nil {
		s.admission.Notify()
	}
}
