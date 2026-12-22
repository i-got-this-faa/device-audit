package controller

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// Keep only a comparison digest across gaps in serial access. The current
// snapshot always describes what the endpoint actually reported.
type partComparison struct {
	SerialDigest string
	Model        string
	PartNumber   string
}
type hardwareChange struct {
	ComponentID string    `json:"component_id"`
	Kind        string    `json:"kind"`
	SeenAt      time.Time `json:"seen_at"`
}

func compareHardware(parts map[string]partComparison, h contracts.HardwareIdentityV1, now time.Time) []hardwareChange {
	var changes []hardwareChange
	present := make(map[string]bool)
	for _, p := range h.Components {
		present[p.ID] = true
		old, exists := parts[p.ID]
		next := partComparison{Model: p.Model, PartNumber: p.PartNumber}
		if p.Serial.Value != nil {
			sum := sha256.Sum256([]byte(*p.Serial.Value))
			next.SerialDigest = hex.EncodeToString(sum[:])
		}
		differs := func(a, b string) bool { return a != "" && b != "" && a != b }
		replaced := differs(old.SerialDigest, next.SerialDigest)
		if old.SerialDigest == "" || next.SerialDigest == "" {
			replaced = differs(old.Model, next.Model) || differs(old.PartNumber, next.PartNumber)
		}
		switch {
		case !exists:
			changes = append(changes, hardwareChange{p.ID, "installed", now})
		case replaced:
			changes = append(changes, hardwareChange{p.ID, "replaced", now})
		default:
			if next.SerialDigest == "" {
				next.SerialDigest = old.SerialDigest
			}
			if next.Model == "" {
				next.Model = old.Model
			}
			if next.PartNumber == "" {
				next.PartNumber = old.PartNumber
			}
		}
		parts[p.ID] = next
	}
	for id := range parts {
		kind, _, _ := strings.Cut(id, ":")
		if !present[id] && !slices.Contains(h.IncompleteTypes, kind) {
			changes = append(changes, hardwareChange{id, "removed", now})
			delete(parts, id)
		}
	}
	return changes
}

var errHardwareDenied = errors.New("hardware identity admission ended")

func (s *PostgresRepository) AcceptHardwareIdentity(ctx context.Context, device string, h contracts.HardwareIdentityV1) error {
	snapshot, err := h.Canonical()
	if err != nil {
		return err
	}
	tx, err := s.beginWrite(ctx)
	if err != nil {
		return ErrRepositoryUnavailable
	}
	defer tx.Rollback()
	var active bool
	err = tx.QueryRowContext(ctx, `SELECT revoked_at IS NULL FROM device_enrollments
 WHERE deployment_id=$1 AND device_id=$2 FOR UPDATE`, s.deploymentID, device).Scan(&active)
	if errors.Is(err, sql.ErrNoRows) || err == nil && !active {
		return errHardwareDenied
	}
	if err != nil {
		return ErrRepositoryUnavailable
	}
	var previous, comparison []byte
	err = tx.QueryRowContext(ctx, `SELECT snapshot,comparison FROM hardware_identity WHERE deployment_id=$1 AND device_id=$2`, s.deploymentID, device).Scan(&previous, &comparison)
	initial := errors.Is(err, sql.ErrNoRows)
	if err != nil && !initial {
		return ErrRepositoryUnavailable
	}
	if bytes.Equal(snapshot, previous) {
		return nil
	}
	parts := map[string]partComparison{}
	if !initial && (json.Unmarshal(comparison, &parts) != nil || parts == nil) {
		return ErrRepositoryUnavailable
	}
	now := s.now().UTC()
	changes := compareHardware(parts, h, now)
	// Bound retained entries even if a peer sends new IDs on every partial scan.
	if len(parts) > contracts.MaxIdentityComponents*3 {
		return ErrRepositoryUnavailable
	}
	encoded, err := json.Marshal(parts)
	if err != nil {
		return ErrRepositoryUnavailable
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO hardware_identity(deployment_id,device_id,snapshot,comparison,received_at)
 VALUES ($1,$2,$3,$4,$5) ON CONFLICT (deployment_id,device_id) DO UPDATE
 SET snapshot=excluded.snapshot,comparison=excluded.comparison,received_at=excluded.received_at`, s.deploymentID, device, snapshot, encoded, now)
	if err != nil {
		return ErrRepositoryUnavailable
	}
	for _, c := range changes {
		_, err = tx.ExecContext(ctx, `INSERT INTO hardware_changes(deployment_id,device_id,component_id,kind,initial,seen_at)
 VALUES($1,$2,$3,$4,$5,$6)`, s.deploymentID, device, c.ComponentID, c.Kind, initial, c.SeenAt)
		if err != nil {
			return ErrRepositoryUnavailable
		}
	}
	if tx.Commit() != nil {
		return ErrRepositoryUnavailable
	}
	return nil
}

// HardwareChangedSince excludes the initial inventory and returns no identifiers.
func (s *PostgresRepository) HardwareChangedSince(ctx context.Context, device string, since time.Time) (bool, error) {
	var changed bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM hardware_changes
 WHERE deployment_id=$1 AND device_id=$2 AND NOT initial AND seen_at>$3)`, s.deploymentID, device, since).Scan(&changed)
	if err != nil {
		return false, ErrRepositoryUnavailable
	}
	return changed, nil
}
