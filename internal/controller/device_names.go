package controller

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/i-got-this-faa/device-audit/internal/controller/auth"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/jackc/pgx/v5/pgconn"
)

// Installer keys can share a prefix, and an admin can choose any name.
// Serialize the availability check and write across both tables. NO KEY UPDATE
// remains compatible with the key-share locks taken by foreign keys.
func (s *PostgresRepository) lockDeviceNames(ctx context.Context, tx *sql.Tx) error {
	var id string
	if err := tx.QueryRowContext(ctx, `SELECT deployment_id FROM controller_deployments
		WHERE deployment_id=$1 FOR NO KEY UPDATE`, s.deploymentID).Scan(&id); err != nil {
		return repositoryUnavailable(err)
	}
	return nil
}

func (s *PostgresRepository) deviceNameTaken(ctx context.Context, tx *sql.Tx, name, exceptDevice, exceptToken string, now time.Time) (bool, error) {
	var taken bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM device_names
			WHERE deployment_id=$1 AND name=$2 AND device_id<>$3)
		OR EXISTS (SELECT 1 FROM bootstrap_tokens WHERE deployment_id=$1 AND requested_device_name=$2
			AND id<>$4 AND NOT superseded AND consumed_at IS NULL AND expires_at>$5)`,
		s.deploymentID, name, exceptDevice, exceptToken, now).Scan(&taken)
	if err != nil {
		return false, repositoryUnavailable(err)
	}
	return taken, nil
}

// Called under lockDeviceNames after consuming the reservation. A custom name
// is already reserved. Numbered names skip custom names and live reservations.
func (s *PostgresRepository) nameInstallerDevice(ctx context.Context, tx *sql.Tx, installerID, deviceID, prefix, name string, now time.Time) error {
	var number int
	if name == "" {
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(assigned_number),0) FROM device_names
			WHERE deployment_id=$1 AND numbered_prefix=$2`, s.deploymentID, prefix).Scan(&number); err != nil {
			return repositoryUnavailable(err)
		}
		for {
			number++
			name = contracts.NumberedDeviceNameV1(prefix, number)
			taken, err := s.deviceNameTaken(ctx, tx, name, "", "", now)
			if err != nil {
				return err
			}
			if !taken {
				break
			}
		}
	} else {
		prefix = ""
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO device_names
		(deployment_id, device_id, name, set_by_issuer, set_by_subject, set_at, numbered_prefix, assigned_number)
		VALUES ($1,$2,$3,$4,$5,$6,NULLIF($7,''),NULLIF($8::bigint,0))`,
		s.deploymentID, deviceID, name, contracts.InstallerTokenIssuerV1, installerID, now, prefix, number)
	if err != nil {
		return repositoryUnavailable(err)
	}
	return nil
}

// RenameDevice sets an enrolled device's name. A name another device holds is
// refused with device_name_taken; the device's own name is a no-op.
func (s *PostgresRepository) RenameDevice(ctx context.Context, deviceID, name, issuer, subject string) (contracts.DeviceNameV1, error) {
	result := contracts.DeviceNameV1{SchemaVersion: contracts.DeviceNameV1Version, DeviceID: deviceID, Name: name}
	if !repositoryIDPattern.MatchString(deviceID) || !contracts.ValidDeviceNameV1(name) || issuer == "" || subject == "" {
		return contracts.DeviceNameV1{}, &RepositoryRejection{Reason: contracts.EnvelopeRejectionInvalidPayload}
	}
	tx, err := s.beginWrite(ctx)
	if err != nil {
		return contracts.DeviceNameV1{}, err
	}
	defer tx.Rollback()
	var enrolled bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM device_enrollments WHERE deployment_id=$1 AND device_id=$2)`, s.deploymentID, deviceID).Scan(&enrolled); err != nil {
		return contracts.DeviceNameV1{}, repositoryUnavailable(err)
	}
	if !enrolled {
		return contracts.DeviceNameV1{}, ErrRepositoryNotFound
	}
	if err := s.lockDeviceNames(ctx, tx); err != nil {
		return contracts.DeviceNameV1{}, err
	}
	now := s.now().UTC()
	taken, err := s.deviceNameTaken(ctx, tx, name, deviceID, "", now)
	if err != nil {
		return contracts.DeviceNameV1{}, err
	}
	if taken {
		return contracts.DeviceNameV1{}, &RepositoryRejection{Reason: contracts.EnrollmentRejectionDeviceNameTaken}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO device_names (deployment_id,device_id,name,set_by_issuer,set_by_subject,set_at)
		VALUES ($1,$2,$3,$4,$5,$6)
		ON CONFLICT (deployment_id,device_id) DO UPDATE SET name=EXCLUDED.name, set_by_issuer=EXCLUDED.set_by_issuer,
			set_by_subject=EXCLUDED.set_by_subject, set_at=EXCLUDED.set_at
		WHERE device_names.name<>EXCLUDED.name`, s.deploymentID, deviceID, name, issuer, subject, now)
	var pgError *pgconn.PgError
	if errors.As(err, &pgError) && pgError.Code == postgresUniqueViolationSQLState {
		return contracts.DeviceNameV1{}, &RepositoryRejection{Reason: contracts.EnrollmentRejectionDeviceNameTaken}
	}
	if err != nil {
		return contracts.DeviceNameV1{}, repositoryUnavailable(err)
	}
	if err := repositoryCommit(tx); err != nil {
		return contracts.DeviceNameV1{}, err
	}
	return result, nil
}

// renameDevice serves PUT /console/api/devices/{id}/name.
func (s *InventoryService) renameDevice(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	if _, err := parseScopedQuery(r, s.repository.deploymentID, false); err != nil {
		if errors.Is(err, ErrDeviceStateScope) {
			http.Error(w, "selected deployment is not available", http.StatusForbidden)
			return
		}
		http.Error(w, "expected device name JSON without query parameters", http.StatusBadRequest)
		return
	}
	contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || contentType != "application/json" {
		http.Error(w, "expected device name JSON without query parameters", http.StatusBadRequest)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	defer r.Body.Close()
	data, err := io.ReadAll(r.Body)
	var update contracts.DeviceNameUpdateV1
	if err != nil || json.Unmarshal(data, &update) != nil || update.Validate() != nil {
		enrollmentError(w, contracts.EnvelopeRejectionInvalidPayload, http.StatusBadRequest)
		return
	}
	issuer, subject, ok := auth.SessionIdentity(r.Context())
	if !ok {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	result, err := s.repository.RenameDevice(r.Context(), r.PathValue("id"), update.Name, issuer, subject)
	if errors.Is(err, ErrRepositoryNotFound) {
		http.Error(w, "enrolled device not found", http.StatusNotFound)
		return
	}
	if err != nil {
		enrollmentRepositoryError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

// DeviceNames returns the current memorable names for the requested device IDs
// in this deployment. Devices without a name are omitted from the map.
func (s *PostgresRepository) DeviceNames(ctx context.Context, deviceIDs []string) (map[string]string, error) {
	names := make(map[string]string)
	if len(deviceIDs) == 0 {
		return names, nil
	}
	if s == nil || s.db == nil {
		return nil, ErrRepositoryUnavailable
	}
	seen := make(map[string]struct{}, len(deviceIDs))
	unique := make([]string, 0, len(deviceIDs))
	for _, id := range deviceIDs {
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		unique = append(unique, id)
	}
	if len(unique) == 0 {
		return names, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT device_id, name FROM device_names WHERE deployment_id=$1 AND device_id = ANY($2)`, s.deploymentID, unique)
	if err != nil {
		return nil, repositoryReadError(err)
	}
	defer rows.Close()
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			return nil, repositoryReadError(err)
		}
		if name != "" {
			names[id] = name
		}
	}
	if err := rows.Err(); err != nil {
		return nil, repositoryReadError(err)
	}
	return names, nil
}
