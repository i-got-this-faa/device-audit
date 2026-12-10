package controller

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// EnrollmentSettings returns the saved controller origins, or
// ErrRepositoryNotFound when an administrator has not saved any.
func (s *PostgresRepository) EnrollmentSettings(ctx context.Context) (contracts.EnrollmentSettingsV1, error) {
	settings := contracts.EnrollmentSettingsV1{SchemaVersion: contracts.EnrollmentSettingsV1Version}
	var origins []byte
	var ca sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT origins,ca_pem FROM enrollment_settings WHERE deployment_id=$1`, s.deploymentID).Scan(&origins, &ca)
	if err != nil {
		return settings, repositoryReadError(err)
	}
	if err := json.Unmarshal(origins, &settings.Origins); err != nil {
		return settings, repositoryUnavailable(err)
	}
	if ca.Valid {
		settings.CAPEM = &ca.String
	}
	if err := settings.Validate(); err != nil {
		return settings, repositoryUnavailable(err)
	}
	return settings, nil
}

func (s *PostgresRepository) SaveEnrollmentSettings(ctx context.Context, settings contracts.EnrollmentSettingsV1, issuer, subject string) (contracts.EnrollmentSettingsV1, error) {
	if err := settings.Validate(); err != nil || issuer == "" || subject == "" {
		return settings, &RepositoryRejection{Reason: contracts.EnvelopeRejectionInvalidPayload}
	}
	if settings.CAPEM != nil {
		// Store the canonical form; Validate has already accepted it.
		canonical, _ := contracts.CanonicalEnrollmentCAPEMV1(*settings.CAPEM)
		settings.CAPEM = &canonical
	}
	origins, _ := json.Marshal(settings.Origins)
	tx, err := s.beginWrite(ctx)
	if err != nil {
		return settings, err
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, `INSERT INTO enrollment_settings
		(deployment_id,origins,ca_pem,updated_by_issuer,updated_by_subject,updated_at) VALUES ($1,$2,$3,$4,$5,$6)
		ON CONFLICT (deployment_id) DO UPDATE SET origins=EXCLUDED.origins, ca_pem=EXCLUDED.ca_pem,
		updated_by_issuer=EXCLUDED.updated_by_issuer, updated_by_subject=EXCLUDED.updated_by_subject, updated_at=EXCLUDED.updated_at`,
		s.deploymentID, origins, settings.CAPEM, issuer, subject, s.now().UTC())
	if err != nil {
		return settings, repositoryUnavailable(err)
	}
	return settings, repositoryCommit(tx)
}

// CreateInstaller stores a new installer and returns its key once, inside the
// endpoint config built from settings.
func (s *PostgresRepository) CreateInstaller(ctx context.Context, request contracts.EnrollmentInstallerRequestV1, settings contracts.EnrollmentSettingsV1, issuer, subject string) (contracts.EnrollmentInstallerIssuedV1, error) {
	var result contracts.EnrollmentInstallerIssuedV1
	if err := request.Validate(); err != nil || settings.Validate() != nil || issuer == "" || subject == "" {
		return result, &RepositoryRejection{Reason: contracts.EnvelopeRejectionInvalidPayload}
	}
	var key [contracts.BootstrapSecretBytes]byte
	var id [16]byte
	if _, err := rand.Read(key[:]); err != nil {
		return result, repositoryUnavailable(err)
	}
	if _, err := rand.Read(id[:]); err != nil {
		return result, repositoryUnavailable(err)
	}
	now := s.now().UTC().Truncate(time.Second)
	expires := now.Add(time.Duration(request.LifetimeHours) * time.Hour)
	installer := contracts.EnrollmentInstallerV1{
		SchemaVersion: contracts.EnrollmentInstallerV1Version, ID: hex.EncodeToString(id[:]), Label: request.Label,
		DevicePrefix: request.DevicePrefix, MaxUses: request.MaxUses, CreatedBy: subject,
		CreatedAt: now.Format(time.RFC3339), ExpiresAt: expires.Format(time.RFC3339),
	}
	result = contracts.EnrollmentInstallerIssuedV1{
		SchemaVersion: contracts.EnrollmentInstallerIssuedV1Version, Installer: installer,
		Config: contracts.EnrollmentConfigV1{
			SchemaVersion: contracts.EnrollmentConfigV1Version, DeploymentID: s.deploymentID, InstallerID: installer.ID,
			Origins: settings.Origins, CAPEM: settings.CAPEM, DevicePrefix: request.DevicePrefix,
			InstallerKey: hex.EncodeToString(key[:]), ExpiresAt: installer.ExpiresAt,
		},
	}
	if err := result.Validate(); err != nil {
		return contracts.EnrollmentInstallerIssuedV1{}, &RepositoryRejection{Reason: contracts.EnvelopeRejectionInvalidPayload}
	}
	digest := sha256.Sum256([]byte(result.Config.InstallerKey))
	tx, err := s.beginWrite(ctx)
	if err != nil {
		return contracts.EnrollmentInstallerIssuedV1{}, err
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, `INSERT INTO enrollment_installers
		(deployment_id,id,label,device_prefix,key_sha256,max_uses,created_by_issuer,created_by_subject,created_at,expires_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		s.deploymentID, installer.ID, installer.Label, installer.DevicePrefix, digest[:], installer.MaxUses, issuer, subject, now, expires)
	if err != nil {
		return contracts.EnrollmentInstallerIssuedV1{}, repositoryUnavailable(err)
	}
	if err := repositoryCommit(tx); err != nil {
		return contracts.EnrollmentInstallerIssuedV1{}, err
	}
	return result, nil
}

const installerColumns = `id,label,device_prefix,max_uses,uses,created_by_subject,created_at,expires_at,revoked_at`

func scanInstaller(row interface{ Scan(...any) error }) (contracts.EnrollmentInstallerV1, error) {
	installer := contracts.EnrollmentInstallerV1{SchemaVersion: contracts.EnrollmentInstallerV1Version}
	var created, expires time.Time
	var revoked *time.Time
	if err := row.Scan(&installer.ID, &installer.Label, &installer.DevicePrefix, &installer.MaxUses, &installer.Uses, &installer.CreatedBy, &created, &expires, &revoked); err != nil {
		return installer, err
	}
	installer.CreatedAt, installer.ExpiresAt = created.UTC().Format(time.RFC3339), expires.UTC().Format(time.RFC3339)
	if revoked != nil {
		value := revoked.UTC().Truncate(time.Second).Format(time.RFC3339)
		installer.RevokedAt = &value
	}
	return installer, nil
}

// ListInstallers returns every installer, newest first.
func (s *PostgresRepository) ListInstallers(ctx context.Context) ([]contracts.EnrollmentInstallerV1, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+installerColumns+` FROM enrollment_installers
		WHERE deployment_id=$1 ORDER BY created_at DESC, id`, s.deploymentID)
	if err != nil {
		return nil, repositoryUnavailable(err)
	}
	defer rows.Close()
	installers := []contracts.EnrollmentInstallerV1{}
	for rows.Next() {
		installer, err := scanInstaller(rows)
		if err != nil {
			return nil, repositoryUnavailable(err)
		}
		installers = append(installers, installer)
	}
	if err := rows.Err(); err != nil {
		return nil, repositoryUnavailable(err)
	}
	return installers, nil
}

// RevokeInstaller stops the installer key and expires every unused token it
// issued, so revocation takes effect before those tokens would expire. The
// revocation is journaled before commit, so restoring an older backup cannot
// revive the key. Revoking again returns the first revocation, not created.
func (s *PostgresRepository) RevokeInstaller(ctx context.Context, id, issuer, subject string) (contracts.EnrollmentInstallerV1, bool, error) {
	var installer contracts.EnrollmentInstallerV1
	if issuer == "" || subject == "" {
		return installer, false, &RepositoryRejection{Reason: contracts.EnvelopeRejectionInvalidPayload}
	}
	tx, err := s.beginWrite(ctx)
	if err != nil {
		return installer, false, err
	}
	defer tx.Rollback()
	installer, err = scanInstaller(tx.QueryRowContext(ctx, `SELECT `+installerColumns+` FROM enrollment_installers
		WHERE deployment_id=$1 AND id=$2 FOR UPDATE`, s.deploymentID, id))
	if err != nil {
		return installer, false, repositoryReadError(err)
	}
	if installer.RevokedAt != nil {
		return installer, false, nil
	}
	// Read the clock after locking: a redemption that held the lock is ordered first.
	now := s.now().UTC().Truncate(time.Microsecond)
	installer, err = scanInstaller(tx.QueryRowContext(ctx, `UPDATE enrollment_installers SET revoked_at=$3, revoked_by_subject=$4
		WHERE deployment_id=$1 AND id=$2 RETURNING `+installerColumns, s.deploymentID, id, now, subject))
	if err != nil {
		return installer, false, repositoryUnavailable(err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE bootstrap_tokens SET expires_at=GREATEST($4, created_at + interval '1 microsecond')
		WHERE deployment_id=$1 AND issued_by_issuer=$2 AND issued_by_subject=$3 AND consumed_at IS NULL AND expires_at > $4`,
		s.deploymentID, contracts.InstallerTokenIssuerV1, id, now); err != nil {
		return installer, false, repositoryUnavailable(err)
	}
	if err := s.journalInstaller(id, now, issuer, subject); err != nil {
		return installer, false, err
	}
	if err := repositoryCommit(tx); err != nil {
		return installer, false, err
	}
	return installer, true, nil
}

// RedeemInstaller exchanges a live installer key for a one-use bootstrap token
// for deviceID. Every exchange counts as a use, including one whose response
// is lost. Unknown, revoked, expired and exhausted keys are indistinguishable.
// CheckInstallerKey accepts the key of an installer of this deployment that is
// neither revoked nor expired. It spends no use: it authorizes reading mesh
// delivery for a device that the installer may already have enrolled.
func (s *PostgresRepository) CheckInstallerKey(ctx context.Context, key string) error {
	raw, err := hex.DecodeString(key)
	if err != nil || len(raw) != contracts.BootstrapSecretBytes || hex.EncodeToString(raw) != key {
		return &RepositoryRejection{Reason: contracts.EnvelopeRejectionBootstrapInvalid}
	}
	digest := sha256.Sum256([]byte(key))
	var expires time.Time
	var revoked *time.Time
	err = s.db.QueryRowContext(ctx, `SELECT expires_at,revoked_at FROM enrollment_installers
		WHERE deployment_id=$1 AND key_sha256=$2`, s.deploymentID, digest[:]).Scan(&expires, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return &RepositoryRejection{Reason: contracts.EnvelopeRejectionBootstrapInvalid}
	}
	if err != nil {
		return repositoryUnavailable(err)
	}
	if revoked != nil || !s.now().UTC().Before(expires) {
		return &RepositoryRejection{Reason: contracts.EnvelopeRejectionBootstrapInvalid}
	}
	return nil
}

func (s *PostgresRepository) RedeemInstaller(ctx context.Context, key string, request contracts.InstallerTokenRequestV1) (contracts.BootstrapTokenV1, error) {
	var result contracts.BootstrapTokenV1
	if err := request.Validate(); err != nil {
		return result, &RepositoryRejection{Reason: contracts.EnvelopeRejectionInvalidPayload}
	}
	raw, err := hex.DecodeString(key)
	if err != nil || len(raw) != contracts.BootstrapSecretBytes || hex.EncodeToString(raw) != key {
		return result, &RepositoryRejection{Reason: contracts.EnvelopeRejectionBootstrapInvalid}
	}
	digest := sha256.Sum256([]byte(key))
	tx, err := s.beginWrite(ctx)
	if err != nil {
		return result, err
	}
	defer tx.Rollback()
	var id, prefix string
	var uses, maxUses int
	var expires time.Time
	var revoked *time.Time
	err = tx.QueryRowContext(ctx, `SELECT id,device_prefix,uses,max_uses,expires_at,revoked_at FROM enrollment_installers
		WHERE deployment_id=$1 AND key_sha256=$2 FOR UPDATE`, s.deploymentID, digest[:]).Scan(&id, &prefix, &uses, &maxUses, &expires, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return result, &RepositoryRejection{Reason: contracts.EnvelopeRejectionBootstrapInvalid}
	}
	if err != nil {
		return result, repositoryUnavailable(err)
	}
	now := s.now().UTC().Truncate(time.Second)
	if revoked != nil || uses >= maxUses || !now.Before(expires) {
		return result, &RepositoryRejection{Reason: contracts.EnvelopeRejectionBootstrapInvalid}
	}
	if !contracts.InstallerDeviceIDShapeV1(prefix, request.DeviceID) {
		return result, &RepositoryRejection{Reason: contracts.EnvelopeRejectionInvalidPayload}
	}
	var enrolled bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM device_enrollments WHERE deployment_id=$1 AND device_id=$2)`, s.deploymentID, request.DeviceID).Scan(&enrolled); err != nil {
		return result, repositoryUnavailable(err)
	}
	if enrolled {
		return result, &RepositoryRejection{Reason: contracts.EnvelopeRejectionEnrollmentConflict}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE enrollment_installers SET uses=uses+1 WHERE deployment_id=$1 AND id=$2`, s.deploymentID, id); err != nil {
		return result, repositoryUnavailable(err)
	}
	// A token never outlives its installer.
	tokenExpires := now.Add(contracts.EnrollmentMaxLifetimeV1)
	if expires.Before(tokenExpires) {
		tokenExpires = expires.UTC()
	}
	result, err = s.insertBootstrapToken(ctx, tx, request.DeviceID, contracts.InstallerTokenIssuerV1, id, now, tokenExpires)
	if err != nil {
		return contracts.BootstrapTokenV1{}, err
	}
	if err := repositoryCommit(tx); err != nil {
		return contracts.BootstrapTokenV1{}, err
	}
	return result, nil
}
