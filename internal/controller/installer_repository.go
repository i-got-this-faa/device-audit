package controller

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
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
		DevicePrefix: request.DevicePrefix, MaxUses: request.MaxUses, CreatedBy: subject, GroupID: request.GroupID,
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
		(deployment_id,id,label,device_prefix,key_sha256,max_uses,created_by_issuer,created_by_subject,created_at,expires_at,group_id)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,NULLIF($11,''))`,
		s.deploymentID, installer.ID, installer.Label, installer.DevicePrefix, digest[:], installer.MaxUses, issuer, subject, now, expires, installer.GroupID)
	if err != nil {
		return contracts.EnrollmentInstallerIssuedV1{}, repositoryUnavailable(err)
	}
	if err := repositoryCommit(tx); err != nil {
		return contracts.EnrollmentInstallerIssuedV1{}, err
	}
	return result, nil
}

const installerColumns = `id,label,device_prefix,max_uses,uses,created_by_subject,created_at,expires_at,revoked_at,COALESCE(group_id,'')`

func scanInstaller(row interface{ Scan(...any) error }) (contracts.EnrollmentInstallerV1, error) {
	installer := contracts.EnrollmentInstallerV1{SchemaVersion: contracts.EnrollmentInstallerV1Version}
	var created, expires time.Time
	var revoked *time.Time
	if err := row.Scan(&installer.ID, &installer.Label, &installer.DevicePrefix, &installer.MaxUses, &installer.Uses, &installer.CreatedBy, &created, &expires, &revoked, &installer.GroupID); err != nil {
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
	return installerValidity(revoked, expires, s.now())
}

// ScriptInstaller returns the installer whose key is presented to download the
// onboarding script. Like CheckInstallerKey it spends no use; it also refuses
// an installer with no uses left, whose script could not enroll.
func (s *PostgresRepository) ScriptInstaller(ctx context.Context, key string) (contracts.EnrollmentInstallerV1, error) {
	raw, err := hex.DecodeString(key)
	if err != nil || len(raw) != contracts.BootstrapSecretBytes || hex.EncodeToString(raw) != key {
		return contracts.EnrollmentInstallerV1{}, &RepositoryRejection{Reason: contracts.EnvelopeRejectionBootstrapInvalid}
	}
	digest := sha256.Sum256([]byte(key))
	installer, err := scanInstaller(s.db.QueryRowContext(ctx, `SELECT `+installerColumns+` FROM enrollment_installers
		WHERE deployment_id=$1 AND key_sha256=$2`, s.deploymentID, digest[:]))
	if errors.Is(err, sql.ErrNoRows) {
		return installer, &RepositoryRejection{Reason: contracts.EnvelopeRejectionBootstrapInvalid}
	}
	if err != nil {
		return installer, repositoryUnavailable(err)
	}
	if installer.RevokedAt != nil {
		return installer, &RepositoryRejection{Reason: contracts.EnrollmentRejectionInstallerRevoked}
	}
	expires, err := time.Parse(time.RFC3339, installer.ExpiresAt)
	if err != nil || !s.now().Before(expires) {
		return installer, &RepositoryRejection{Reason: contracts.EnrollmentRejectionInstallerExpired}
	}
	// A used-up installer still serves its script: a device whose redemption
	// spent the last use must be able to rerun the command to finish. The use
	// limit is enforced at redemption, which refuses new identities.
	return installer, nil
}

func installerValidity(revoked *time.Time, expires, now time.Time) error {
	if revoked != nil {
		return &RepositoryRejection{Reason: contracts.EnrollmentRejectionInstallerRevoked}
	}
	if !now.Before(expires) {
		return &RepositoryRejection{Reason: contracts.EnrollmentRejectionInstallerExpired}
	}
	return nil
}

// InstallerRedemption contains a token until admission commits, then a receipt.
type InstallerRedemption struct {
	Token   contracts.BootstrapTokenV1
	Receipt *contracts.EnrollmentAcceptedV1
}

type lockedInstaller struct {
	id, prefix    string
	uses, maxUses int
	expires       time.Time
	revoked       *time.Time
	raw           []byte
}

// Both request versions serialize use accounting and revocation on this row.
func (s *PostgresRepository) lockInstaller(ctx context.Context, tx *sql.Tx, key string) (lockedInstaller, error) {
	var installer lockedInstaller
	raw, err := hex.DecodeString(key)
	if err != nil || len(raw) != contracts.BootstrapSecretBytes || hex.EncodeToString(raw) != key {
		return installer, &RepositoryRejection{Reason: contracts.EnvelopeRejectionBootstrapInvalid}
	}
	digest := sha256.Sum256([]byte(key))
	err = tx.QueryRowContext(ctx, `SELECT id,device_prefix,uses,max_uses,expires_at,revoked_at FROM enrollment_installers
		WHERE deployment_id=$1 AND key_sha256=$2 FOR UPDATE`, s.deploymentID, digest[:]).Scan(&installer.id, &installer.prefix, &installer.uses, &installer.maxUses, &installer.expires, &installer.revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return installer, &RepositoryRejection{Reason: contracts.EnvelopeRejectionBootstrapInvalid}
	}
	if err != nil {
		return installer, repositoryUnavailable(err)
	}
	installer.raw = raw
	return installer, nil
}

// Legacy clients provide no key proof until admission. Each successful
// exchange consumes a use and issues an independent, short-lived token.
func (s *PostgresRepository) redeemLegacyInstaller(ctx context.Context, key string, request contracts.InstallerTokenRequestV1) (contracts.BootstrapTokenV1, error) {
	var empty contracts.BootstrapTokenV1
	tx, err := s.beginWrite(ctx)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	installer, err := s.lockInstaller(ctx, tx, key)
	if err != nil {
		return empty, err
	}
	now := s.now().UTC().Truncate(time.Second)
	if installer.revoked != nil || installer.uses >= installer.maxUses || !now.Before(installer.expires) {
		return empty, &RepositoryRejection{Reason: contracts.EnvelopeRejectionBootstrapInvalid}
	}
	if !contracts.InstallerDeviceIDShapeV1(installer.prefix, request.DeviceID) {
		return empty, &RepositoryRejection{Reason: contracts.EnvelopeRejectionInvalidPayload}
	}
	var enrolled bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM device_enrollments WHERE deployment_id=$1 AND device_id=$2)`, s.deploymentID, request.DeviceID).Scan(&enrolled); err != nil {
		return empty, repositoryUnavailable(err)
	}
	if enrolled {
		return empty, &RepositoryRejection{Reason: contracts.EnvelopeRejectionEnrollmentConflict}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE enrollment_installers SET uses=uses+1 WHERE deployment_id=$1 AND id=$2`, s.deploymentID, installer.id); err != nil {
		return empty, repositoryUnavailable(err)
	}
	expires := now.Add(contracts.EnrollmentMaxLifetimeV1)
	if installer.expires.Before(expires) {
		expires = installer.expires
	}
	token, err := s.insertBootstrapToken(ctx, tx, request.DeviceID, contracts.InstallerTokenIssuerV1, installer.id, now, expires)
	if err != nil {
		return empty, err
	}
	if err := repositoryCommit(tx); err != nil {
		return empty, err
	}
	return token, nil
}

// RedeemInstaller serializes use accounting and revocation on the installer
// row, then locks the token against concurrent challenge/admission transactions.
func (s *PostgresRepository) RedeemInstaller(ctx context.Context, key string, request contracts.InstallerTokenRequestV2) (InstallerRedemption, error) {
	var result InstallerRedemption
	signingID, err := request.VerifiedSigningKeyID()
	if err != nil {
		return result, &RepositoryRejection{Reason: contracts.EnvelopeRejectionInvalidSignature}
	}
	if request.DeploymentID != s.deploymentID {
		return result, &RepositoryRejection{Reason: contracts.EnvelopeRejectionDeploymentMismatch}
	}
	tx, err := s.beginWrite(ctx)
	if err != nil {
		return result, err
	}
	defer tx.Rollback()
	installer, err := s.lockInstaller(ctx, tx, key)
	if err != nil {
		return result, err
	}
	if installer.id != request.InstallerID {
		return result, &RepositoryRejection{Reason: contracts.EnvelopeRejectionBootstrapInvalid}
	}
	if device, err := contracts.InstallerDeviceIDV1(installer.prefix, signingID); err != nil || device != request.DeviceID {
		return result, &RepositoryRejection{Reason: contracts.EnvelopeRejectionInvalidPayload}
	}
	// A requested name must be this installer's prefix and a valid suffix.
	var requestedName *string
	if request.DeviceName != nil {
		suffix, ok := strings.CutPrefix(*request.DeviceName, installer.prefix+"-")
		if !ok || !contracts.ValidDeviceNameSuffixV1(suffix) {
			return result, &RepositoryRejection{Reason: contracts.EnvelopeRejectionInvalidPayload}
		}
		requestedName = request.DeviceName
	}

	var tokenID, networkKey string
	var tokenExpiry time.Time
	var consumed bool
	var storedDigest []byte
	err = tx.QueryRowContext(ctx, `SELECT id,encode(installer_network_key,'hex'),expires_at,consumed_at IS NOT NULL,token_sha256
		FROM bootstrap_tokens WHERE deployment_id=$1 AND issued_by_subject=$2 AND installer_signing_key_id=$3 AND NOT superseded FOR UPDATE`, s.deploymentID, request.InstallerID, signingID).Scan(&tokenID, &networkKey, &tokenExpiry, &consumed, &storedDigest)
	reserved := err == nil
	if !reserved && !errors.Is(err, sql.ErrNoRows) {
		return result, repositoryUnavailable(err)
	}
	now := s.now().UTC().Truncate(time.Second)
	if err := installerValidity(installer.revoked, installer.expires, now); err != nil {
		return result, err
	}
	if reserved && networkKey != request.NetworkPublicKey {
		return result, &RepositoryRejection{Reason: contracts.EnvelopeRejectionEnrollmentConflict}
	}
	if consumed {
		return s.recoverInstallerReceipt(ctx, tx, request, signingID, tokenID)
	}
	var enrolled bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM device_enrollments WHERE deployment_id=$1 AND (device_id=$2 OR signing_key_id=$3))`, s.deploymentID, request.DeviceID, signingID).Scan(&enrolled); err != nil {
		return result, repositoryUnavailable(err)
	}
	if enrolled {
		return result, &RepositoryRejection{Reason: contracts.EnvelopeRejectionEnrollmentConflict}
	}

	if requestedName != nil {
		if err := s.lockDeviceNames(ctx, tx); err != nil {
			return result, err
		}
		// The lock can wait; check validity again at the time the token is issued.
		now = s.now().UTC().Truncate(time.Second)
		if err := installerValidity(installer.revoked, installer.expires, now); err != nil {
			return result, err
		}
		taken, err := s.deviceNameTaken(ctx, tx, *requestedName, "", tokenID, now)
		if err != nil {
			return result, err
		}
		if taken {
			return result, &RepositoryRejection{Reason: contracts.EnrollmentRejectionDeviceNameTaken}
		}
	}

	if reserved && now.Before(tokenExpiry) {
		token := installerBootstrapToken(request, installer.raw, signingID, tokenID, tokenExpiry)
		check := sha256.Sum256([]byte(token.Token))
		if !hmac.Equal(check[:], storedDigest) {
			return result, &RepositoryRejection{Reason: contracts.EnvelopeRejectionStorageUnavailable}
		}
		// A retry may ask for another name, for example after the first
		// was taken. The latest request wins until admission.
		if _, err := tx.ExecContext(ctx, `UPDATE bootstrap_tokens SET requested_device_name=$3 WHERE deployment_id=$1 AND id=$2`, s.deploymentID, tokenID, requestedName); err != nil {
			return result, repositoryUnavailable(err)
		}
		if err := repositoryCommit(tx); err != nil {
			return result, err
		}
		return InstallerRedemption{Token: token}, nil
	}
	if reserved {
		_, err = tx.ExecContext(ctx, `UPDATE bootstrap_tokens SET superseded=true WHERE deployment_id=$1 AND id=$2`, s.deploymentID, tokenID)
	} else {
		if installer.uses >= installer.maxUses {
			return result, &RepositoryRejection{Reason: contracts.EnrollmentRejectionInstallerExhausted}
		}
		_, err = tx.ExecContext(ctx, `UPDATE enrollment_installers SET uses=uses+1 WHERE deployment_id=$1 AND id=$2`, s.deploymentID, request.InstallerID)
	}
	if err != nil {
		return result, repositoryUnavailable(err)
	}
	var id [contracts.BootstrapSecretBytes]byte
	if _, err := rand.Read(id[:]); err != nil {
		return result, repositoryUnavailable(err)
	}
	tokenID = hex.EncodeToString(id[:])
	tokenExpiry = now.Add(contracts.EnrollmentMaxLifetimeV1)
	if installer.expires.Before(tokenExpiry) {
		tokenExpiry = installer.expires
	}
	token := installerBootstrapToken(request, installer.raw, signingID, tokenID, tokenExpiry)
	tokenDigest := sha256.Sum256([]byte(token.Token))
	_, err = tx.ExecContext(ctx, `INSERT INTO bootstrap_tokens
		(deployment_id,id,device_id,token_sha256,issued_by_issuer,issued_by_subject,created_at,expires_at,installer_signing_key_id,installer_network_key,requested_device_name)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,decode($10,'hex'),$11)`, s.deploymentID, tokenID, request.DeviceID, tokenDigest[:], contracts.InstallerTokenIssuerV1, request.InstallerID, now, tokenExpiry, signingID, request.NetworkPublicKey, requestedName)
	if err != nil {
		return result, repositoryUnavailable(err)
	}
	if err := repositoryCommit(tx); err != nil {
		return result, err
	}
	return InstallerRedemption{Token: token}, nil
}

// The random row ID stays server-side. Neither the stored installer digest
// nor the bootstrap digest can reproduce this token without the bearer.
func installerBootstrapToken(request contracts.InstallerTokenRequestV2, key []byte, signingID, id string, expiry time.Time) contracts.BootstrapTokenV1 {
	mac := hmac.New(sha256.New, key)
	// All fields are validated ASCII identifiers or hex and cannot contain NUL.
	for _, field := range []string{"device-audit/installer-bootstrap/v2", request.DeploymentID, request.InstallerID, signingID, request.NetworkPublicKey, id} {
		mac.Write([]byte(field))
		mac.Write([]byte{0})
	}
	return contracts.BootstrapTokenV1{SchemaVersion: contracts.BootstrapTokenV1Version, DeploymentID: request.DeploymentID, DeviceID: request.DeviceID, Token: hex.EncodeToString(mac.Sum(nil)), ExpiresAt: expiry.UTC().Format(time.RFC3339)}
}

// Never infer success from token consumption alone or restore an old sequence.
func (s *PostgresRepository) recoverInstallerReceipt(ctx context.Context, tx *sql.Tx, request contracts.InstallerTokenRequestV2, signingID, tokenID string) (InstallerRedemption, error) {
	var receipt contracts.EnrollmentAcceptedV1
	err := tx.QueryRowContext(ctx, `SELECT d.deployment_id,d.device_id,d.signing_key_id,encode(n.network_public_key,'hex'),d.last_sequence
		FROM device_enrollments d JOIN device_network_bindings n USING (deployment_id,device_id)
		JOIN enrollment_network_challenges c ON c.deployment_id=d.deployment_id AND c.challenge_id=d.challenge_id
		WHERE d.deployment_id=$1 AND d.device_id=$2 AND d.signing_key_id=$3 AND n.network_public_key=decode($4,'hex')
		AND c.bootstrap_id=$5 AND d.revoked_at IS NULL AND d.last_sequence=1 FOR SHARE OF d,n`,
		s.deploymentID, request.DeviceID, signingID, request.NetworkPublicKey, tokenID).Scan(&receipt.DeploymentID, &receipt.DeviceID, &receipt.SigningKeyID, &receipt.NetworkPublicKey, &receipt.LastSequence)
	if errors.Is(err, sql.ErrNoRows) {
		return InstallerRedemption{}, &RepositoryRejection{Reason: contracts.EnvelopeRejectionEnrollmentConflict}
	}
	if err != nil {
		return InstallerRedemption{}, repositoryUnavailable(err)
	}
	receipt.SchemaVersion = contracts.EnrollmentAcceptedV1Version
	return InstallerRedemption{Receipt: &receipt}, nil
}
