package controller

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/jackc/pgx/v5/pgconn"
	"golang.org/x/crypto/nacl/box"
)

// NET06 #130 rotates the admitted signing key and the admitted network key
// independently. History keeps every key. A superseded or revoked network key
// cannot rejoin. Sequence is the shared evidence mark and is never rewound.
// Networking keys, device signatures and chain commitments stay separate.

type identityRotationRepository interface {
	RotateSigningKey(context.Context, contracts.SigningRotationV1) (contracts.IdentityRotationReceiptV1, bool, error)
	BeginNetworkRotation(context.Context, contracts.NetworkRotationStartV1) (contracts.NetworkRotationChallengeV1, bool, error)
	CompleteNetworkRotation(context.Context, string, contracts.NetworkRotationV1) (contracts.IdentityRotationReceiptV1, bool, error)
}

type rotationDevice struct {
	signingKeyID string
	publicKey    []byte
	networkKey   []byte
	lastSequence uint64
	revokedAt    *time.Time
}

func (s *PostgresRepository) lockRotationDevice(ctx context.Context, tx *sql.Tx, deviceID string) (rotationDevice, error) {
	var device rotationDevice
	err := tx.QueryRowContext(ctx, `SELECT d.signing_key_id, d.public_key, n.network_public_key, d.last_sequence, d.revoked_at
		FROM device_enrollments d
		JOIN device_network_bindings n USING (deployment_id, device_id)
		WHERE d.deployment_id=$1 AND d.device_id=$2 FOR UPDATE OF d, n`, s.deploymentID, deviceID).
		Scan(&device.signingKeyID, &device.publicKey, &device.networkKey, &device.lastSequence, &device.revokedAt)
	if err != nil {
		return rotationDevice{}, repositoryReadError(err)
	}
	return device, nil
}

func rotationRequestDigest(signing []byte, signature string) ([]byte, error) {
	encoded, err := contracts.EnvelopeRequestSHA256V1(signing, signature)
	if err != nil {
		return nil, err
	}
	return decodeRepositoryDigest(encoded), nil
}

func (s *PostgresRepository) rotationReceipt(ctx context.Context, q dbQueryer, deviceID string, digest []byte) (contracts.IdentityRotationReceiptV1, bool, error) {
	var receipt contracts.IdentityRotationReceiptV1
	var sequence uint64
	var signing, previousSigning string
	var network, previousNetwork []byte
	var rotated time.Time
	var kind string
	err := q.QueryRowContext(ctx, `SELECT kind, sequence, signing_key_id, previous_signing_key_id, network_public_key, previous_network_public_key, rotated_at
		FROM device_identity_rotations WHERE deployment_id=$1 AND device_id=$2 AND request_sha256=$3`,
		s.deploymentID, deviceID, digest).Scan(&kind, &sequence, &signing, &previousSigning, &network, &previousNetwork, &rotated)
	if errors.Is(err, sql.ErrNoRows) {
		return receipt, false, nil
	}
	if err != nil {
		return receipt, false, repositoryUnavailable(err)
	}
	receipt = contracts.IdentityRotationReceiptV1{
		SchemaVersion: contracts.IdentityRotationReceiptV1Version, Status: "accepted", DeploymentID: s.deploymentID, DeviceID: deviceID,
		Kind: kind, RequestSHA256: hex.EncodeToString(digest), Sequence: sequence, SigningKeyID: signing, PreviousSigningKeyID: previousSigning,
		NetworkPublicKey: hex.EncodeToString(network), PreviousNetworkPublicKey: hex.EncodeToString(previousNetwork),
		LastSequence: &sequence, RotatedAt: rotated.UTC().Truncate(time.Second).Format(time.RFC3339),
	}
	return receipt, true, nil
}

func (s *PostgresRepository) rotationSequenceTaken(ctx context.Context, q dbQueryer, deviceID string, sequence uint64, digest []byte) (bool, error) {
	var stored []byte
	err := q.QueryRowContext(ctx, `SELECT request_sha256 FROM device_identity_rotations WHERE deployment_id=$1 AND device_id=$2 AND sequence=$3`,
		s.deploymentID, deviceID, sequence).Scan(&stored)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, repositoryUnavailable(err)
	}
	return !hmac.Equal(stored, digest), nil
}

func (s *PostgresRepository) insertRotation(ctx context.Context, tx *sql.Tx, kind, deviceID string, sequence uint64, digest []byte, receipt contracts.IdentityRotationReceiptV1, at time.Time) error {
	network, _ := hex.DecodeString(receipt.NetworkPublicKey)
	previousNetwork, _ := hex.DecodeString(receipt.PreviousNetworkPublicKey)
	_, err := tx.ExecContext(ctx, `INSERT INTO device_identity_rotations
		(deployment_id, device_id, sequence, kind, request_sha256, signing_key_id, previous_signing_key_id, network_public_key, previous_network_public_key, rotated_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, s.deploymentID, deviceID, sequence, kind, digest, receipt.SigningKeyID, receipt.PreviousSigningKeyID, network, previousNetwork, at)
	if err != nil {
		var pgError *pgconn.PgError
		if errors.As(err, &pgError) && pgError.Code == postgresUniqueViolationSQLState {
			return &RepositoryRejection{Reason: contracts.EnvelopeRejectionEnrollmentConflict}
		}
		return repositoryUnavailable(err)
	}
	return nil
}

func rotationKeyConflict(err error) error {
	var pgError *pgconn.PgError
	if errors.As(err, &pgError) && (pgError.Code == postgresUniqueViolationSQLState || pgError.Code == "23000" || pgError.Code == "23514") {
		return &RepositoryRejection{Reason: contracts.EnvelopeRejectionEnrollmentConflict}
	}
	return repositoryUnavailable(err)
}

// RotateSigningKey admits a new Ed25519 key and keeps the X25519 key. An exact
// retry returns the original receipt. The shared sequence is consumed once.
func (s *PostgresRepository) RotateSigningKey(ctx context.Context, request contracts.SigningRotationV1) (contracts.IdentityRotationReceiptV1, bool, error) {
	if request.DeploymentID != s.deploymentID {
		return contracts.IdentityRotationReceiptV1{}, false, &RepositoryRejection{Reason: contracts.EnvelopeRejectionDeploymentMismatch}
	}
	if err := request.Validate(); err != nil {
		return contracts.IdentityRotationReceiptV1{}, false, &RepositoryRejection{Reason: contracts.EnvelopeRejectionInvalidPayload}
	}
	signing, err := request.SigningBytes()
	if err != nil {
		return contracts.IdentityRotationReceiptV1{}, false, &RepositoryRejection{Reason: contracts.EnvelopeRejectionInvalidPayload}
	}
	digest, err := rotationRequestDigest(signing, request.Signature)
	if err != nil {
		return contracts.IdentityRotationReceiptV1{}, false, &RepositoryRejection{Reason: contracts.EnvelopeRejectionInvalidPayload}
	}
	tx, err := s.beginWrite(ctx)
	if err != nil {
		return contracts.IdentityRotationReceiptV1{}, false, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT set_config('device_audit.signing_rotation', 'admit', true)`); err != nil {
		return contracts.IdentityRotationReceiptV1{}, false, repositoryUnavailable(err)
	}
	if existing, found, err := s.rotationReceipt(ctx, tx, request.DeviceID, digest); err != nil || found {
		if found && (existing.Kind != contracts.IdentityRotationKindSigning || existing.Sequence != request.Sequence) {
			return contracts.IdentityRotationReceiptV1{}, false, &RepositoryRejection{Reason: contracts.EnvelopeRejectionReplay}
		}
		return existing, false, err
	}
	device, err := s.lockRotationDevice(ctx, tx, request.DeviceID)
	if err != nil {
		if errors.Is(err, ErrRepositoryNotFound) {
			return contracts.IdentityRotationReceiptV1{}, false, &RepositoryRejection{Reason: contracts.EnvelopeRejectionUnknownDevice}
		}
		return contracts.IdentityRotationReceiptV1{}, false, err
	}
	// The receipt may have committed while this request waited on the lock.
	if existing, found, err := s.rotationReceipt(ctx, tx, request.DeviceID, digest); err != nil || found {
		if found && (existing.Kind != contracts.IdentityRotationKindSigning || existing.Sequence != request.Sequence) {
			return contracts.IdentityRotationReceiptV1{}, false, &RepositoryRejection{Reason: contracts.EnvelopeRejectionReplay}
		}
		return existing, false, err
	}
	if taken, err := s.rotationSequenceTaken(ctx, tx, request.DeviceID, request.Sequence, digest); err != nil || taken {
		if taken {
			err = &RepositoryRejection{Reason: contracts.EnvelopeRejectionReplay, LastSequence: &device.lastSequence}
		}
		return contracts.IdentityRotationReceiptV1{}, false, err
	}
	if device.revokedAt != nil {
		return contracts.IdentityRotationReceiptV1{}, false, &RepositoryRejection{Reason: contracts.EnvelopeRejectionRevokedKey, LastSequence: &device.lastSequence}
	}
	if request.SigningKeyID != device.signingKeyID || request.NetworkPublicKey != hex.EncodeToString(device.networkKey) || request.VerifySignature(device.publicKey) != nil {
		return contracts.IdentityRotationReceiptV1{}, false, &RepositoryRejection{Reason: contracts.EnvelopeRejectionKeyMismatch}
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	if reason, err := request.Freshness(now, device.lastSequence); err != nil {
		return contracts.IdentityRotationReceiptV1{}, false, err
	} else if reason != "" {
		rejection := &RepositoryRejection{Reason: reason}
		if reason == contracts.EnvelopeRejectionReplay {
			rejection.LastSequence = &device.lastSequence
		}
		return contracts.IdentityRotationReceiptV1{}, false, rejection
	}
	raw, _ := hex.DecodeString(request.NewPublicKey)
	ended, err := tx.ExecContext(ctx, `UPDATE device_key_history SET ended_at=$4, end_reason='superseded', actor_issuer=$5, actor_subject=$6
		WHERE deployment_id=$1 AND device_id=$2 AND signing_key_id=$3 AND ended_at IS NULL`,
		s.deploymentID, request.DeviceID, device.signingKeyID, now, "device-audit:admitted-signing-key", device.signingKeyID)
	if err != nil {
		return contracts.IdentityRotationReceiptV1{}, false, repositoryUnavailable(err)
	}
	if rows, _ := ended.RowsAffected(); rows != 1 {
		return contracts.IdentityRotationReceiptV1{}, false, repositoryUnavailable(errors.New("admitted signing key history was not open"))
	}
	if _, err := tx.ExecContext(ctx, `UPDATE device_enrollments SET signing_key_id=$3, public_key=$4, last_sequence=$5
		WHERE deployment_id=$1 AND device_id=$2`, s.deploymentID, request.DeviceID, request.NewSigningKeyID, raw, request.Sequence); err != nil {
		return contracts.IdentityRotationReceiptV1{}, false, rotationKeyConflict(err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO device_key_history (deployment_id, device_id, signing_key_id, public_key, valid_from)
		VALUES ($1,$2,$3,$4,$5)`, s.deploymentID, request.DeviceID, request.NewSigningKeyID, raw, now); err != nil {
		return contracts.IdentityRotationReceiptV1{}, false, rotationKeyConflict(err)
	}
	receipt := contracts.IdentityRotationReceiptV1{
		SchemaVersion: contracts.IdentityRotationReceiptV1Version, Status: "accepted", DeploymentID: s.deploymentID, DeviceID: request.DeviceID,
		Kind: contracts.IdentityRotationKindSigning, RequestSHA256: hex.EncodeToString(digest), Sequence: request.Sequence,
		SigningKeyID: request.NewSigningKeyID, PreviousSigningKeyID: device.signingKeyID,
		NetworkPublicKey: request.NetworkPublicKey, PreviousNetworkPublicKey: request.NetworkPublicKey,
		LastSequence: &request.Sequence, RotatedAt: now.Truncate(time.Second).Format(time.RFC3339),
	}
	if err := s.insertRotation(ctx, tx, contracts.IdentityRotationKindSigning, request.DeviceID, request.Sequence, digest, receipt, now); err != nil {
		return contracts.IdentityRotationReceiptV1{}, false, err
	}
	if err := repositoryCommit(tx); err != nil {
		return contracts.IdentityRotationReceiptV1{}, false, err
	}
	return receipt, true, nil
}

// BeginNetworkRotation seals a one-use proof to the proposed X25519 key. The
// current network key stays admitted until CompleteNetworkRotation commits.
func (s *PostgresRepository) BeginNetworkRotation(ctx context.Context, request contracts.NetworkRotationStartV1) (contracts.NetworkRotationChallengeV1, bool, error) {
	var challenge contracts.NetworkRotationChallengeV1
	if request.DeploymentID != s.deploymentID {
		return challenge, false, &RepositoryRejection{Reason: contracts.EnvelopeRejectionDeploymentMismatch}
	}
	if err := request.Validate(); err != nil {
		return challenge, false, &RepositoryRejection{Reason: contracts.EnvelopeRejectionInvalidPayload}
	}
	signing, err := request.SigningBytes()
	if err != nil {
		return challenge, false, &RepositoryRejection{Reason: contracts.EnvelopeRejectionInvalidPayload}
	}
	digest, err := rotationRequestDigest(signing, request.Signature)
	if err != nil {
		return challenge, false, &RepositoryRejection{Reason: contracts.EnvelopeRejectionInvalidPayload}
	}
	tx, err := s.beginWrite(ctx)
	if err != nil {
		return challenge, false, err
	}
	defer tx.Rollback()
	device, err := s.lockRotationDevice(ctx, tx, request.DeviceID)
	if err != nil {
		if errors.Is(err, ErrRepositoryNotFound) {
			return challenge, false, &RepositoryRejection{Reason: contracts.EnvelopeRejectionUnknownDevice}
		}
		return challenge, false, err
	}
	if device.revokedAt != nil {
		return challenge, false, &RepositoryRejection{Reason: contracts.EnvelopeRejectionRevokedKey}
	}
	if existing, found, err := s.networkChallenge(ctx, tx, request.DeviceID, request.Sequence); err != nil || found {
		if err != nil {
			return challenge, false, err
		}
		if !hmac.Equal(existing.digest, digest) {
			return challenge, false, &RepositoryRejection{Reason: contracts.EnvelopeRejectionReplay, LastSequence: &device.lastSequence}
		}
		if existing.consumed || !s.now().UTC().Before(existing.expires) {
			reason := contracts.EnvelopeRejectionChallengeReused
			if !existing.consumed {
				reason = contracts.EnvelopeRejectionChallengeExpired
			}
			return challenge, false, &RepositoryRejection{Reason: reason}
		}
		return existing.challenge, false, nil
	}
	if request.SigningKeyID != device.signingKeyID || request.NetworkPublicKey != hex.EncodeToString(device.networkKey) || request.VerifySignature(device.publicKey) != nil {
		return challenge, false, &RepositoryRejection{Reason: contracts.EnvelopeRejectionKeyMismatch}
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	if reason, err := request.Freshness(now, device.lastSequence); err != nil {
		return challenge, false, err
	} else if reason != "" {
		rejection := &RepositoryRejection{Reason: reason}
		if reason == contracts.EnvelopeRejectionReplay {
			rejection.LastSequence = &device.lastSequence
		}
		return challenge, false, rejection
	}
	var proof [32]byte
	var id [32]byte
	if _, err := rand.Read(proof[:]); err != nil {
		return challenge, false, repositoryUnavailable(err)
	}
	if _, err := rand.Read(id[:]); err != nil {
		return challenge, false, repositoryUnavailable(err)
	}
	sum := sha256.Sum256(proof[:])
	var public [32]byte
	decoded, _ := hex.DecodeString(request.NewNetworkPublicKey)
	copy(public[:], decoded)
	sealed, err := box.SealAnonymous(nil, proof[:], &public, rand.Reader)
	if err != nil || len(sealed) != contracts.NetworkChallengeBytes {
		return challenge, false, repositoryUnavailable(err)
	}
	requestExpires, _ := time.Parse(time.RFC3339, request.ExpiresAt)
	expires := now.Add(contracts.EnrollmentMaxLifetimeV1)
	if requestExpires.Before(expires) {
		expires = requestExpires
	}
	challenge = contracts.NetworkRotationChallengeV1{
		SchemaVersion: contracts.NetworkRotationChallengeV1Version, DeploymentID: s.deploymentID, DeviceID: request.DeviceID,
		SigningKeyID: device.signingKeyID, Sequence: request.Sequence, ChallengeID: hex.EncodeToString(id[:]),
		NetworkPublicKey: request.NewNetworkPublicKey, PreviousNetworkPublicKey: request.NetworkPublicKey,
		NetworkChallenge: base64.StdEncoding.EncodeToString(sealed), ExpiresAt: expires.UTC().Truncate(time.Second).Format(time.RFC3339),
	}
	previous, _ := hex.DecodeString(request.NetworkPublicKey)
	if _, err := tx.ExecContext(ctx, `INSERT INTO network_rotation_challenges
		(deployment_id, challenge_id, device_id, sequence, signing_key_id, previous_network_public_key, new_network_public_key, proof_sha256, sealed_proof, request_sha256, created_at, expires_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`, s.deploymentID, challenge.ChallengeID, request.DeviceID, request.Sequence, device.signingKeyID,
		previous, decoded, sum[:], sealed, digest, now, expires); err != nil {
		return contracts.NetworkRotationChallengeV1{}, false, rotationKeyConflict(err)
	}
	if err := repositoryCommit(tx); err != nil {
		return contracts.NetworkRotationChallengeV1{}, false, err
	}
	return challenge, true, nil
}

type storedNetworkChallenge struct {
	challenge contracts.NetworkRotationChallengeV1
	digest    []byte
	proof     []byte
	expires   time.Time
	consumed  bool
}

func (s *PostgresRepository) networkChallenge(ctx context.Context, q dbQueryer, deviceID string, sequence uint64) (storedNetworkChallenge, bool, error) {
	var stored storedNetworkChallenge
	var previous, next, proof, sealed, digest []byte
	var consumed sql.NullTime
	stored.challenge.SchemaVersion = contracts.NetworkRotationChallengeV1Version
	err := q.QueryRowContext(ctx, `SELECT challenge_id, signing_key_id, previous_network_public_key, new_network_public_key, proof_sha256, sealed_proof, request_sha256, expires_at, consumed_at
		FROM network_rotation_challenges WHERE deployment_id=$1 AND device_id=$2 AND sequence=$3`, s.deploymentID, deviceID, sequence).
		Scan(&stored.challenge.ChallengeID, &stored.challenge.SigningKeyID, &previous, &next, &proof, &sealed, &digest, &stored.expires, &consumed)
	if errors.Is(err, sql.ErrNoRows) {
		return stored, false, nil
	}
	if err != nil {
		return stored, false, repositoryUnavailable(err)
	}
	stored.challenge.DeploymentID = s.deploymentID
	stored.challenge.DeviceID = deviceID
	stored.challenge.Sequence = sequence
	stored.challenge.PreviousNetworkPublicKey = hex.EncodeToString(previous)
	stored.challenge.NetworkPublicKey = hex.EncodeToString(next)
	stored.challenge.NetworkChallenge = base64.StdEncoding.EncodeToString(sealed)
	stored.challenge.ExpiresAt = stored.expires.UTC().Truncate(time.Second).Format(time.RFC3339)
	stored.digest, stored.proof, stored.consumed = digest, proof, consumed.Valid
	return stored, true, nil
}

// CompleteNetworkRotation admits the challenged network key and supersedes the
// old one. peer is the tunnel key. An exact retry is accepted from the previous
// key after commit so a lost response can finish without rejoining as that key.
func (s *PostgresRepository) CompleteNetworkRotation(ctx context.Context, peer string, request contracts.NetworkRotationV1) (contracts.IdentityRotationReceiptV1, bool, error) {
	if request.DeploymentID != s.deploymentID {
		return contracts.IdentityRotationReceiptV1{}, false, &RepositoryRejection{Reason: contracts.EnvelopeRejectionDeploymentMismatch}
	}
	if err := request.Validate(); err != nil {
		return contracts.IdentityRotationReceiptV1{}, false, &RepositoryRejection{Reason: contracts.EnvelopeRejectionInvalidPayload}
	}
	signing, err := request.SigningBytes()
	if err != nil {
		return contracts.IdentityRotationReceiptV1{}, false, &RepositoryRejection{Reason: contracts.EnvelopeRejectionInvalidPayload}
	}
	digest, err := rotationRequestDigest(signing, request.Signature)
	if err != nil {
		return contracts.IdentityRotationReceiptV1{}, false, &RepositoryRejection{Reason: contracts.EnvelopeRejectionInvalidPayload}
	}
	tx, err := s.beginWrite(ctx)
	if err != nil {
		return contracts.IdentityRotationReceiptV1{}, false, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT set_config('device_audit.network_rotation', 'admit', true)`); err != nil {
		return contracts.IdentityRotationReceiptV1{}, false, repositoryUnavailable(err)
	}
	if existing, found, err := s.rotationReceipt(ctx, tx, request.DeviceID, digest); err != nil || found {
		if found && (existing.Kind != contracts.IdentityRotationKindNetwork || existing.Sequence != request.Sequence || (peer != existing.PreviousNetworkPublicKey && peer != existing.NetworkPublicKey)) {
			if peer != existing.PreviousNetworkPublicKey && peer != existing.NetworkPublicKey {
				return contracts.IdentityRotationReceiptV1{}, false, &RepositoryRejection{Reason: contracts.EnvelopeRejectionUnauthorizedPeer}
			}
			return contracts.IdentityRotationReceiptV1{}, false, &RepositoryRejection{Reason: contracts.EnvelopeRejectionReplay}
		}
		return existing, false, err
	}
	device, err := s.lockRotationDevice(ctx, tx, request.DeviceID)
	if err != nil {
		if errors.Is(err, ErrRepositoryNotFound) {
			return contracts.IdentityRotationReceiptV1{}, false, &RepositoryRejection{Reason: contracts.EnvelopeRejectionUnknownDevice}
		}
		return contracts.IdentityRotationReceiptV1{}, false, err
	}
	// An exact retry that waited on the lock must see the committed receipt
	// before the binding check. The current key is already the replacement.
	if existing, found, err := s.rotationReceipt(ctx, tx, request.DeviceID, digest); err != nil || found {
		if found && (existing.Kind != contracts.IdentityRotationKindNetwork || existing.Sequence != request.Sequence || (peer != existing.PreviousNetworkPublicKey && peer != existing.NetworkPublicKey)) {
			if peer != existing.PreviousNetworkPublicKey && peer != existing.NetworkPublicKey {
				return contracts.IdentityRotationReceiptV1{}, false, &RepositoryRejection{Reason: contracts.EnvelopeRejectionUnauthorizedPeer}
			}
			return contracts.IdentityRotationReceiptV1{}, false, &RepositoryRejection{Reason: contracts.EnvelopeRejectionReplay}
		}
		return existing, false, err
	}
	if peer != hex.EncodeToString(device.networkKey) {
		return contracts.IdentityRotationReceiptV1{}, false, &RepositoryRejection{Reason: contracts.EnvelopeRejectionUnauthorizedPeer}
	}
	if device.revokedAt != nil {
		return contracts.IdentityRotationReceiptV1{}, false, &RepositoryRejection{Reason: contracts.EnvelopeRejectionRevokedKey}
	}
	if request.SigningKeyID != device.signingKeyID || request.VerifySignature(device.publicKey) != nil {
		return contracts.IdentityRotationReceiptV1{}, false, &RepositoryRejection{Reason: contracts.EnvelopeRejectionKeyMismatch}
	}
	stored, found, err := s.networkChallenge(ctx, tx, request.DeviceID, request.Sequence)
	if err != nil {
		return contracts.IdentityRotationReceiptV1{}, false, err
	}
	if !found || stored.consumed || stored.challenge.ChallengeID != request.ChallengeID || stored.challenge.NetworkPublicKey != request.NetworkPublicKey || stored.challenge.SigningKeyID != device.signingKeyID {
		return contracts.IdentityRotationReceiptV1{}, false, &RepositoryRejection{Reason: contracts.EnvelopeRejectionKeyMismatch}
	}
	proof, _ := hex.DecodeString(request.NetworkProof)
	sum := sha256.Sum256(proof)
	if !hmac.Equal(sum[:], stored.proof) {
		return contracts.IdentityRotationReceiptV1{}, false, &RepositoryRejection{Reason: contracts.EnvelopeRejectionKeyMismatch}
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	if !now.Before(stored.expires) {
		return contracts.IdentityRotationReceiptV1{}, false, &RepositoryRejection{Reason: contracts.EnvelopeRejectionChallengeExpired}
	}
	if reason, err := request.Freshness(now, device.lastSequence); err != nil {
		return contracts.IdentityRotationReceiptV1{}, false, err
	} else if reason != "" {
		rejection := &RepositoryRejection{Reason: reason}
		if reason == contracts.EnvelopeRejectionReplay {
			rejection.LastSequence = &device.lastSequence
		}
		return contracts.IdentityRotationReceiptV1{}, false, rejection
	}
	ended, err := tx.ExecContext(ctx, `UPDATE device_network_key_history SET ended_at=$4, end_reason='superseded'
		WHERE deployment_id=$1 AND device_id=$2 AND network_public_key=$3 AND ended_at IS NULL`,
		s.deploymentID, request.DeviceID, device.networkKey, now)
	if err != nil {
		return contracts.IdentityRotationReceiptV1{}, false, repositoryUnavailable(err)
	}
	if rows, _ := ended.RowsAffected(); rows != 1 {
		return contracts.IdentityRotationReceiptV1{}, false, repositoryUnavailable(errors.New("admitted network key history was not open"))
	}
	next, _ := hex.DecodeString(request.NetworkPublicKey)
	if _, err := tx.ExecContext(ctx, `UPDATE device_network_bindings SET network_public_key=$3, request_sha256=$4
		WHERE deployment_id=$1 AND device_id=$2`, s.deploymentID, request.DeviceID, next, digest); err != nil {
		return contracts.IdentityRotationReceiptV1{}, false, rotationKeyConflict(err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO device_network_key_history (deployment_id, device_id, network_public_key, valid_from)
		VALUES ($1,$2,$3,$4)`, s.deploymentID, request.DeviceID, next, now); err != nil {
		return contracts.IdentityRotationReceiptV1{}, false, rotationKeyConflict(err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE device_enrollments SET last_sequence=$3 WHERE deployment_id=$1 AND device_id=$2`,
		s.deploymentID, request.DeviceID, request.Sequence); err != nil {
		return contracts.IdentityRotationReceiptV1{}, false, repositoryUnavailable(err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE network_rotation_challenges SET consumed_at=$4 WHERE deployment_id=$1 AND device_id=$2 AND sequence=$3`,
		s.deploymentID, request.DeviceID, request.Sequence, now); err != nil {
		return contracts.IdentityRotationReceiptV1{}, false, repositoryUnavailable(err)
	}
	receipt := contracts.IdentityRotationReceiptV1{
		SchemaVersion: contracts.IdentityRotationReceiptV1Version, Status: "accepted", DeploymentID: s.deploymentID, DeviceID: request.DeviceID,
		Kind: contracts.IdentityRotationKindNetwork, RequestSHA256: hex.EncodeToString(digest), Sequence: request.Sequence,
		SigningKeyID: device.signingKeyID, PreviousSigningKeyID: device.signingKeyID,
		NetworkPublicKey: request.NetworkPublicKey, PreviousNetworkPublicKey: hex.EncodeToString(device.networkKey),
		LastSequence: &request.Sequence, RotatedAt: now.Truncate(time.Second).Format(time.RFC3339),
	}
	if err := s.insertRotation(ctx, tx, contracts.IdentityRotationKindNetwork, request.DeviceID, request.Sequence, digest, receipt, now); err != nil {
		return contracts.IdentityRotationReceiptV1{}, false, err
	}
	if err := repositoryCommit(tx); err != nil {
		return contracts.IdentityRotationReceiptV1{}, false, err
	}
	s.admissionChanged()
	return receipt, true, nil
}

// AdmittedSigningKey returns a signing key this device was admitted with,
// including one that rotation has superseded. The current key is included.
func (s *PostgresRepository) AdmittedSigningKey(ctx context.Context, deviceID, keyID string) (ed25519.PublicKey, error) {
	var key []byte
	err := s.db.QueryRowContext(ctx, `SELECT public_key FROM device_key_history WHERE deployment_id=$1 AND device_id=$2 AND signing_key_id=$3`,
		s.deploymentID, deviceID, keyID).Scan(&key)
	if err != nil {
		return nil, repositoryReadError(err)
	}
	if len(key) != ed25519.PublicKeySize {
		return nil, repositoryUnavailable(errors.New("admitted signing key has the wrong length"))
	}
	return ed25519.PublicKey(key), nil
}

// VerifyStoredEvidence checks a committed envelope against the key history row
// for the key that signed it. Rotation does not make that signature unverifiable.
func (s *PostgresRepository) VerifyStoredEvidence(ctx context.Context, deviceID string, sequence uint64) error {
	evidence, err := s.Evidence(ctx, deviceID, sequence)
	if err != nil {
		return err
	}
	key, err := s.AdmittedSigningKey(ctx, deviceID, evidence.Envelope.SigningKeyID)
	if err != nil {
		return err
	}
	if err := evidence.Envelope.VerifySignature(key); err != nil {
		return &RepositoryRejection{Reason: contracts.EnvelopeRejectionInvalidSignature}
	}
	return nil
}

func endOpenNetworkKey(ctx context.Context, tx *sql.Tx, deploymentID, deviceID, reason string, at time.Time) error {
	if _, err := tx.ExecContext(ctx, `UPDATE device_network_key_history SET ended_at=$3, end_reason=$4
		WHERE deployment_id=$1 AND device_id=$2 AND ended_at IS NULL`, deploymentID, deviceID, at, reason); err != nil {
		return repositoryUnavailable(err)
	}
	return nil
}

func handleSigningRotation(w http.ResponseWriter, r *http.Request, cfg MeshConfig) {
	serveRotation(w, r, cfg, func(ctx context.Context, peer string, repo identityRotationRepository) (int, any, error) {
		binding, status, reason, ok := authenticateMeshPeer(ctx, cfg, peer)
		if !ok {
			return status, reason, errRotationPeerDenied
		}
		var request contracts.SigningRotationV1
		if status, reason, ok = decodeBoundedMeshJSON(w, r, 16<<10, &request); !ok {
			return status, reason, errRotationPeerDenied
		}
		if request.DeploymentID != binding.DeploymentID || request.DeviceID != binding.DeviceID || request.NetworkPublicKey != binding.NetworkPublicKey {
			return http.StatusForbidden, contracts.EnvelopeRejectionUnauthorizedPeer, errRotationPeerDenied
		}
		receipt, created, err := repo.RotateSigningKey(ctx, request)
		return finishRotation(cfg, request.DeviceID, contracts.IdentityRotationKindSigning, request, receipt, created, err)
	})
}

func handleNetworkRotationChallenge(w http.ResponseWriter, r *http.Request, cfg MeshConfig) {
	serveRotation(w, r, cfg, func(ctx context.Context, peer string, repo identityRotationRepository) (int, any, error) {
		binding, status, reason, ok := authenticateMeshPeer(ctx, cfg, peer)
		if !ok {
			return status, reason, errRotationPeerDenied
		}
		var request contracts.NetworkRotationStartV1
		if status, reason, ok = decodeBoundedMeshJSON(w, r, 16<<10, &request); !ok {
			return status, reason, errRotationPeerDenied
		}
		if request.DeploymentID != binding.DeploymentID || request.DeviceID != binding.DeviceID || request.NetworkPublicKey != binding.NetworkPublicKey {
			return http.StatusForbidden, contracts.EnvelopeRejectionUnauthorizedPeer, errRotationPeerDenied
		}
		challenge, created, err := repo.BeginNetworkRotation(ctx, request)
		if err != nil {
			return rotationErrorStatus(err), nil, err
		}
		signed, err := challenge.Sign(cfg.AcknowledgementKey)
		if err != nil {
			return http.StatusInternalServerError, nil, err
		}
		status = http.StatusOK
		if created {
			status = http.StatusCreated
		}
		return status, signed, nil
	})
}

func handleNetworkRotation(w http.ResponseWriter, r *http.Request, cfg MeshConfig) {
	serveRotation(w, r, cfg, func(ctx context.Context, peer string, repo identityRotationRepository) (int, any, error) {
		var request contracts.NetworkRotationV1
		if err := decodeRotationBody(w, r, &request); err != nil {
			return http.StatusBadRequest, contracts.EnvelopeRejectionInvalidPayload, errRotationPeerDenied
		}
		receipt, created, err := repo.CompleteNetworkRotation(ctx, peer, request)
		if err != nil {
			var rejection *RepositoryRejection
			if errors.As(err, &rejection) && (rejection.Reason == contracts.EnvelopeRejectionUnauthorizedPeer || rejection.Reason == contracts.EnvelopeRejectionUnknownDevice) {
				_ = cfg.Node.DisconnectClient(peer)
			}
		}
		return finishRotation(cfg, request.DeviceID, contracts.IdentityRotationKindNetwork, request, receipt, created, err)
	})
}

var errRotationPeerDenied = errors.New("rotation peer denied")

func serveRotation(w http.ResponseWriter, r *http.Request, cfg MeshConfig, fn func(context.Context, string, identityRotationRepository) (int, any, error)) {
	w.Header().Set("Cache-Control", "no-store")
	repo, ok := cfg.Repository.(identityRotationRepository)
	if !ok {
		http.NotFound(w, r)
		return
	}
	peer, _ := r.Context().Value(meshPeerContextKey{}).(string)
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	status, body, err := fn(ctx, peer, repo)
	if errors.Is(err, errRotationPeerDenied) {
		if text, ok := body.(string); ok && text != "" {
			http.Error(w, text, status)
			return
		}
		http.Error(w, "rotation was not admitted", status)
		return
	}
	if err != nil && body == nil {
		var rejection *RepositoryRejection
		if errors.As(err, &rejection) && rejection.Reason != contracts.EnvelopeRejectionStorageUnavailable {
			http.Error(w, rejection.Reason, evidenceRejectionStatus(rejection.Reason))
			return
		}
		http.Error(w, "rotation outcome is uncertain; repeat the same request", http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, status, body)
}

func decodeRotationBody(w http.ResponseWriter, r *http.Request, target any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	defer r.Body.Close()
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		if err == nil {
			return errors.New("trailing rotation json")
		}
		return err
	}
	return nil
}

type rotationSigner interface {
	SigningBytes() ([]byte, error)
}

func finishRotation(cfg MeshConfig, deviceID, kind string, request rotationSigner, receipt contracts.IdentityRotationReceiptV1, created bool, err error) (int, any, error) {
	if err == nil {
		signed, signErr := receipt.Sign(cfg.AcknowledgementKey)
		if signErr != nil {
			return http.StatusInternalServerError, nil, signErr
		}
		status := http.StatusOK
		if created {
			status = http.StatusCreated
		}
		return status, signed, nil
	}
	var rejection *RepositoryRejection
	if !errors.As(err, &rejection) || rejection.Reason == contracts.EnvelopeRejectionStorageUnavailable {
		return http.StatusServiceUnavailable, nil, err
	}
	signing, signErr := request.SigningBytes()
	digest := ""
	if signErr == nil {
		if encoded, err := contracts.EnvelopeRequestSHA256V1(signing, signatureOf(request)); err == nil {
			digest = encoded
		}
	}
	body := contracts.IdentityRotationReceiptV1{
		SchemaVersion: contracts.IdentityRotationReceiptV1Version, Status: "rejected", DeploymentID: cfg.deploymentID(), DeviceID: deviceID,
		Kind: kind, RequestSHA256: digest, Sequence: sequenceOf(request), SigningKeyID: signingKeyOf(request), PreviousSigningKeyID: signingKeyOf(request),
		NetworkPublicKey: networkKeyOf(request), PreviousNetworkPublicKey: networkKeyOf(request), LastSequence: rejection.LastSequence,
		RejectionReason: &rejection.Reason,
	}
	if body.RequestSHA256 == "" || body.NetworkPublicKey == "" {
		return evidenceRejectionStatus(rejection.Reason), nil, errRotationPeerDenied
	}
	signed, signErr := body.Sign(cfg.AcknowledgementKey)
	if signErr != nil || signed.Validate() != nil {
		return evidenceRejectionStatus(rejection.Reason), nil, errRotationPeerDenied
	}
	return evidenceRejectionStatus(rejection.Reason), signed, nil
}

func rotationErrorStatus(err error) int {
	var rejection *RepositoryRejection
	if errors.As(err, &rejection) {
		return evidenceRejectionStatus(rejection.Reason)
	}
	return http.StatusServiceUnavailable
}

// The helpers below keep rejection receipts on the request's own key material.
func signatureOf(request rotationSigner) string {
	switch v := request.(type) {
	case contracts.SigningRotationV1:
		return v.Signature
	case contracts.NetworkRotationV1:
		return v.Signature
	default:
		return ""
	}
}

func sequenceOf(request rotationSigner) uint64 {
	switch v := request.(type) {
	case contracts.SigningRotationV1:
		return v.Sequence
	case contracts.NetworkRotationV1:
		return v.Sequence
	default:
		return 0
	}
}

func signingKeyOf(request rotationSigner) string {
	switch v := request.(type) {
	case contracts.SigningRotationV1:
		return v.SigningKeyID
	case contracts.NetworkRotationV1:
		return v.SigningKeyID
	default:
		return ""
	}
}

func networkKeyOf(request rotationSigner) string {
	switch v := request.(type) {
	case contracts.SigningRotationV1:
		return v.NetworkPublicKey
	case contracts.NetworkRotationV1:
		return v.NetworkPublicKey
	default:
		return ""
	}
}

func (cfg MeshConfig) deploymentID() string {
	if repo, ok := cfg.Repository.(*PostgresRepository); ok {
		return repo.deploymentID
	}
	return ""
}
