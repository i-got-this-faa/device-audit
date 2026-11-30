package contracts

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strconv"
	"time"
)

const (
	SigningRotationV1Version          = "device-audit.signing-rotation.v1"
	NetworkRotationStartV1Version     = "device-audit.network-rotation-start.v1"
	NetworkRotationV1Version          = "device-audit.network-rotation.v1"
	NetworkRotationChallengeV1Version = "device-audit.network-rotation-challenge.v1"
	IdentityRotationReceiptV1Version  = "device-audit.identity-rotation-receipt.v1"

	IdentityRotationKindSigning = "signing"
	IdentityRotationKindNetwork = "network"
)

// SigningRotationV1 replaces the admitted Ed25519 key and leaves the X25519
// network key unchanged. The current signing key authorizes the next one.
// Sequence is the shared evidence high-water mark and is never reset.
type SigningRotationV1 struct {
	SchemaVersion    string `json:"schema_version"`
	DeploymentID     string `json:"deployment_id"`
	DeviceID         string `json:"device_id"`
	SigningKeyID     string `json:"signing_key_id"`
	Sequence         uint64 `json:"sequence"`
	IssuedAt         string `json:"issued_at"`
	ExpiresAt        string `json:"expires_at"`
	NewPublicKey     string `json:"new_public_key"`
	NewSigningKeyID  string `json:"new_signing_key_id"`
	NetworkPublicKey string `json:"network_public_key"`
	Signature        string `json:"signature"`
}

// NetworkRotationStartV1 asks for a possession challenge bound to a new X25519
// key. It does not admit that key. The signing key stays the current one.
type NetworkRotationStartV1 struct {
	SchemaVersion       string `json:"schema_version"`
	DeploymentID        string `json:"deployment_id"`
	DeviceID            string `json:"device_id"`
	SigningKeyID        string `json:"signing_key_id"`
	Sequence            uint64 `json:"sequence"`
	IssuedAt            string `json:"issued_at"`
	ExpiresAt           string `json:"expires_at"`
	NetworkPublicKey    string `json:"network_public_key"`
	NewNetworkPublicKey string `json:"new_network_public_key"`
	Signature           string `json:"signature"`
}

// NetworkRotationV1 completes a challenge. NetworkPublicKey is the new key.
// The signature is from the current Ed25519 signing key.
type NetworkRotationV1 struct {
	SchemaVersion    string `json:"schema_version"`
	DeploymentID     string `json:"deployment_id"`
	DeviceID         string `json:"device_id"`
	SigningKeyID     string `json:"signing_key_id"`
	Sequence         uint64 `json:"sequence"`
	IssuedAt         string `json:"issued_at"`
	ExpiresAt        string `json:"expires_at"`
	ChallengeID      string `json:"challenge_id"`
	NetworkPublicKey string `json:"network_public_key"`
	NetworkProof     string `json:"network_proof"`
	Signature        string `json:"signature"`
}

// NetworkRotationChallengeV1 is the controller's sealed possession challenge.
// The signature is the controller acknowledgement key, not the device key.
type NetworkRotationChallengeV1 struct {
	SchemaVersion            string `json:"schema_version"`
	DeploymentID             string `json:"deployment_id"`
	DeviceID                 string `json:"device_id"`
	SigningKeyID             string `json:"signing_key_id"`
	Sequence                 uint64 `json:"sequence"`
	ChallengeID              string `json:"challenge_id"`
	NetworkPublicKey         string `json:"network_public_key"`
	PreviousNetworkPublicKey string `json:"previous_network_public_key"`
	NetworkChallenge         string `json:"network_challenge"`
	ExpiresAt                string `json:"expires_at"`
	ControllerKeyID          string `json:"controller_key_id"`
	Signature                string `json:"signature"`
}

// IdentityRotationReceiptV1 is the controller's signed outcome for one rotation
// request. Accepted and rejected outcomes are both signed so a client can tell
// a definitive denial from a lost response. This is not an evidence
// acknowledgement and it is not a chain commitment.
type IdentityRotationReceiptV1 struct {
	SchemaVersion            string  `json:"schema_version"`
	Status                   string  `json:"status"`
	DeploymentID             string  `json:"deployment_id"`
	DeviceID                 string  `json:"device_id"`
	Kind                     string  `json:"kind"`
	ControllerKeyID          string  `json:"controller_key_id"`
	RequestSHA256            string  `json:"request_sha256"`
	Sequence                 uint64  `json:"sequence"`
	SigningKeyID             string  `json:"signing_key_id"`
	PreviousSigningKeyID     string  `json:"previous_signing_key_id"`
	NetworkPublicKey         string  `json:"network_public_key"`
	PreviousNetworkPublicKey string  `json:"previous_network_public_key"`
	LastSequence             *uint64 `json:"last_sequence"`
	RotatedAt                string  `json:"rotated_at"`
	RejectionReason          *string `json:"rejection_reason"`
	Signature                string  `json:"signature"`
}

func (v *SigningRotationV1) UnmarshalJSON(data []byte) error {
	type wire SigningRotationV1
	return decodeEnvelopeJSON(data, (*wire)(v), []string{"schema_version", "deployment_id", "device_id", "signing_key_id", "sequence", "issued_at", "expires_at", "new_public_key", "new_signing_key_id", "network_public_key", "signature"})
}

func (v *NetworkRotationStartV1) UnmarshalJSON(data []byte) error {
	type wire NetworkRotationStartV1
	return decodeEnvelopeJSON(data, (*wire)(v), []string{"schema_version", "deployment_id", "device_id", "signing_key_id", "sequence", "issued_at", "expires_at", "network_public_key", "new_network_public_key", "signature"})
}

func (v *NetworkRotationV1) UnmarshalJSON(data []byte) error {
	type wire NetworkRotationV1
	return decodeEnvelopeJSON(data, (*wire)(v), []string{"schema_version", "deployment_id", "device_id", "signing_key_id", "sequence", "issued_at", "expires_at", "challenge_id", "network_public_key", "network_proof", "signature"})
}

func (v *NetworkRotationChallengeV1) UnmarshalJSON(data []byte) error {
	type wire NetworkRotationChallengeV1
	return decodeEnvelopeJSON(data, (*wire)(v), []string{"schema_version", "deployment_id", "device_id", "signing_key_id", "sequence", "challenge_id", "network_public_key", "previous_network_public_key", "network_challenge", "expires_at", "controller_key_id", "signature"})
}

func (v *IdentityRotationReceiptV1) UnmarshalJSON(data []byte) error {
	type wire IdentityRotationReceiptV1
	return decodeEnvelopeJSON(data, (*wire)(v), []string{"schema_version", "status", "deployment_id", "device_id", "kind", "controller_key_id", "request_sha256", "sequence", "signing_key_id", "previous_signing_key_id", "network_public_key", "previous_network_public_key", "last_sequence", "rotated_at", "rejection_reason", "signature"}, "last_sequence", "rejection_reason")
}

func rotationIdentity(version, deployment, device, keyID string, sequence uint64, issued, expires string) error {
	if version == "" || !opaqueIDPattern.MatchString(deployment) || !opaqueIDPattern.MatchString(device) || !validEnvelopeKeyID(keyID) || sequence < FirstEvidenceSequenceV1 || sequence > MaxEnvelopeSequence {
		return fmt.Errorf("invalid rotation identity or sequence")
	}
	issuedAt, err := parseEnvelopeTime(issued)
	if err != nil {
		return err
	}
	expiresAt, err := parseEnvelopeTime(expires)
	if err != nil {
		return err
	}
	if !expiresAt.After(issuedAt) || expiresAt.Sub(issuedAt) > EnrollmentMaxLifetimeV1 {
		return fmt.Errorf("invalid rotation lifetime")
	}
	return nil
}

func (v SigningRotationV1) validateBody() error {
	if v.SchemaVersion != SigningRotationV1Version {
		return fmt.Errorf("invalid signing rotation")
	}
	if err := rotationIdentity(v.SchemaVersion, v.DeploymentID, v.DeviceID, v.SigningKeyID, v.Sequence, v.IssuedAt, v.ExpiresAt); err != nil {
		return err
	}
	if !fixedEnvelopeHex(v.NewPublicKey, ed25519.PublicKeySize) || v.NewSigningKeyID == v.SigningKeyID || v.NewPublicKey == v.NetworkPublicKey {
		return fmt.Errorf("invalid replacement signing key")
	}
	raw, _ := hex.DecodeString(v.NewPublicKey)
	id, err := SigningKeyIDV1(ed25519.PublicKey(raw))
	if err != nil || id != v.NewSigningKeyID {
		return fmt.Errorf("replacement signing key id does not match the public key")
	}
	if _, err := NetworkPublicKeyV1(v.NetworkPublicKey); err != nil {
		return err
	}
	return nil
}

func (v SigningRotationV1) Validate() error {
	if err := v.validateBody(); err != nil {
		return err
	}
	return validateEnvelopeSignature(v.Signature)
}

func (v SigningRotationV1) SigningBytes() ([]byte, error) {
	if err := v.validateBody(); err != nil {
		return nil, err
	}
	return canonicalEnvelopeFields([]string{v.SchemaVersion, v.DeploymentID, v.DeviceID, v.SigningKeyID, strconv.FormatUint(v.Sequence, 10), v.IssuedAt, v.ExpiresAt, v.NewPublicKey, v.NewSigningKeyID, v.NetworkPublicKey}), nil
}

func (v SigningRotationV1) VerifySignature(publicKey ed25519.PublicKey) error {
	message, err := v.SigningBytes()
	if err != nil {
		return err
	}
	return verifyEnvelopeSignature(publicKey, v.SigningKeyID, v.Signature, message)
}

func (v SigningRotationV1) Freshness(now time.Time, lastSequence uint64) (string, error) {
	return rotationFreshness(v.IssuedAt, v.ExpiresAt, v.Sequence, now, lastSequence)
}

func (v NetworkRotationStartV1) validateBody() error {
	if v.SchemaVersion != NetworkRotationStartV1Version {
		return fmt.Errorf("invalid network rotation start")
	}
	if err := rotationIdentity(v.SchemaVersion, v.DeploymentID, v.DeviceID, v.SigningKeyID, v.Sequence, v.IssuedAt, v.ExpiresAt); err != nil {
		return err
	}
	if _, err := NetworkPublicKeyV1(v.NetworkPublicKey); err != nil {
		return err
	}
	if _, err := NetworkPublicKeyV1(v.NewNetworkPublicKey); err != nil {
		return err
	}
	if v.NewNetworkPublicKey == v.NetworkPublicKey {
		return fmt.Errorf("replacement network key matches the current key")
	}
	return nil
}

func (v NetworkRotationStartV1) Validate() error {
	if err := v.validateBody(); err != nil {
		return err
	}
	return validateEnvelopeSignature(v.Signature)
}

func (v NetworkRotationStartV1) SigningBytes() ([]byte, error) {
	if err := v.validateBody(); err != nil {
		return nil, err
	}
	return canonicalEnvelopeFields([]string{v.SchemaVersion, v.DeploymentID, v.DeviceID, v.SigningKeyID, strconv.FormatUint(v.Sequence, 10), v.IssuedAt, v.ExpiresAt, v.NetworkPublicKey, v.NewNetworkPublicKey}), nil
}

func (v NetworkRotationStartV1) VerifySignature(publicKey ed25519.PublicKey) error {
	message, err := v.SigningBytes()
	if err != nil {
		return err
	}
	return verifyEnvelopeSignature(publicKey, v.SigningKeyID, v.Signature, message)
}

func (v NetworkRotationStartV1) Freshness(now time.Time, lastSequence uint64) (string, error) {
	return rotationFreshness(v.IssuedAt, v.ExpiresAt, v.Sequence, now, lastSequence)
}

func (v NetworkRotationV1) validateBody() error {
	if v.SchemaVersion != NetworkRotationV1Version {
		return fmt.Errorf("invalid network rotation")
	}
	if err := rotationIdentity(v.SchemaVersion, v.DeploymentID, v.DeviceID, v.SigningKeyID, v.Sequence, v.IssuedAt, v.ExpiresAt); err != nil {
		return err
	}
	if !fixedEnvelopeHex(v.ChallengeID, BootstrapSecretBytes) || !fixedEnvelopeHex(v.NetworkProof, 32) {
		return fmt.Errorf("invalid network rotation challenge or proof")
	}
	if _, err := NetworkPublicKeyV1(v.NetworkPublicKey); err != nil {
		return err
	}
	return nil
}

func (v NetworkRotationV1) Validate() error {
	if err := v.validateBody(); err != nil {
		return err
	}
	return validateEnvelopeSignature(v.Signature)
}

func (v NetworkRotationV1) SigningBytes() ([]byte, error) {
	if err := v.validateBody(); err != nil {
		return nil, err
	}
	return canonicalEnvelopeFields([]string{v.SchemaVersion, v.DeploymentID, v.DeviceID, v.SigningKeyID, strconv.FormatUint(v.Sequence, 10), v.IssuedAt, v.ExpiresAt, v.ChallengeID, v.NetworkPublicKey, v.NetworkProof}), nil
}

func (v NetworkRotationV1) VerifySignature(publicKey ed25519.PublicKey) error {
	message, err := v.SigningBytes()
	if err != nil {
		return err
	}
	return verifyEnvelopeSignature(publicKey, v.SigningKeyID, v.Signature, message)
}

func (v NetworkRotationV1) Freshness(now time.Time, lastSequence uint64) (string, error) {
	return rotationFreshness(v.IssuedAt, v.ExpiresAt, v.Sequence, now, lastSequence)
}

func (v NetworkRotationChallengeV1) validateBody() error {
	if v.SchemaVersion != NetworkRotationChallengeV1Version || !opaqueIDPattern.MatchString(v.DeploymentID) || !opaqueIDPattern.MatchString(v.DeviceID) || !validEnvelopeKeyID(v.SigningKeyID) || !validEnvelopeKeyID(v.ControllerKeyID) {
		return fmt.Errorf("invalid network rotation challenge")
	}
	if v.Sequence < FirstEvidenceSequenceV1 || v.Sequence > MaxEnvelopeSequence || !fixedEnvelopeHex(v.ChallengeID, BootstrapSecretBytes) {
		return fmt.Errorf("invalid network rotation challenge")
	}
	if _, err := NetworkPublicKeyV1(v.NetworkPublicKey); err != nil {
		return err
	}
	if _, err := NetworkPublicKeyV1(v.PreviousNetworkPublicKey); err != nil {
		return err
	}
	if v.NetworkPublicKey == v.PreviousNetworkPublicKey {
		return fmt.Errorf("network rotation challenge does not name a new key")
	}
	if err := validateSealedChallenge(v.NetworkChallenge); err != nil {
		return err
	}
	_, err := parseEnvelopeTime(v.ExpiresAt)
	return err
}

func (v NetworkRotationChallengeV1) Validate() error {
	if err := v.validateBody(); err != nil {
		return err
	}
	return validateEnvelopeSignature(v.Signature)
}

func (v NetworkRotationChallengeV1) SigningBytes() ([]byte, error) {
	if err := v.validateBody(); err != nil {
		return nil, err
	}
	return canonicalEnvelopeFields([]string{v.SchemaVersion, v.DeploymentID, v.DeviceID, v.SigningKeyID, strconv.FormatUint(v.Sequence, 10), v.ChallengeID, v.NetworkPublicKey, v.PreviousNetworkPublicKey, v.NetworkChallenge, v.ExpiresAt, v.ControllerKeyID}), nil
}

func (v NetworkRotationChallengeV1) VerifySignature(publicKey ed25519.PublicKey) error {
	message, err := v.SigningBytes()
	if err != nil {
		return err
	}
	return verifyEnvelopeSignature(publicKey, v.ControllerKeyID, v.Signature, message)
}

func (v NetworkRotationChallengeV1) Sign(key ed25519.PrivateKey) (NetworkRotationChallengeV1, error) {
	id, err := SigningKeyIDV1(key.Public().(ed25519.PublicKey))
	if err != nil {
		return v, err
	}
	v.ControllerKeyID = id
	message, err := v.SigningBytes()
	if err != nil {
		return v, err
	}
	v.Signature = hex.EncodeToString(ed25519.Sign(key, message))
	return v, nil
}

func (v IdentityRotationReceiptV1) validateBody() error {
	if v.SchemaVersion != IdentityRotationReceiptV1Version || (v.Status != "accepted" && v.Status != "rejected") || (v.Kind != IdentityRotationKindSigning && v.Kind != IdentityRotationKindNetwork) {
		return fmt.Errorf("invalid rotation receipt")
	}
	if !opaqueIDPattern.MatchString(v.DeploymentID) || !opaqueIDPattern.MatchString(v.DeviceID) || !validEnvelopeKeyID(v.ControllerKeyID) || !validEnvelopeKeyID(v.SigningKeyID) || !validEnvelopeKeyID(v.PreviousSigningKeyID) {
		return fmt.Errorf("invalid rotation receipt identity")
	}
	if !fixedEnvelopeHex(v.RequestSHA256, 32) || v.Sequence < FirstEvidenceSequenceV1 || v.Sequence > MaxEnvelopeSequence {
		return fmt.Errorf("invalid rotation receipt sequence")
	}
	if _, err := NetworkPublicKeyV1(v.NetworkPublicKey); err != nil {
		return err
	}
	if _, err := NetworkPublicKeyV1(v.PreviousNetworkPublicKey); err != nil {
		return err
	}
	if v.Status == "accepted" {
		switch v.Kind {
		case IdentityRotationKindSigning:
			if v.SigningKeyID == v.PreviousSigningKeyID || v.NetworkPublicKey != v.PreviousNetworkPublicKey {
				return fmt.Errorf("signing rotation receipt does not keep the identities independent")
			}
		case IdentityRotationKindNetwork:
			if v.NetworkPublicKey == v.PreviousNetworkPublicKey || v.SigningKeyID != v.PreviousSigningKeyID {
				return fmt.Errorf("network rotation receipt does not keep the identities independent")
			}
		}
	}
	switch v.Status {
	case "accepted":
		if v.RejectionReason != nil || v.LastSequence == nil || *v.LastSequence != v.Sequence {
			return fmt.Errorf("accepted rotation receipt requires the committed sequence")
		}
		if _, err := parseEnvelopeTime(v.RotatedAt); err != nil {
			return err
		}
	case "rejected":
		if v.RejectionReason == nil || !validEnvelopeRejection(*v.RejectionReason) || v.RotatedAt != "" {
			return fmt.Errorf("rejected rotation receipt requires a reason")
		}
		if *v.RejectionReason == EnvelopeRejectionReplay && (v.LastSequence == nil || *v.LastSequence < v.Sequence) {
			return fmt.Errorf("replay requires a known high-water mark")
		}
		if v.LastSequence != nil && (*v.LastSequence < 1 || *v.LastSequence > MaxEnvelopeSequence) {
			return fmt.Errorf("invalid last_sequence")
		}
	}
	return nil
}

func (v IdentityRotationReceiptV1) Validate() error {
	if err := v.validateBody(); err != nil {
		return err
	}
	return validateEnvelopeSignature(v.Signature)
}

func (v IdentityRotationReceiptV1) SigningBytes() ([]byte, error) {
	if err := v.validateBody(); err != nil {
		return nil, err
	}
	last, reason := "", ""
	if v.LastSequence != nil {
		last = strconv.FormatUint(*v.LastSequence, 10)
	}
	if v.RejectionReason != nil {
		reason = *v.RejectionReason
	}
	return canonicalEnvelopeFields([]string{v.SchemaVersion, v.Status, v.DeploymentID, v.DeviceID, v.Kind, v.ControllerKeyID, v.RequestSHA256, strconv.FormatUint(v.Sequence, 10), v.SigningKeyID, v.PreviousSigningKeyID, v.NetworkPublicKey, v.PreviousNetworkPublicKey, last, v.RotatedAt, reason}), nil
}

func (v IdentityRotationReceiptV1) VerifySignature(publicKey ed25519.PublicKey) error {
	message, err := v.SigningBytes()
	if err != nil {
		return err
	}
	return verifyEnvelopeSignature(publicKey, v.ControllerKeyID, v.Signature, message)
}

func (v IdentityRotationReceiptV1) Sign(key ed25519.PrivateKey) (IdentityRotationReceiptV1, error) {
	id, err := SigningKeyIDV1(key.Public().(ed25519.PublicKey))
	if err != nil {
		return v, err
	}
	v.ControllerKeyID = id
	message, err := v.SigningBytes()
	if err != nil {
		return v, err
	}
	v.Signature = hex.EncodeToString(ed25519.Sign(key, message))
	return v, nil
}

func rotationFreshness(issuedAt, expiresAt string, sequence uint64, now time.Time, lastSequence uint64) (string, error) {
	if lastSequence > MaxEnvelopeSequence {
		return "", fmt.Errorf("invalid durable mark")
	}
	issued, err := parseEnvelopeTime(issuedAt)
	if err != nil {
		return "", err
	}
	expires, err := parseEnvelopeTime(expiresAt)
	if err != nil {
		return "", err
	}
	if now.IsZero() {
		return "", fmt.Errorf("invalid receiver clock")
	}
	if !now.Before(expires) {
		return EnvelopeRejectionExpired, nil
	}
	if issued.After(now.Add(EnvelopeMaxFutureSkewV1)) {
		return EnvelopeRejectionFutureTimestamp, nil
	}
	if sequence <= lastSequence {
		return EnvelopeRejectionReplay, nil
	}
	return "", nil
}

func validateSealedChallenge(value string) error {
	sealed, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil || len(sealed) != NetworkChallengeBytes || base64.StdEncoding.EncodeToString(sealed) != value {
		return fmt.Errorf("invalid sealed network challenge")
	}
	return nil
}
