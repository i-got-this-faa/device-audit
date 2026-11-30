package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"golang.org/x/crypto/nacl/box"
)

const (
	rotationJournalFile    = "rotation.journal"
	rotationJournalTemp    = "rotation.journal.tmp"
	rotationJournalVersion = "device-audit.rotation-journal.v1"

	rotationPrepared       = "prepared"
	rotationReserved       = "reserved"
	rotationSigned         = "signed"
	rotationStartSigned    = "start-signed"
	rotationChallenged     = "challenged"
	rotationCompleteSigned = "complete-signed"
	rotationAccepted       = "accepted"
)

// rotationStage is a test seam for forced-restart checks. Production leaves it
// as a no-op. It receives a phase name and never key material or payloads.
var rotationStage = func(string) {}

// errRotationUnknown means the controller outcome was not verified. The journal
// and the current identity stay where they are so the same request can be retried.
var errRotationUnknown = errors.New("rotation outcome is unknown; retry the same request")

// rotationDenied is a signature-verified controller rejection. The current
// identity is unchanged and the reserved sequence is not issued again.
type rotationDenied struct{ Reason string }

func (e *rotationDenied) Error() string { return "rotation denied: " + e.Reason }

// rotationJournal is private state. It is stored with the same protection as
// identity.keys and is removed only after the admitted identity is durable.
type rotationJournal struct {
	SchemaVersion    string          `json:"schema_version"`
	Kind             string          `json:"kind"`
	Phase            string          `json:"phase"`
	DeploymentID     string          `json:"deployment_id"`
	DeviceID         string          `json:"device_id"`
	ExpectedReserved uint64          `json:"expected_reserved"`
	Sequence         uint64          `json:"sequence"`
	NewSigningSeed   string          `json:"new_signing_seed,omitempty"`
	NewNetworkSeed   string          `json:"new_network_seed,omitempty"`
	Request          json.RawMessage `json:"request,omitempty"`
	Challenge        json.RawMessage `json:"challenge,omitempty"`
	Completion       json.RawMessage `json:"completion,omitempty"`
	AdmitSigningSeed string          `json:"admit_signing_seed,omitempty"`
	AdmitNetworkSeed string          `json:"admit_network_seed,omitempty"`
}

func (s *identityStore) rotateSigningIdentity(now time.Time, controller ed25519.PublicKey, endpoint string) (contracts.EnrollmentAcceptedV1, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rotateSigningLocked(now, controller, endpoint)
}

func (s *identityStore) rotateNetworkIdentity(now time.Time, controller ed25519.PublicKey, endpoint string) (contracts.EnrollmentAcceptedV1, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rotateNetworkLocked(now, controller, endpoint)
}

func (s *identityStore) rotateSigningLocked(now time.Time, controller ed25519.PublicKey, endpoint string) (contracts.EnrollmentAcceptedV1, error) {
	var receipt contracts.EnrollmentAcceptedV1
	installed, err := s.finishAcceptedRotation()
	if err != nil {
		return receipt, err
	}
	if installed == contracts.IdentityRotationKindSigning {
		_, receipt, err = s.currentAdmission()
		return receipt, err
	}
	journal, err := s.readJournal()
	if errors.Is(err, os.ErrNotExist) {
		return s.beginSigningRotation(now, controller, endpoint)
	}
	if err != nil {
		return receipt, err
	}
	if journal.Kind != contracts.IdentityRotationKindSigning {
		return receipt, errors.New("another rotation is in progress")
	}
	return s.resumeSigningRotation(journal, now, controller, endpoint)
}

func (s *identityStore) rotateNetworkLocked(now time.Time, controller ed25519.PublicKey, endpoint string) (contracts.EnrollmentAcceptedV1, error) {
	var receipt contracts.EnrollmentAcceptedV1
	installed, err := s.finishAcceptedRotation()
	if err != nil {
		return receipt, err
	}
	if installed == contracts.IdentityRotationKindNetwork {
		_, receipt, err = s.currentAdmission()
		return receipt, err
	}
	journal, err := s.readJournal()
	if errors.Is(err, os.ErrNotExist) {
		return s.beginNetworkRotation(now, controller, endpoint)
	}
	if err != nil {
		return receipt, err
	}
	if journal.Kind != contracts.IdentityRotationKindNetwork {
		return receipt, errors.New("another rotation is in progress")
	}
	return s.resumeNetworkRotation(journal, now, controller, endpoint)
}

func (s *identityStore) beginSigningRotation(now time.Time, controller ed25519.PublicKey, endpoint string) (contracts.EnrollmentAcceptedV1, error) {
	var receipt contracts.EnrollmentAcceptedV1
	_, admitted, err := s.currentAdmission()
	if err != nil {
		return receipt, err
	}
	state, err := s.currentSequence(admitted)
	if err != nil {
		return receipt, err
	}
	_, signing, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return receipt, errors.New("generate replacement signing identity")
	}
	journal := rotationJournal{
		SchemaVersion: rotationJournalVersion, Kind: contracts.IdentityRotationKindSigning, Phase: rotationPrepared,
		DeploymentID: admitted.DeploymentID, DeviceID: admitted.DeviceID, ExpectedReserved: state.LastReserved,
		NewSigningSeed: hex.EncodeToString(signing.Seed()),
	}
	if err := s.writeJournal(journal); err != nil {
		return receipt, err
	}
	rotationStage("signing-prepared")
	return s.resumeSigningRotation(journal, now, controller, endpoint)
}

func (s *identityStore) beginNetworkRotation(now time.Time, controller ed25519.PublicKey, endpoint string) (contracts.EnrollmentAcceptedV1, error) {
	var receipt contracts.EnrollmentAcceptedV1
	_, admitted, err := s.currentAdmission()
	if err != nil {
		return receipt, err
	}
	state, err := s.currentSequence(admitted)
	if err != nil {
		return receipt, err
	}
	network, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return receipt, errors.New("generate replacement network identity")
	}
	journal := rotationJournal{
		SchemaVersion: rotationJournalVersion, Kind: contracts.IdentityRotationKindNetwork, Phase: rotationPrepared,
		DeploymentID: admitted.DeploymentID, DeviceID: admitted.DeviceID, ExpectedReserved: state.LastReserved,
		NewNetworkSeed: hex.EncodeToString(network.Bytes()),
	}
	if err := s.writeJournal(journal); err != nil {
		return receipt, err
	}
	rotationStage("network-prepared")
	return s.resumeNetworkRotation(journal, now, controller, endpoint)
}

func (s *identityStore) resumeSigningRotation(journal rotationJournal, now time.Time, controller ed25519.PublicKey, endpoint string) (contracts.EnrollmentAcceptedV1, error) {
	var receipt contracts.EnrollmentAcceptedV1
	for {
		switch journal.Phase {
		case rotationPrepared:
			_, admitted, err := s.currentAdmission()
			if err != nil {
				return receipt, err
			}
			next, err := s.adoptRotationSequence(admitted, journal.ExpectedReserved)
			if err != nil {
				return receipt, err
			}
			rotationStage("signing-sequence-reserved")
			journal.Sequence = next
			journal.Phase = rotationReserved
			if err := s.writeJournal(journal); err != nil {
				return receipt, err
			}
			rotationStage("signing-reserved")
		case rotationReserved:
			id, admitted, err := s.currentAdmission()
			if err != nil {
				return receipt, err
			}
			request, err := signingRotationRequest(id, admitted, journal, now)
			if err != nil {
				return receipt, err
			}
			raw, err := json.Marshal(request)
			if err != nil {
				return receipt, err
			}
			journal.Request = raw
			journal.Phase = rotationSigned
			if err := s.writeJournal(journal); err != nil {
				return receipt, err
			}
			rotationStage("signing-signed")
		case rotationSigned:
			id, admitted, err := s.currentAdmission()
			if err != nil {
				return receipt, err
			}
			var request contracts.SigningRotationV1
			if err := json.Unmarshal(journal.Request, &request); err != nil {
				return receipt, errors.New("invalid stored signing rotation")
			}
			_, payload, err := postRotation(endpoint+"/v1/identity/signing-rotation", request)
			if err != nil {
				return receipt, err
			}
			var signed contracts.IdentityRotationReceiptV1
			if json.Unmarshal(payload, &signed) != nil {
				return receipt, errRotationUnknown
			}
			seed, err := decodeSeed(journal.NewSigningSeed)
			if err != nil {
				return receipt, err
			}
			if _, err := s.acceptRotation(journal, signed, controller, request, seed, id.network.Bytes(), admitted, "signing"); err != nil {
				return receipt, err
			}
			_, receipt, err = s.currentAdmission()
			return receipt, err
		case rotationAccepted:
			if err := s.installRotation(journal); err != nil {
				return receipt, err
			}
			_, receipt, err := s.currentAdmission()
			return receipt, err
		default:
			return receipt, errors.New("invalid signing rotation journal")
		}
	}
}

func (s *identityStore) resumeNetworkRotation(journal rotationJournal, now time.Time, controller ed25519.PublicKey, endpoint string) (contracts.EnrollmentAcceptedV1, error) {
	var receipt contracts.EnrollmentAcceptedV1
	for {
		switch journal.Phase {
		case rotationPrepared:
			_, admitted, err := s.currentAdmission()
			if err != nil {
				return receipt, err
			}
			next, err := s.adoptRotationSequence(admitted, journal.ExpectedReserved)
			if err != nil {
				return receipt, err
			}
			rotationStage("network-sequence-reserved")
			journal.Sequence = next
			journal.Phase = rotationReserved
			if err := s.writeJournal(journal); err != nil {
				return receipt, err
			}
			rotationStage("network-reserved")
		case rotationReserved:
			id, admitted, err := s.currentAdmission()
			if err != nil {
				return receipt, err
			}
			request, err := networkStartRequest(id, admitted, journal, now)
			if err != nil {
				return receipt, err
			}
			raw, err := json.Marshal(request)
			if err != nil {
				return receipt, err
			}
			journal.Request = raw
			journal.Phase = rotationStartSigned
			if err := s.writeJournal(journal); err != nil {
				return receipt, err
			}
			rotationStage("network-start-signed")
		case rotationStartSigned:
			id, admitted, err := s.currentAdmission()
			if err != nil {
				return receipt, err
			}
			var request contracts.NetworkRotationStartV1
			if err := json.Unmarshal(journal.Request, &request); err != nil {
				return receipt, errors.New("invalid stored network rotation start")
			}
			status, payload, err := postRotation(endpoint+"/v1/identity/network-rotation/challenges", request)
			if err != nil {
				return receipt, err
			}
			var challenge contracts.NetworkRotationChallengeV1
			if status >= 300 || json.Unmarshal(payload, &challenge) != nil || challenge.SchemaVersion != contracts.NetworkRotationChallengeV1Version {
				if deniedErr := s.verifiedChallengeDenial(payload, controller, journal); deniedErr != nil {
					return receipt, deniedErr
				}
				return receipt, errRotationUnknown
			}
			raw, err := json.Marshal(challenge)
			if err != nil {
				return receipt, err
			}
			// Verify the signature, binding and possession proof before the
			// journal advances. An invalid body must stay at the saved start
			// so the next attempt asks the controller again.
			trial := journal
			trial.Challenge = raw
			if _, err := networkCompletionRequest(id, admitted, trial, controller, now); err != nil {
				return receipt, errRotationUnknown
			}
			journal.Challenge = raw
			journal.Phase = rotationChallenged
			if err := s.writeJournal(journal); err != nil {
				return receipt, err
			}
			rotationStage("network-challenged")
		case rotationChallenged:
			id, admitted, err := s.currentAdmission()
			if err != nil {
				return receipt, err
			}
			request, err := networkCompletionRequest(id, admitted, journal, controller, now)
			if err != nil {
				return receipt, err
			}
			raw, err := json.Marshal(request)
			if err != nil {
				return receipt, err
			}
			journal.Completion = raw
			journal.Phase = rotationCompleteSigned
			if err := s.writeJournal(journal); err != nil {
				return receipt, err
			}
			rotationStage("network-complete-signed")
		case rotationCompleteSigned:
			id, admitted, err := s.currentAdmission()
			if err != nil {
				return receipt, err
			}
			var request contracts.NetworkRotationV1
			if err := json.Unmarshal(journal.Completion, &request); err != nil {
				return receipt, errors.New("invalid stored network rotation")
			}
			_, payload, err := postRotation(endpoint+"/v1/identity/network-rotation", request)
			if err != nil {
				return receipt, err
			}
			var signed contracts.IdentityRotationReceiptV1
			if json.Unmarshal(payload, &signed) != nil {
				return receipt, errRotationUnknown
			}
			seed, err := decodeSeed(journal.NewNetworkSeed)
			if err != nil {
				return receipt, err
			}
			admitted, err = s.acceptRotation(journal, signed, controller, request, id.signing.Seed(), seed, admitted, "network")
			if err != nil {
				return receipt, err
			}
			return admitted, nil
		case rotationAccepted:
			if err := s.installRotation(journal); err != nil {
				return receipt, err
			}
			_, receipt, err := s.currentAdmission()
			return receipt, err
		default:
			return receipt, errors.New("invalid network rotation journal")
		}
	}
}

func (s *identityStore) acceptRotation(journal rotationJournal, signed contracts.IdentityRotationReceiptV1, controller ed25519.PublicKey, request any, admitSigning, admitNetwork []byte, current contracts.EnrollmentAcceptedV1, stage string) (contracts.EnrollmentAcceptedV1, error) {
	var receipt contracts.EnrollmentAcceptedV1
	if signed.VerifySignature(controller) != nil {
		return receipt, errRotationUnknown
	}
	if signed.Status == "rejected" {
		if signed.RejectionReason != nil && *signed.RejectionReason == contracts.EnvelopeRejectionStorageUnavailable {
			return receipt, errRotationUnknown
		}
		if signedRejectionMatches(signed, journal, request) != nil {
			return receipt, errRotationUnknown
		}
		reason := ""
		if signed.RejectionReason != nil {
			reason = *signed.RejectionReason
		}
		// A verified rejection did not commit. Drop the journal without moving
		// the sequence mark backwards or replacing the identity.
		if err := s.removeJournal(); err != nil {
			return receipt, err
		}
		return receipt, &rotationDenied{Reason: reason}
	}
	if err := matchAcceptedRotation(journal, signed, request, current); err != nil {
		return receipt, errRotationUnknown
	}
	rotationStage(stage + "-response")
	journal.Phase = rotationAccepted
	journal.AdmitSigningSeed = hex.EncodeToString(admitSigning)
	journal.AdmitNetworkSeed = hex.EncodeToString(admitNetwork)
	if err := s.writeJournal(journal); err != nil {
		return receipt, err
	}
	rotationStage(stage + "-accepted")
	if err := s.installRotation(journal); err != nil {
		return receipt, err
	}
	_, receipt, err := s.currentAdmission()
	return receipt, err
}

func matchAcceptedRotation(journal rotationJournal, signed contracts.IdentityRotationReceiptV1, request any, current contracts.EnrollmentAcceptedV1) error {
	if signed.Status != "accepted" || signed.DeploymentID != journal.DeploymentID || signed.DeviceID != journal.DeviceID || signed.Sequence != journal.Sequence || signed.Kind != journal.Kind {
		return errRotationUnknown
	}
	digest, err := requestDigest(request)
	if err != nil || signed.RequestSHA256 != digest {
		return errRotationUnknown
	}
	switch body := request.(type) {
	case contracts.SigningRotationV1:
		if signed.PreviousSigningKeyID != body.SigningKeyID || signed.SigningKeyID != body.NewSigningKeyID || signed.NetworkPublicKey != body.NetworkPublicKey || signed.PreviousNetworkPublicKey != body.NetworkPublicKey {
			return errRotationUnknown
		}
		if current.SigningKeyID != "" && (current.SigningKeyID != body.SigningKeyID || current.NetworkPublicKey != body.NetworkPublicKey) {
			return errRotationUnknown
		}
	case contracts.NetworkRotationV1:
		if signed.SigningKeyID != body.SigningKeyID || signed.PreviousSigningKeyID != body.SigningKeyID || signed.NetworkPublicKey != body.NetworkPublicKey {
			return errRotationUnknown
		}
		if current.NetworkPublicKey != "" && signed.PreviousNetworkPublicKey != current.NetworkPublicKey {
			return errRotationUnknown
		}
	default:
		return errRotationUnknown
	}
	return nil
}

func requestDigest(request any) (string, error) {
	switch body := request.(type) {
	case contracts.SigningRotationV1:
		message, err := body.SigningBytes()
		if err != nil {
			return "", err
		}
		return contracts.EnvelopeRequestSHA256V1(message, body.Signature)
	case contracts.NetworkRotationV1:
		message, err := body.SigningBytes()
		if err != nil {
			return "", err
		}
		return contracts.EnvelopeRequestSHA256V1(message, body.Signature)
	case contracts.NetworkRotationStartV1:
		message, err := body.SigningBytes()
		if err != nil {
			return "", err
		}
		return contracts.EnvelopeRequestSHA256V1(message, body.Signature)
	default:
		return "", errors.New("unsupported rotation request")
	}
}

func signingRotationRequest(id *identity, admitted contracts.EnrollmentAcceptedV1, journal rotationJournal, now time.Time) (contracts.SigningRotationV1, error) {
	var request contracts.SigningRotationV1
	seed, err := decodeSeed(journal.NewSigningSeed)
	if err != nil {
		return request, err
	}
	next := ed25519.NewKeyFromSeed(seed)
	nextID, err := contracts.SigningKeyIDV1(next.Public().(ed25519.PublicKey))
	if err != nil {
		return request, err
	}
	issued, expires := rotationWindow(now)
	request = contracts.SigningRotationV1{
		SchemaVersion: contracts.SigningRotationV1Version, DeploymentID: admitted.DeploymentID, DeviceID: admitted.DeviceID,
		SigningKeyID: admitted.SigningKeyID, Sequence: journal.Sequence, IssuedAt: issued, ExpiresAt: expires,
		NewPublicKey: hex.EncodeToString(next.Public().(ed25519.PublicKey)), NewSigningKeyID: nextID, NetworkPublicKey: admitted.NetworkPublicKey,
	}
	message, err := request.SigningBytes()
	if err != nil {
		return request, errors.New("build signing rotation")
	}
	request.Signature = hex.EncodeToString(ed25519.Sign(id.signing, message))
	return request, nil
}

func networkStartRequest(id *identity, admitted contracts.EnrollmentAcceptedV1, journal rotationJournal, now time.Time) (contracts.NetworkRotationStartV1, error) {
	var request contracts.NetworkRotationStartV1
	seed, err := decodeSeed(journal.NewNetworkSeed)
	if err != nil {
		return request, err
	}
	next, err := ecdh.X25519().NewPrivateKey(seed)
	if err != nil {
		return request, errors.New("invalid replacement network identity")
	}
	issued, expires := rotationWindow(now)
	request = contracts.NetworkRotationStartV1{
		SchemaVersion: contracts.NetworkRotationStartV1Version, DeploymentID: admitted.DeploymentID, DeviceID: admitted.DeviceID,
		SigningKeyID: admitted.SigningKeyID, Sequence: journal.Sequence, IssuedAt: issued, ExpiresAt: expires,
		NetworkPublicKey: admitted.NetworkPublicKey, NewNetworkPublicKey: hex.EncodeToString(next.PublicKey().Bytes()),
	}
	message, err := request.SigningBytes()
	if err != nil {
		return request, errors.New("build network rotation start")
	}
	request.Signature = hex.EncodeToString(ed25519.Sign(id.signing, message))
	return request, nil
}

func networkCompletionRequest(id *identity, admitted contracts.EnrollmentAcceptedV1, journal rotationJournal, controller ed25519.PublicKey, now time.Time) (contracts.NetworkRotationV1, error) {
	var request contracts.NetworkRotationV1
	var challenge contracts.NetworkRotationChallengeV1
	if json.Unmarshal(journal.Challenge, &challenge) != nil || challenge.VerifySignature(controller) != nil {
		return request, errors.New("network rotation challenge was not verified")
	}
	seed, err := decodeSeed(journal.NewNetworkSeed)
	if err != nil {
		return request, err
	}
	next, err := ecdh.X25519().NewPrivateKey(seed)
	if err != nil || hex.EncodeToString(next.PublicKey().Bytes()) != challenge.NetworkPublicKey || challenge.PreviousNetworkPublicKey != admitted.NetworkPublicKey || challenge.SigningKeyID != admitted.SigningKeyID || challenge.Sequence != journal.Sequence || challenge.DeploymentID != admitted.DeploymentID || challenge.DeviceID != admitted.DeviceID {
		return request, errors.New("network rotation challenge does not match this identity")
	}
	sealed, err := base64.StdEncoding.DecodeString(challenge.NetworkChallenge)
	if err != nil {
		return request, errors.New("network rotation challenge was not verified")
	}
	public := [32]byte(next.PublicKey().Bytes())
	private := [32]byte(next.Bytes())
	defer clear(private[:])
	proof, ok := box.OpenAnonymous(nil, sealed, &public, &private)
	if !ok || len(proof) != 32 {
		return request, errors.New("network possession challenge failed")
	}
	defer clear(proof)
	issued, expires := rotationWindow(now)
	request = contracts.NetworkRotationV1{
		SchemaVersion: contracts.NetworkRotationV1Version, DeploymentID: admitted.DeploymentID, DeviceID: admitted.DeviceID,
		SigningKeyID: admitted.SigningKeyID, Sequence: journal.Sequence, IssuedAt: issued, ExpiresAt: expires,
		ChallengeID: challenge.ChallengeID, NetworkPublicKey: challenge.NetworkPublicKey, NetworkProof: hex.EncodeToString(proof),
	}
	message, err := request.SigningBytes()
	if err != nil {
		return request, errors.New("build network rotation")
	}
	request.Signature = hex.EncodeToString(ed25519.Sign(id.signing, message))
	return request, nil
}

func rotationWindow(now time.Time) (string, string) {
	issued := now.UTC().Truncate(time.Second)
	return issued.Format(time.RFC3339), issued.Add(contracts.EnrollmentMaxLifetimeV1).Format(time.RFC3339)
}

func (s *identityStore) adoptRotationSequence(receipt contracts.EnrollmentAcceptedV1, expected uint64) (uint64, error) {
	state, err := s.currentSequence(receipt)
	if err != nil {
		return 0, err
	}
	switch {
	case state.LastReserved == expected:
		return s.reserveSequenceLocked(receipt, true)
	case state.LastReserved == expected+1:
		return state.LastReserved, nil
	default:
		return 0, errors.New("rotation sequence mark does not match the journal")
	}
}

func (s *identityStore) currentSequence(receipt contracts.EnrollmentAcceptedV1) (sequenceState, error) {
	var state sequenceState
	data, err := s.read(sequenceFile)
	if err != nil {
		return state, err
	}
	if receipt.SigningKeyID == "" {
		body, ok := verifyChecksum(data)
		if !ok {
			return state, errors.New("sequence state checksum failed")
		}
		decoder := json.NewDecoder(bytes.NewReader(body))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&state) != nil || decoder.More() || state.SchemaVersion != sequenceStateVersion || state.DeploymentID != receipt.DeploymentID || state.DeviceID != receipt.DeviceID {
			return state, errors.New("sequence state does not match the rotation")
		}
		return state, nil
	}
	return decodeSequence(data, receipt)
}

func (s *identityStore) currentAdmission() (*identity, contracts.EnrollmentAcceptedV1, error) {
	i, err := s.readIdentity()
	if err != nil {
		return nil, contracts.EnrollmentAcceptedV1{}, err
	}
	var receipt contracts.EnrollmentAcceptedV1
	data, err := s.read(receiptFile)
	if err != nil || json.Unmarshal(data, &receipt) != nil {
		return nil, receipt, errors.New("admission receipt unavailable")
	}
	receipt, err = s.receipt(i, receipt.DeploymentID, receipt.DeviceID)
	return i, receipt, err
}

// readIdentity loads the key file without finishing a rotation. finishAcceptedRotation
// calls install, and install must not recurse through load.
func (s *identityStore) readIdentity() (*identity, error) {
	data, err := s.read(keyFile)
	if err != nil {
		return nil, err
	}
	plain, err := unprotectKeys(data)
	if err != nil {
		return nil, errors.New("identity decryption failed")
	}
	defer clear(plain)
	prefix := []byte("device-audit.keys.v1\x00")
	if len(plain) != len(prefix)+64 || !bytes.Equal(plain[:len(prefix)], prefix) {
		return nil, errors.New("invalid identity storage")
	}
	network, err := ecdh.X25519().NewPrivateKey(plain[len(prefix)+32:])
	if err != nil {
		return nil, errors.New("invalid network identity")
	}
	return &identity{signing: ed25519.NewKeyFromSeed(plain[len(prefix) : len(prefix)+32]), network: network}, nil
}

// finishAcceptedRotation installs an accepted journal. The returned kind is
// empty when there was nothing to install. The caller returns that admission
// instead of starting another rotation of the same kind.
func (s *identityStore) finishAcceptedRotation() (string, error) {
	journal, err := s.readJournal()
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if journal.Phase != rotationAccepted {
		return "", nil
	}
	if err := s.installRotation(journal); err != nil {
		return "", err
	}
	return journal.Kind, nil
}

func (s *identityStore) installRotation(journal rotationJournal) error {
	if journal.SchemaVersion != rotationJournalVersion || journal.Phase != rotationAccepted {
		return errors.New("rotation acceptance is not durable")
	}
	signingSeed, err := decodeSeed(journal.AdmitSigningSeed)
	if err != nil {
		return err
	}
	networkSeed, err := decodeSeed(journal.AdmitNetworkSeed)
	if err != nil {
		return err
	}
	defer clear(signingSeed)
	defer clear(networkSeed)
	network, err := ecdh.X25519().NewPrivateKey(networkSeed)
	if err != nil {
		return errors.New("invalid admitted network identity")
	}
	id := &identity{signing: ed25519.NewKeyFromSeed(signingSeed), network: network}
	if id.start("", "").PublicKey == id.start("", "").NetworkPublicKey {
		return errors.New("admitted rotation keys are not distinct")
	}
	plain := append([]byte("device-audit.keys.v1\x00"), signingSeed...)
	plain = append(plain, networkSeed...)
	defer clear(plain)
	sealed, err := protectKeys(plain)
	if err != nil {
		return err
	}
	if err := s.replace(keyFile, "identity.keys.tmp", sealed); err != nil {
		return err
	}
	start := id.start(journal.DeploymentID, journal.DeviceID)
	scope, err := json.Marshal(start)
	if err != nil {
		return err
	}
	if err := s.replace("scope.json", "scope.json.tmp", scope); err != nil {
		return err
	}
	keyID, err := contracts.SigningKeyIDV1(id.signing.Public().(ed25519.PublicKey))
	if err != nil {
		return err
	}
	accepted := contracts.EnrollmentAcceptedV1{
		SchemaVersion: contracts.EnrollmentAcceptedV1Version, DeploymentID: journal.DeploymentID, DeviceID: journal.DeviceID,
		SigningKeyID: keyID, NetworkPublicKey: hex.EncodeToString(network.PublicKey().Bytes()), LastSequence: contracts.EnrollmentSequenceV1,
	}
	if err := verifyAcceptance(accepted, start); err != nil {
		return err
	}
	data, err := json.Marshal(accepted)
	if err != nil {
		return err
	}
	if err := s.replace(receiptFile, "admission.json.tmp", data); err != nil {
		return err
	}
	if err := s.alignSequence(accepted, journal.Sequence); err != nil {
		return err
	}
	return s.removeJournal()
}

func (s *identityStore) alignSequence(receipt contracts.EnrollmentAcceptedV1, reserved uint64) error {
	data, err := s.read(sequenceFile)
	if err != nil {
		return err
	}
	body, ok := verifyChecksum(data)
	if !ok {
		return errors.New("sequence state checksum failed")
	}
	var state sequenceState
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&state) != nil || decoder.More() {
		return errors.New("invalid sequence state")
	}
	if state.SchemaVersion != sequenceStateVersion || state.DeploymentID != receipt.DeploymentID || state.DeviceID != receipt.DeviceID || state.LastReserved != reserved {
		return errors.New("sequence state does not match the committed rotation")
	}
	if state.SigningKeyID == receipt.SigningKeyID {
		return nil
	}
	state.SigningKeyID = receipt.SigningKeyID
	return s.replace(sequenceFile, sequenceTempFile, encodeSequence(state))
}

func (s *identityStore) rotationBlocksSequence(rotationReserve bool) error {
	journal, err := s.readJournal()
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if rotationReserve && journal.Phase == rotationPrepared && journal.Sequence == 0 {
		return nil
	}
	return errors.New("rotation in progress; refusing to reserve another sequence")
}

func (s *identityStore) readJournal() (rotationJournal, error) {
	var journal rotationJournal
	data, err := s.read(rotationJournalFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return journal, os.ErrNotExist
		}
		return journal, err
	}
	plain, err := unprotectKeys(data)
	if err != nil {
		return journal, errors.New("rotation journal cannot be read")
	}
	defer clear(plain)
	decoder := json.NewDecoder(bytes.NewReader(plain))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&journal) != nil || decoder.More() || journal.SchemaVersion != rotationJournalVersion {
		return journal, errors.New("invalid rotation journal")
	}
	return journal, nil
}

func (s *identityStore) writeJournal(journal rotationJournal) error {
	body, err := json.Marshal(journal)
	if err != nil {
		return err
	}
	sealed, err := protectKeys(body)
	if err != nil {
		return err
	}
	return s.replace(rotationJournalFile, rotationJournalTemp, sealed)
}

func (s *identityStore) removeJournal() error {
	if err := s.root.Remove(rotationJournalFile); err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.New("remove rotation journal")
	}
	return syncDirectory(s.root)
}

func decodeSeed(encoded string) ([]byte, error) {
	seed, err := hex.DecodeString(encoded)
	if err != nil || len(seed) != 32 {
		return nil, errors.New("invalid rotation seed")
	}
	return seed, nil
}

// finishNetworkRotationOnKeys delivers one stored network completion after the
// tunnel that sent it has gone. keys is the meshNetworkKeys order: the
// replacement key first, then the stored key. A later key is used only when
// the earlier session cannot carry these exact bytes. Success installs the
// journal's keys. It does not generate another identity, and it does not send
// any other request. A mismatched or uncertain response leaves the journal.
func (s *identityStore) finishNetworkRotationOnKeys(ctx context.Context, id *identity, controller ed25519.PublicKey, keys [][]byte, post func(context.Context, []byte, []byte) (int, []byte, error)) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	journal, err := s.readJournal()
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if journal.Kind != contracts.IdentityRotationKindNetwork || journal.Phase != rotationCompleteSigned {
		return false, nil
	}
	if len(journal.Completion) == 0 || len(keys) == 0 {
		return false, errRotationUnknown
	}
	var request contracts.NetworkRotationV1
	if json.Unmarshal(journal.Completion, &request) != nil {
		return false, errRotationUnknown
	}
	for _, key := range keys {
		if len(key) != 32 {
			continue
		}
		status, payload, err := post(ctx, key, append([]byte(nil), journal.Completion...))
		if err != nil {
			if errors.Is(err, errRotationUnknown) {
				return false, err
			}
			continue
		}
		if status == http.StatusForbidden {
			continue
		}
		if status < 200 || status >= 300 {
			return false, errRotationUnknown
		}
		var signed contracts.IdentityRotationReceiptV1
		if json.Unmarshal(payload, &signed) != nil {
			return false, errRotationUnknown
		}
		_, admitted, err := s.currentAdmission()
		if err != nil {
			return false, err
		}
		seed, err := decodeSeed(journal.NewNetworkSeed)
		if err != nil {
			return false, err
		}
		if _, err := s.acceptRotation(journal, signed, controller, request, id.signing.Seed(), seed, admitted, "network"); err != nil {
			return false, err
		}
		return true, nil
	}
	return false, errRotationUnknown
}

// meshNetworkKeys is the order for a new Tailcat session. After the network
// completion has been signed, the replacement key is tried first so a restart
// can reach a controller that already committed it. The stored key is next,
// and is the only key before that point. A refused replacement key means the
// binding has not moved; a refused stored key means it is superseded.
func (s *identityStore) meshNetworkKeys(current *identity) ([][]byte, error) {
	stored := append([]byte(nil), current.network.Bytes()...)
	journal, err := s.readJournal()
	if errors.Is(err, os.ErrNotExist) {
		return [][]byte{stored}, nil
	}
	if err != nil {
		clear(stored)
		return nil, err
	}
	if journal.Kind != contracts.IdentityRotationKindNetwork || journal.Phase != rotationCompleteSigned {
		return [][]byte{stored}, nil
	}
	seed, err := decodeSeed(journal.NewNetworkSeed)
	if err != nil {
		clear(stored)
		return nil, err
	}
	if bytes.Equal(seed, stored) {
		clear(seed)
		return [][]byte{stored}, nil
	}
	return [][]byte{seed, stored}, nil
}

func signedRejectionMatches(signed contracts.IdentityRotationReceiptV1, journal rotationJournal, request any) error {
	digest, err := requestDigest(request)
	if err != nil || signed.DeploymentID != journal.DeploymentID || signed.DeviceID != journal.DeviceID || signed.Kind != journal.Kind || signed.Sequence != journal.Sequence || signed.RequestSHA256 != digest {
		return errRotationUnknown
	}
	return nil
}

func (s *identityStore) verifiedChallengeDenial(payload []byte, controller ed25519.PublicKey, journal rotationJournal) error {
	var denied contracts.IdentityRotationReceiptV1
	if json.Unmarshal(payload, &denied) != nil || denied.VerifySignature(controller) != nil || denied.Status != "rejected" {
		return nil
	}
	if denied.RejectionReason != nil && *denied.RejectionReason == contracts.EnvelopeRejectionStorageUnavailable {
		return nil
	}
	var request contracts.NetworkRotationStartV1
	if json.Unmarshal(journal.Request, &request) != nil || signedRejectionMatches(denied, journal, request) != nil {
		return errRotationUnknown
	}
	if err := s.removeJournal(); err != nil {
		return err
	}
	reason := ""
	if denied.RejectionReason != nil {
		reason = *denied.RejectionReason
	}
	return &rotationDenied{Reason: reason}
}

func postRotation(endpoint string, body any) (int, []byte, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return 0, nil, errRotationUnknown
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return 0, nil, errRotationUnknown
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, errRotationUnknown
	}
	defer resp.Body.Close()
	payload, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return 0, nil, errRotationUnknown
	}
	if resp.StatusCode == http.StatusServiceUnavailable {
		return resp.StatusCode, payload, errRotationUnknown
	}
	return resp.StatusCode, payload, nil
}
