package main

import (
	"errors"
	"fmt"

	"github.com/i-got-this-faa/device-audit/networking/mesh"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// Stable machine-matchable delivery failure codes emitted on one line as:
//
//	delivery failed reason=<code>: <detail>
//
// Installers (packaging/windows/Distribution.ps1 and the Linux onboarding
// script) and docs/operations/endpoint-troubleshooting.md map these codes.
// Details are static or bounded non-secret status summaries; keys, tokens,
// and raw payloads must never appear here.
const (
	deliveryReasonRelayCertPinMismatch = "relay_cert_pin_mismatch"
	deliveryReasonRelayTLSFailed       = "relay_tls_failed"
	deliveryReasonRelayUnreachable     = "relay_unreachable"
	deliveryReasonRelayAdmissionDenied = "relay_admission_denied"
	deliveryReasonMeshAdmissionDenied  = "mesh_admission_denied"
	deliveryReasonControllerUnreach    = "controller_unreachable"
	deliveryReasonControllerUnavail    = "controller_unavailable"
	deliveryReasonClockSkewOrExpired   = "clock_skew_or_expired"
	deliveryReasonSignatureRejected    = "signature_rejected"
	deliveryReasonDeviceRevoked        = "device_revoked"
	deliveryReasonSequenceReplay       = "sequence_replay"
	deliveryReasonInvalidPayload       = "invalid_payload"
	deliveryReasonAckVerificationFail  = "ack_verification_failed"
	deliveryReasonEnrollmentRejected   = "enrollment_rejected"
	deliveryReasonUnknown              = "unknown"
)

type deliveryFailure struct {
	reason string
	detail string
	err    error
}

func (e *deliveryFailure) Error() string { return e.err.Error() }
func (e *deliveryFailure) Unwrap() error { return e.err }

func withDeliveryReason(reason, detail string, err error) error {
	return &deliveryFailure{reason: reason, detail: detail, err: err}
}

func classifyRelayError(err error) (string, string) {
	switch {
	case errors.Is(err, mesh.ErrRelayCertPinMismatch):
		return deliveryReasonRelayCertPinMismatch, "relay TLS certificate SHA-256 does not match derp-region.json pin"
	case errors.Is(err, mesh.ErrRelayTLS):
		return deliveryReasonRelayTLSFailed, "relay TLS certificate verification or handshake failed"
	case errors.Is(err, mesh.ErrRelayAdmissionDenied):
		return deliveryReasonRelayAdmissionDenied, "relay closed session after network key handshake"
	case errors.Is(err, mesh.ErrRelayUnreachable), errors.Is(err, mesh.ErrRelayUnavailable):
		return deliveryReasonRelayUnreachable, "cannot connect to configured DERP relay"
	default:
		return deliveryReasonUnknown, "unclassified relay error"
	}
}

func classifyControllerRejection(rejection string) (string, string) {
	switch rejection {
	case contracts.EnvelopeRejectionExpired, contracts.EnvelopeRejectionFutureTimestamp:
		return deliveryReasonClockSkewOrExpired, fmt.Sprintf("controller rejected evidence (%s)", rejection)
	case contracts.EnvelopeRejectionInvalidSignature, contracts.EnvelopeRejectionPayloadDigestMismatch, contracts.EnvelopeRejectionKeyMismatch:
		return deliveryReasonSignatureRejected, fmt.Sprintf("controller rejected evidence (%s)", rejection)
	case contracts.EnvelopeRejectionRevokedKey:
		return deliveryReasonDeviceRevoked, fmt.Sprintf("controller rejected evidence (%s)", rejection)
	case contracts.EnvelopeRejectionReplay:
		return deliveryReasonSequenceReplay, fmt.Sprintf("controller rejected evidence (%s)", rejection)
	case contracts.EnvelopeRejectionStorageUnavailable:
		return deliveryReasonControllerUnavail, fmt.Sprintf("controller rejected evidence (%s)", rejection)
	case contracts.EnvelopeRejectionBootstrapInvalid, contracts.EnvelopeRejectionChallengeExpired,
		contracts.EnvelopeRejectionChallengeReused, contracts.EnvelopeRejectionEnrollmentConflict:
		return deliveryReasonEnrollmentRejected, fmt.Sprintf("controller rejected evidence (%s)", rejection)
	case contracts.EnvelopeRejectionInvalidPayload:
		return deliveryReasonInvalidPayload, fmt.Sprintf("controller rejected evidence (%s)", rejection)
	case contracts.EnvelopeRejectionUnauthorizedPeer, contracts.EnvelopeRejectionDeploymentMismatch, contracts.EnvelopeRejectionUnknownDevice:
		return deliveryReasonMeshAdmissionDenied, fmt.Sprintf("controller rejected evidence (%s)", rejection)
	default:
		return deliveryReasonUnknown, "controller rejected evidence"
	}
}

func classifyDeliveryError(err error) (string, string) {
	var failure *deliveryFailure
	if errors.As(err, &failure) {
		return failure.reason, failure.detail
	}
	if errors.Is(err, mesh.ErrRelayUnavailable) {
		return classifyRelayError(err)
	}
	if errors.Is(err, errAdmissionEnded) {
		return deliveryReasonDeviceRevoked, "controller revoked or retired this device"
	}
	return deliveryReasonUnknown, "unclassified delivery error"
}

func logDeliveryFailure(logf func(string, ...any), err error) {
	if logf == nil || err == nil {
		return
	}
	reason, detail := classifyDeliveryError(err)
	logf("delivery failed reason=%s: %s", reason, detail)
}
