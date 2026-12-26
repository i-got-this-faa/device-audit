package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

const (
	// Retained only so uninstall retention classification cleanly purges any
	// stale capabilities file left by an earlier build. Capabilities are never
	// loaded from or persisted to disk across restarts.
	controllerCapabilitiesFile     = "controller-capabilities.json"
	controllerCapabilitiesTempFile = "controller-capabilities.json.tmp"
)

// isTelemetryDowngradeRejection reports whether a cryptographically verified
// controller acknowledgement is an invalid_payload rejection without the
// full set of optional telemetry capabilities.
func isTelemetryDowngradeRejection(ack contracts.AcknowledgementV1, caps []string) bool {
	return ack.Status == "rejected" &&
		ack.RejectionReason != nil &&
		*ack.RejectionReason == contracts.EnvelopeRejectionInvalidPayload &&
		(!slices.Contains(caps, contracts.CapabilityComponentPartNumber) || !slices.Contains(caps, contracts.CapabilityStartupV1))
}

// stripOptionalTelemetry removes fields unsupported by older controllers.
// A second rejection has nothing left to strip and cannot cause a retry loop.
func stripOptionalTelemetry(envelope contracts.EvidenceEnvelopeV1) ([]byte, bool) {
	raw, err := base64.StdEncoding.Strict().DecodeString(envelope.PayloadBase64)
	if err != nil {
		return nil, false
	}
	var payload contracts.TelemetryV2
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, false
	}
	hasPartNumber := false
	for _, c := range payload.Inventory.Components {
		if c.PartNumber != "" {
			hasPartNumber = true
			break
		}
	}
	if !hasPartNumber && payload.Startup == nil {
		return nil, false
	}
	if hasPartNumber {
		payload.Inventory.Components = []contracts.ComponentV2{}
	}
	payload.Startup = nil
	if err := payload.Validate(); err != nil {
		return nil, false
	}
	stripped, err := json.Marshal(payload)
	if err != nil {
		return nil, false
	}
	return stripped, true
}

// reSignCompatibleTelemetry strips optional telemetry from an unexpired
// envelope and signs a replacement under a fresh sequence number, preserving
// the sample's original CollectedAt and never extending the envelope's
// original ExpiresAt. Returns (zero, false, nil) if the envelope carried no
// optional fields or is already expired.
func reSignCompatibleTelemetry(store *identityStore, envelope contracts.EvidenceEnvelopeV1, now time.Time) (contracts.EvidenceEnvelopeV1, bool, error) {
	stripped, ok := stripOptionalTelemetry(envelope)
	if !ok {
		return contracts.EvidenceEnvelopeV1{}, false, nil
	}
	expiry, err := time.Parse(time.RFC3339, envelope.ExpiresAt)
	if err != nil {
		return contracts.EvidenceEnvelopeV1{}, false, nil
	}
	now = now.UTC().Truncate(time.Second)
	if !expiry.After(now) {
		return contracts.EvidenceEnvelopeV1{}, false, nil
	}
	replacement, err := store.signEvidenceWithExpiry(stripped, now, expiry)
	if err != nil {
		return contracts.EvidenceEnvelopeV1{}, false, err
	}
	return replacement, true, nil
}

// probeStartupCapabilities queries TLS-verified /v1/enrollment/discovery at
// startup before any new evidence is signed. Absent header or unreachable
// controller fails safe to nil (component_part_number disabled).
func probeStartupCapabilities(ctx context.Context, origin, caFile, deploymentID string, logf func(string, ...any)) []string {
	client, normalizedOrigin, err := enrollmentClient(origin, caFile)
	if err != nil {
		if logf != nil {
			logf("startup capability discovery skipped (%v); component part_number disabled until learned", err)
		}
		return nil
	}
	defer client.CloseIdleConnections()
	caps, err := probeControllerWithCapabilities(ctx, client, normalizedOrigin, deploymentID, false)
	if err != nil {
		if logf != nil {
			logf("startup capability discovery unavailable (%v); component part_number disabled until learned", err)
		}
		return nil
	}
	return caps
}

type downgradeRecoveryFunc func(envelope contracts.EvidenceEnvelopeV1, ack contracts.AcknowledgementV1, sendErr error) (bool, error)

// newSpoolDowngradeRecovery returns a bounded recovery hook for spooled
// evidence rejected with a controller-signed invalid_payload during a
// controller downgrade. It disables in-memory component emission, re-signs the
// incompatible head with a fresh monotonic sequence without components
// (preserving CollectedAt and original ExpiresAt), and replaces the head so
// delivery does not wedge.
func newSpoolDowngradeRecovery(store *identityStore, sequenceMu *sync.Mutex, spool *evidenceSpool, controllerKey ed25519.PublicKey, emitComponents *atomic.Bool, now func() time.Time, logf func(string, ...any)) downgradeRecoveryFunc {
	if now == nil {
		now = time.Now
	}
	return func(envelope contracts.EvidenceEnvelopeV1, ack contracts.AcknowledgementV1, _ error) (bool, error) {
		if ack.Status != "rejected" || ack.RejectionReason == nil || *ack.RejectionReason != contracts.EnvelopeRejectionInvalidPayload {
			return false, nil
		}
		if len(controllerKey) != ed25519.PublicKeySize || ack.VerifyForEvidence(controllerKey, envelope) != nil {
			return false, nil
		}
		if emitComponents != nil {
			if emitComponents.Swap(false) && logf != nil {
				logf("controller component_part_number capability=false (rejected invalid_payload)")
			}
		}
		if _, changed := stripOptionalTelemetry(envelope); !changed {
			return false, nil
		}
		if sequenceMu != nil {
			sequenceMu.Lock()
			defer sequenceMu.Unlock()
		}
		replacement, replaced, err := reSignCompatibleTelemetry(store, envelope, now())
		if err != nil || !replaced {
			return false, err
		}
		if err := spool.replaceIncompatibleHead(envelope.Sequence, replacement); err != nil {
			return false, err
		}
		if logf != nil {
			logf("controller rejected optional telemetry (invalid_payload); re-signed spool sequence %d as %d without unsupported fields", envelope.Sequence, replacement.Sequence)
		}
		return true, nil
	}
}
