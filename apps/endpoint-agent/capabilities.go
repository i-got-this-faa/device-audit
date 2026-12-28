package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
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

// Keep the capabilities from this specific verified rejection, including
// when the sender runs outside the service without a capability callback.
type telemetryRejection struct {
	cause        error
	uncertain    bool
	capabilities []string
}

func (r *telemetryRejection) Error() string { return r.cause.Error() }
func (r *telemetryRejection) Unwrap() error { return r.cause }

type telemetryRemoval struct{ components, startup bool }

// stripOptionalTelemetry removes fields unsupported by older controllers.
// Older controllers omit capabilities on rejection. Try without startup
// first, since part numbers shipped earlier. Each retry removes a field.
func stripOptionalTelemetry(envelope contracts.EvidenceEnvelopeV1, caps []string) ([]byte, telemetryRemoval) {
	raw, err := base64.StdEncoding.Strict().DecodeString(envelope.PayloadBase64)
	if err != nil {
		return nil, telemetryRemoval{}
	}
	var payload contracts.TelemetryV2
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, telemetryRemoval{}
	}
	hasPartNumber := false
	for _, c := range payload.Inventory.Components {
		if c.PartNumber != "" {
			hasPartNumber = true
			break
		}
	}
	removeComponents := hasPartNumber && !slices.Contains(caps, contracts.CapabilityComponentPartNumber) && (len(caps) > 0 || payload.Startup == nil)
	removeStartup := payload.Startup != nil && !slices.Contains(caps, contracts.CapabilityStartupV1)
	if !removeComponents && !removeStartup {
		return nil, telemetryRemoval{}
	}
	if removeComponents {
		payload.Inventory.Components = []contracts.ComponentV2{}
	}
	if removeStartup {
		payload.Startup = nil
	}
	if err := payload.Validate(); err != nil {
		return nil, telemetryRemoval{}
	}
	stripped, err := json.Marshal(payload)
	if err != nil {
		return nil, telemetryRemoval{}
	}
	return stripped, telemetryRemoval{components: removeComponents, startup: removeStartup}
}

// reSignCompatibleTelemetry strips optional telemetry from an unexpired
// envelope and signs a replacement under a fresh sequence number, preserving
// the sample's original CollectedAt and never extending the envelope's
// original ExpiresAt. An empty removal means there is no replacement.
func reSignCompatibleTelemetry(store *identityStore, envelope contracts.EvidenceEnvelopeV1, now time.Time, caps []string) (contracts.EvidenceEnvelopeV1, telemetryRemoval, error) {
	stripped, removed := stripOptionalTelemetry(envelope, caps)
	if removed == (telemetryRemoval{}) {
		return contracts.EvidenceEnvelopeV1{}, telemetryRemoval{}, nil
	}
	expiry, err := time.Parse(time.RFC3339, envelope.ExpiresAt)
	if err != nil {
		return contracts.EvidenceEnvelopeV1{}, telemetryRemoval{}, nil
	}
	now = now.UTC().Truncate(time.Second)
	if !expiry.After(now) {
		return contracts.EvidenceEnvelopeV1{}, telemetryRemoval{}, nil
	}
	replacement, err := store.signEvidenceWithExpiry(stripped, now, expiry)
	if err != nil {
		return contracts.EvidenceEnvelopeV1{}, telemetryRemoval{}, err
	}
	return replacement, removed, nil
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
// controller downgrade. Only unsupported fields are removed. The new
// sequence preserves the sample time and original expiry.
func newSpoolDowngradeRecovery(store *identityStore, sequenceMu *sync.Mutex, spool *evidenceSpool, controllerKey ed25519.PublicKey, emitComponents, emitStartup *atomic.Bool, now func() time.Time, logf func(string, ...any)) downgradeRecoveryFunc {
	if now == nil {
		now = time.Now
	}
	return func(envelope contracts.EvidenceEnvelopeV1, ack contracts.AcknowledgementV1, sendErr error) (bool, error) {
		if ack.Status != "rejected" || ack.RejectionReason == nil || *ack.RejectionReason != contracts.EnvelopeRejectionInvalidPayload {
			return false, nil
		}
		if len(controllerKey) != ed25519.PublicKeySize || ack.VerifyForEvidence(controllerKey, envelope) != nil {
			return false, nil
		}
		rejection, ok := errors.AsType[*telemetryRejection](sendErr)
		if !ok {
			return false, nil
		}
		caps := rejection.capabilities
		if sequenceMu != nil {
			sequenceMu.Lock()
			defer sequenceMu.Unlock()
		}
		at := now()
		if expiry, err := time.Parse(time.RFC3339, envelope.ExpiresAt); err == nil && !at.Before(expiry) {
			_, unsupported := stripOptionalTelemetry(envelope, caps)
			if !unsupported.startup {
				return false, nil
			}
			name, err := spool.archiveExpiredSequence(at, envelope.Sequence)
			if err != nil {
				return false, err
			}
			if emitStartup != nil {
				emitStartup.Store(false)
			}
			if logf != nil {
				logf("expired incompatible startup sequence %d archived as %s; original commit status unknown", envelope.Sequence, name)
			}
			return true, nil
		}
		if rejection.uncertain {
			return false, fmt.Errorf("%w: startup receipt uncertain; restore a startup-compatible controller", errDeliveryRetry)
		}
		replacement, removed, err := reSignCompatibleTelemetry(store, envelope, at, caps)
		if err != nil || removed == (telemetryRemoval{}) {
			return false, err
		}
		if err := spool.replaceIncompatibleHead(envelope.Sequence, replacement); err != nil {
			return false, err
		}
		if removed.startup && emitStartup != nil {
			emitStartup.Store(false)
		}
		if removed.components && emitComponents != nil && emitComponents.Swap(false) && logf != nil {
			logf("controller component_part_number capability=false (rejected invalid_payload)")
		}
		if logf != nil {
			logf("controller rejected optional telemetry (invalid_payload); re-signed spool sequence %d as %d without unsupported fields", envelope.Sequence, replacement.Sequence)
		}
		return true, nil
	}
}
