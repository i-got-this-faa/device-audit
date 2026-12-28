package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"slices"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

const (
	initialDeliveryBackoff = time.Second
	maxDeliveryBackoff     = time.Minute
)

// Delivery is optional so existing offline services keep sampling and spooling.
type deliveryConfig struct {
	MeshServerKey               string `json:"mesh_server_key"`
	DERPRegionFile              string `json:"derp_region_file"`
	ControllerAckKeyFile        string `json:"controller_ack_key_file"`
	DiagnosticControllerKeyFile string `json:"diagnostic_controller_key_file,omitempty"`
}

func (c deliveryConfig) sender(store *identityStore, id *identity) (*meshEvidenceSender, error) {
	key, err := loadControllerPublicKey(c.ControllerAckKeyFile)
	if err != nil {
		return nil, err
	}
	return newMeshEvidenceSender(store, id, c.MeshServerKey, c.DERPRegionFile, key)
}

// archiveExpiredHeads lets delivery continue past a head that the controller
// refused as expired. The controller first looks for an accepted copy, so its
// signed "expired" proves that it never stored this record. The bytes stay in
// the archive. Other errors go to next.
func archiveExpiredHeads(spool *evidenceSpool, next downgradeRecoveryFunc, logf func(string, ...any)) downgradeRecoveryFunc {
	return func(envelope contracts.EvidenceEnvelopeV1, ack contracts.AcknowledgementV1, sendErr error) (bool, error) {
		if !rejectedAs(ack, contracts.EnvelopeRejectionExpired) {
			return next(envelope, ack, sendErr)
		}
		// A head that has not expired by this computer's clock means that the
		// clock is wrong. Delivery stops, as it does for a future timestamp.
		name, err := spool.archiveExpiredSequence(time.Now(), envelope.Sequence)
		if err != nil {
			logf("spool sequence %d was refused as expired and not archived: %v", envelope.Sequence, err)
			return false, nil
		}
		logf("spool sequence %d expired before delivery; archived as %s", envelope.Sequence, name)
		return true, nil
	}
}

func rejectedAs(ack contracts.AcknowledgementV1, reasons ...string) bool {
	return ack.Status == "rejected" && ack.RejectionReason != nil && slices.Contains(reasons, *ack.RejectionReason)
}

type sendEvidence func(context.Context, []byte, contracts.EvidenceEnvelopeV1) (contracts.AcknowledgementV1, error)

// Only this worker retires heads. The service may append while an attempt is
// in flight. A nil wake channel drains the current backlog and exits.
func drainEvidence(ctx context.Context, spool *evidenceSpool, key ed25519.PublicKey, send sendEvidence, wake <-chan struct{}, logf func(string, ...any)) error {
	return drainEvidenceWithRecovery(ctx, spool, key, send, wake, logf, nil)
}

func drainEvidenceWithRecovery(ctx context.Context, spool *evidenceSpool, key ed25519.PublicKey, send sendEvidence, wake <-chan struct{}, logf func(string, ...any), recoverDowngrade downgradeRecoveryFunc) error {
	backoff := initialDeliveryBackoff
	for ctx.Err() == nil {
		data, envelope, err := spool.head()
		if errors.Is(err, io.EOF) {
			if wake == nil {
				return nil
			}
			select {
			case <-ctx.Done():
				return nil
			case <-wake:
				continue
			}
		}
		if err != nil {
			return err
		}
		ack, err := spool.sendHead(ctx, send, data, envelope)
		if ctx.Err() != nil {
			return nil
		}
		if err != nil && !errors.Is(err, errDeliveryRetry) && recoverDowngrade != nil {
			recovered, recErr := recoverDowngrade(envelope, ack, err)
			switch {
			case recovered || recErr != nil && spool.passed(envelope.Sequence):
				backoff = initialDeliveryBackoff
				continue
			case errors.Is(recErr, errDeliveryRetry):
				err = recErr
			case recErr != nil:
				return fmt.Errorf("spool sequence %d retained: %w", envelope.Sequence, recErr)
			}
		}
		if errors.Is(err, errDeliveryRetry) {
			delay := backoff/2 + rand.N(backoff/2)
			logDeliveryFailure(logf, err)
			logf("spool sequence %d retained, retry in %s: %v", envelope.Sequence, delay.Round(time.Millisecond), err)
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil
			case <-timer.C:
			}
			backoff = min(backoff*2, maxDeliveryBackoff)
			continue
		}
		if err != nil {
			logDeliveryFailure(logf, err)
			return fmt.Errorf("spool sequence %d retained: %w", envelope.Sequence, err)
		}
		if err := spool.acknowledge(key, ack); err != nil && !spool.passed(envelope.Sequence) {
			logDeliveryFailure(logf, withDeliveryReason(deliveryReasonAckVerificationFail, "acknowledgement verification or commit failed", err))
			return err
		}
		backoff = initialDeliveryBackoff
	}
	return nil
}

// A prior send could have committed before its receipt was lost. An older
// decoder rejects startup before looking up that receipt. Retry the original
// until a compatible controller answers or the signed envelope expires.
func (s *evidenceSpool) sendHead(ctx context.Context, send sendEvidence, data []byte, e contracts.EvidenceEnvelopeV1) (contracts.AcknowledgementV1, error) {
	prior, err := s.markStartupAttempt(e)
	if err != nil {
		return contracts.AcknowledgementV1{}, err
	}
	ack, err := send(ctx, data, e)
	if rejection, ok := errors.AsType[*telemetryRejection](err); prior && ok {
		return ack, &telemetryRejection{cause: err, capabilities: rejection.capabilities, uncertain: true}
	}
	return ack, err
}
