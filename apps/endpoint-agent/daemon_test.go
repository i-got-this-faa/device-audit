package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// daemonFixture opens a daemon queue in an admitted state directory. The
// caller signs reports with next.
func daemonFixture(t *testing.T, interval time.Duration) (spool *evidenceSpool, dir string, next func() contracts.EvidenceEnvelopeV1) {
	t.Helper()
	store, path, id, receipt := admittedStore(t)
	t.Cleanup(store.close)
	spool, err := openDaemonSpool(path, interval, id, receipt, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { spool.close() })
	return spool, path, func() contracts.EvidenceEnvelopeV1 {
		t.Helper()
		envelope, err := store.signEvidence(testPayload(receipt.DeviceID), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return envelope
	}
}

func rejection(reason string) (contracts.AcknowledgementV1, error) {
	base := errDeliveryBlocked
	if reason == contracts.EnvelopeRejectionRevokedKey {
		base = errAdmissionEnded
	}
	return contracts.AcknowledgementV1{Status: "rejected", RejectionReason: &reason}, fmt.Errorf("%w: controller rejected evidence (%s)", base, reason)
}

func noDowngrade(contracts.EvidenceEnvelopeV1, contracts.AcknowledgementV1, error) (bool, error) {
	return false, nil
}

func TestDaemonDeliversReportsQueuedDuringAnOutage(t *testing.T) {
	spool, _, next := daemonFixture(t, time.Minute)
	key, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		online := time.Now().Add(2 * time.Hour)
		restored := time.Now().Add(4 * time.Hour)
		var delivered []uint64
		send := func(_ context.Context, _ []byte, e contracts.EvidenceEnvelopeV1) (contracts.AcknowledgementV1, error) {
			switch {
			case time.Now().Before(online):
				return contracts.AcknowledgementV1{}, errDeliveryRetry
			case time.Now().Before(restored):
				// The queue must survive a refusal that an administrator can undo.
				return rejection(contracts.EnvelopeRejectionRevokedKey)
			}
			delivered = append(delivered, e.Sequence)
			return spoolTestAck(t, private, e), nil
		}
		var queued []uint64
		for range 3 {
			e := next()
			queued = append(queued, e.Sequence)
			if err := queueNewest(spool, e, t.Logf); err != nil {
				t.Fatal(err)
			}
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() {
			done <- deliverDaemonReports(ctx, spool, key, send, make(chan struct{}), time.Minute, dropRefusedHeads(spool, noDowngrade, t.Logf), t.Logf)
		}()
		time.Sleep(5 * time.Hour)
		cancel()
		if err := <-done; err != nil || !slices.Equal(delivered, queued) {
			t.Fatalf("delivered %v of %v, err %v", delivered, queued, err)
		}
	})
}

func TestDaemonDropsOnlyReportsThatCanNeverBeAccepted(t *testing.T) {
	for reason, dropped := range map[string]bool{
		contracts.EnvelopeRejectionExpired: true, contracts.EnvelopeRejectionReplay: true, contracts.EnvelopeRejectionInvalidPayload: true,
		contracts.EnvelopeRejectionRevokedKey: false, contracts.EnvelopeRejectionFutureTimestamp: false, contracts.EnvelopeRejectionInvalidSignature: false,
	} {
		spool, _, next := daemonFixture(t, time.Minute)
		first, second := next(), next()
		for _, e := range []contracts.EvidenceEnvelopeV1{first, second} {
			if err := queueNewest(spool, e, t.Logf); err != nil {
				t.Fatal(err)
			}
		}
		stop := errors.New("next report reached")
		err := drainEvidenceWithRecovery(t.Context(), spool, nil, func(_ context.Context, _ []byte, e contracts.EvidenceEnvelopeV1) (contracts.AcknowledgementV1, error) {
			if e.Sequence == second.Sequence {
				return contracts.AcknowledgementV1{}, stop
			}
			return rejection(reason)
		}, nil, t.Logf, dropRefusedHeads(spool, noDowngrade, t.Logf))
		if got := errors.Is(err, stop); got != dropped {
			t.Errorf("%s: dropped=%v, err %v", reason, got, err)
		}
	}
}

func TestDaemonQueueKeepsTheNewestReports(t *testing.T) {
	// One report every 12 hours leaves room for three in one lifetime.
	spool, path, next := daemonFixture(t, 12*time.Hour)
	var sequences []uint64
	for range 5 {
		e := next()
		sequences = append(sequences, e.Sequence)
		if err := queueNewest(spool, e, t.Logf); err != nil {
			t.Fatal(err)
		}
	}
	var kept []uint64
	for _, record := range spool.queue {
		kept = append(kept, record.sequence)
	}
	if !slices.Equal(kept, sequences[2:]) {
		t.Fatalf("kept %v of %v", kept, sequences)
	}

	files, err := filepath.Glob(filepath.Join(path, daemonSpoolDir, "spool-*.json"))
	if err != nil || len(files) != 3 {
		t.Fatalf("files %v, %v", files, err)
	}
}

func TestDaemonDropsTheReportBeingSent(t *testing.T) {
	key, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, accepted := range []bool{true, false} {
		spool, _, next := daemonFixture(t, 24*time.Hour) // room for two
		for range 2 {
			if err := queueNewest(spool, next(), t.Logf); err != nil {
				t.Fatal(err)
			}
		}
		attempts := 0
		downgrade := func(e contracts.EvidenceEnvelopeV1, _ contracts.AcknowledgementV1, _ error) (bool, error) {
			return true, spool.replaceIncompatibleHead(e.Sequence, next())
		}
		err := drainEvidenceWithRecovery(t.Context(), spool, key, func(_ context.Context, _ []byte, e contracts.EvidenceEnvelopeV1) (contracts.AcknowledgementV1, error) {
			if attempts++; attempts == 1 {
				if err := queueNewest(spool, next(), t.Logf); err != nil {
					t.Fatal(err)
				}
				if !accepted {
					return rejection(contracts.EnvelopeRejectionInvalidPayload)
				}
			}
			return spoolTestAck(t, private, e), nil
		}, nil, t.Logf, downgrade)
		if err != nil || attempts != 3 || len(spool.queue) != 0 {
			t.Errorf("accepted=%v: %d attempts, %d queued, err %v", accepted, attempts, len(spool.queue), err)
		}
	}
}

func TestDaemonReplacesADamagedQueue(t *testing.T) {
	store, path, id, receipt := admittedStore(t)
	defer store.close()
	spool, err := openDaemonSpool(path, time.Minute, id, receipt, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := store.signEvidence(testPayload(receipt.DeviceID), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := queueNewest(spool, envelope, t.Logf); err != nil {
		t.Fatal(err)
	}
	spool.close()

	// A restart keeps the queue.
	if spool, err = openDaemonSpool(path, time.Minute, id, receipt, t.Logf); err != nil || spool.lastSequence() != envelope.Sequence {
		t.Fatalf("reopened queue: %v", err)
	}
	spool.close()

	record := recordName(envelope.Sequence)
	if err := os.WriteFile(filepath.Join(path, daemonSpoolDir, record), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if spool, err = openDaemonSpool(path, time.Minute, id, receipt, t.Logf); err != nil {
		t.Fatal(err)
	}
	defer spool.close()
	if len(spool.queue) != 0 {
		t.Error("kept a damaged report")
	}
	if _, err := os.Stat(filepath.Join(path, daemonSpoolDir+".damaged", record)); err != nil {
		t.Error("lost the damaged queue:", err)
	}
}
