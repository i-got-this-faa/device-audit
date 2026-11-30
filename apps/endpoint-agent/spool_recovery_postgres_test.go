//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/internal/controller"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

const (
	spoolRecoveryConfig = "DEVICE_AUDIT_SPOOL_RECOVERY_CONFIG"
	spoolRecoveryPhase  = "DEVICE_AUDIT_SPOOL_RECOVERY_PHASE"
	interruptedSpoolRun = 37
)

func TestFullSpoolRestartRecovery(t *testing.T) {
	configured := os.Getenv("TEST_DATABASE_URL")
	if configured == "" {
		t.Skip("TEST_DATABASE_URL is required for the Tailcat and PostgreSQL recovery test")
	}
	h, cfg, receipt, _, address := newRecoveryHarness(t, configured, true, "-full-spool")
	cfg.MaxEvidenceRecords = 2
	path := filepath.Join(t.TempDir(), "service.json")
	writeJSON(t, path, cfg)

	run := func(ctx context.Context, phase string, exit int) {
		t.Helper()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestSpoolRecoveryProcess$")
		cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(), spoolRecoveryConfig + "=" + path, spoolRecoveryPhase + "=" + phase}, h.env...)
		output, err := cmd.CombinedOutput()
		if ctx.Err() != nil || (exit == 0 && err != nil) || (exit != 0 && cmd.ProcessState.ExitCode() != exit) {
			t.Fatalf("%s phase: %v\n%s", phase, err, output)
		}
	}

	// Lose both direct and relay paths before sampling. Restore the same
	// controller address and admitted identities for the drain.
	h.stopRelay()
	h.ctl.kill()
	partitioned := time.Now()

	var original []byte
	var diskLoss uint64
	if err := withEvidenceSpool(path, io.Discard, func(_ serviceConfig, store *identityStore, _ *identity, spool *evidenceSpool) error {
		payload := testPayload(receipt.DeviceID)
		first, err := store.signEvidence(payload, time.Now())
		if err != nil {
			return err
		}
		if err := spool.append(first); err != nil {
			return err
		}
		original, _, err = spool.head()
		if err != nil {
			return err
		}
		lost, err := store.signEvidence(payload, time.Now())
		if err != nil {
			return err
		}
		diskLoss = lost.Sequence
		spool.writeRecord = func(file *os.File, data []byte) (int, error) {
			n, err := file.Write(data[:len(data)/2])
			if err != nil {
				return n, err
			}
			return n, syscall.ENOSPC
		}
		if err := spool.append(lost); !errors.Is(err, syscall.ENOSPC) {
			return fmt.Errorf("expected disk-full write error, got %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	pending := filepath.Join(cfg.EvidenceDir, spoolPending)
	if stat, err := os.Stat(pending); err != nil || stat.Size() == 0 {
		t.Fatalf("expected a partial staging record: %v", err)
	}

	// The first replacement recovers the torn staging write, fills the
	// second slot and records an overflow. The next run exits abruptly at
	// overflow, then a fresh process does another orderly stop at capacity.
	var retained []contracts.EvidenceEnvelopeV1
	var files [][]byte
	var used int64
	var high uint64
	for i, phase := range []string{"stop", "interrupt", "stop"} {
		exit := 0
		if phase == "interrupt" {
			exit = interruptedSpoolRun
		}
		ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
		run(ctx, phase, exit)
		cancel()
		if _, err := os.Stat(pending); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("partial staging record survived restart: %v", err)
		}
		if h.stored().count != 0 {
			t.Fatal("controller accepted evidence during partition")
		}
		err := withEvidenceSpool(path, io.Discard, func(_ serviceConfig, store *identityStore, _ *identity, spool *evidenceSpool) error {
			if len(spool.queue) != cfg.MaxEvidenceRecords || spool.size > cfg.MaxEvidenceBytes || spool.acknowledged != 0 {
				return fmt.Errorf("unexpected spool state: %d records, %d bytes, acknowledgement %d", len(spool.queue), spool.size, spool.acknowledged)
			}
			for n, record := range spool.queue {
				data, envelope, err := spool.read(recordName(record.sequence))
				if err != nil {
					return err
				}
				if i == 0 {
					files = append(files, data)
					retained = append(retained, envelope)
				} else if !bytes.Equal(data, files[n]) {
					return fmt.Errorf("restart %d changed retained record %d", i, record.sequence)
				}
			}
			used = spool.size
			state, err := store.read(sequenceFile)
			if err != nil {
				return err
			}
			sequence, err := decodeSequence(state, receipt)
			high = sequence.LastReserved
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(files[0], original) || retained[0].Sequence+1 != diskLoss ||
			retained[1].Sequence != diskLoss+1 || high != retained[1].Sequence+uint64(i+1) {
			t.Fatalf("restart %d: retained %d and %d, disk loss %d, reserved through %d", i, retained[0].Sequence, retained[1].Sequence, diskLoss, high)
		}
	}
	log := h.serviceLog()
	if got := strings.Count(log, "0 not signed, 1 rejected by spool"); got != 2 ||
		strings.Count(log, errEvidenceFull.Error()) != 3 || !strings.Contains(log, "retry in") {
		t.Fatalf("expected two completed rejection summaries, three full-spool alerts and a failed send:\n%s", log)
	}
	t.Logf("partition %s: retained %d records (%d bytes), disk write loss %d, two summarized overflows and one interrupted overflow through sequence %d",
		time.Since(partitioned).Round(time.Millisecond), len(files), used, diskLoss, high)

	h.startRelay()
	_, ready := h.startController()
	if ready.RelayErr != "" || ready.Address != address {
		t.Fatalf("controller did not recover original mesh address: %q", ready.RelayErr)
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(t.Context(), recoveryLimit)
	defer cancel()
	run(ctx, "discard-receipt", 0)
	repo, err := controller.NewPostgresRepository(ctx, h.db, controller.RepositoryConfig{DeploymentID: receipt.DeploymentID})
	if err != nil {
		t.Fatal(err)
	}
	first, err := repo.Evidence(ctx, receipt.DeviceID, retained[0].Sequence)
	if err != nil || h.stored().count != 1 || h.queued() != len(files) {
		t.Fatalf("expected one committed row and both unretired records after dropping receipt: %v", err)
	}
	run(ctx, "drain", 0)
	if elapsed := time.Since(start); elapsed > recoveryLimit || h.queued() != 0 || h.stored().count != uint64(len(files)) {
		t.Fatalf("drain after %s: queue %d, stored %+v", elapsed, h.queued(), h.stored())
	}
	verifyStored := func(envelope contracts.EvidenceEnvelopeV1) controller.StoredEvidence {
		t.Helper()
		row, err := repo.Evidence(ctx, receipt.DeviceID, envelope.Sequence)
		if err != nil || row.Envelope != envelope || repo.VerifyStoredEvidence(ctx, receipt.DeviceID, envelope.Sequence) != nil {
			t.Fatalf("stored sequence %d differs from the original signed envelope: %v", envelope.Sequence, err)
		}
		return row
	}
	if got := verifyStored(retained[0]); !got.ReceivedAt.Equal(first.ReceivedAt) {
		t.Fatal("exact retry changed the original acceptance")
	}
	verifyStored(retained[1])
	t.Logf("drain after controller and relay readiness: %s, limit %s, %d retained rows stored once each",
		time.Since(start).Round(time.Millisecond), recoveryLimit, len(files))

	// Sign a fresh sample in a new process, then drain it separately so
	// the exact sequence is known before the controller receives it.
	run(ctx, "sample", 0)
	var next contracts.EvidenceEnvelopeV1
	err = withEvidenceSpool(path, io.Discard, func(_ serviceConfig, _ *identityStore, _ *identity, spool *evidenceSpool) error {
		_, next, err = spool.head()
		if err == nil && (len(spool.queue) != 1 || spool.acknowledged != retained[1].Sequence) {
			return errors.New("expected one fresh record after the retained backlog was acknowledged")
		}
		return err
	})
	if err != nil || next.Sequence != high+1 {
		t.Fatalf("expected next signed sequence %d, got %d: %v", high+1, next.Sequence, err)
	}
	run(ctx, "drain", 0)
	verifyStored(next)
	if h.queued() != 0 || h.stored().count != uint64(len(files)+1) {
		t.Fatal("fresh sample was not drained exactly once")
	}
	t.Logf("next accepted sequence %d: %d gaps, one disk write and three overflows", next.Sequence, next.Sequence-receipt.LastSequence-1-uint64(len(files)))
}

func TestSpoolRecoveryProcess(t *testing.T) {
	path := os.Getenv(spoolRecoveryConfig)
	if path == "" {
		t.Skip("subprocess entry")
	}
	phase := os.Getenv(spoolRecoveryPhase)
	cfg, err := loadServiceConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	switch phase {
	case "stop", "interrupt", "sample":
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		if phase == "sample" {
			cfg.Delivery = nil
		}
		target := errEvidenceFull.Error()
		if phase == "sample" {
			target = firstSampleLogged
		}
		log := &serviceLog{path: filepath.Join(cfg.EvidenceDir, serviceLogFile)}
		err = runServicePipeline(ctx, cfg, cpuSource(new(atomic.Bool), false), func(format string, args ...any) {
			log.printf(format, args...)
			if fmt.Sprintf(format, args...) == target {
				if phase == "interrupt" {
					os.Exit(interruptedSpoolRun)
				}
				cancel()
			}
		})
	case "discard-receipt":
		err = withEvidenceSpool(path, os.Stderr, func(cfg serviceConfig, store *identityStore, id *identity, spool *evidenceSpool) error {
			sender, err := cfg.Delivery.sender(store, id)
			if err != nil {
				return err
			}
			defer sender.close()
			return drainEvidence(t.Context(), spool, sender.controllerKey, func(ctx context.Context, data []byte, e contracts.EvidenceEnvelopeV1) (contracts.AcknowledgementV1, error) {
				ack, err := sender.send(ctx, data, e)
				if err != nil {
					return ack, err
				}
				if ack.Status != "accepted" || ack.VerifyForEvidence(sender.controllerKey, e) != nil {
					return ack, errors.New("expected verified acceptance before simulating receipt loss")
				}
				// Keep the committed response from reaching the dequeue.
				return ack, io.ErrUnexpectedEOF
			}, nil, t.Logf)
		})
		if errors.Is(err, io.ErrUnexpectedEOF) {
			err = nil
		}
	case "drain":
		err = runSpoolCommand(t.Context(), path, "", spoolDrain, nil, io.Discard, os.Stderr)
	default:
		t.Fatalf("unknown recovery phase %q", phase)
	}
	if err != nil {
		t.Fatal(err)
	}
}
