package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

const maxSpoolAckBytes = 16 << 10

type spoolOperation string

const (
	spoolShowHead    spoolOperation = "next"
	spoolAcceptHead  spoolOperation = "ack"
	spoolArchiveHead spoolOperation = "archive-expired"
	spoolSession     spoolOperation = "session"
	spoolDrain       spoolOperation = "drain"
)

var errEmptySpool = errors.New("evidence spool is empty")

func runSpoolCommand(ctx context.Context, configPath, controllerKeyPath string, operation spoolOperation, input io.Reader, output, warnings io.Writer) error {
	var key ed25519.PublicKey
	var err error
	if operation == spoolAcceptHead || operation == spoolSession {
		key, err = loadControllerPublicKey(controllerKeyPath)
		if err != nil {
			return err
		}
	}
	var ack contracts.AcknowledgementV1
	if operation == spoolAcceptHead {
		data, err := io.ReadAll(io.LimitReader(input, maxSpoolAckBytes+1))
		if err != nil || parseSpoolAck(data, &ack) != nil {
			return errors.New("read bounded signed acknowledgement")
		}
	}
	var outputAfterUnlock []byte
	err = withEvidenceSpool(configPath, warnings, func(cfg serviceConfig, store *identityStore, id *identity, spool *evidenceSpool) error {
		if operation != spoolArchiveHead {
			if err := store.requireNoDiagnosticJob(); err != nil {
				return err
			}
		}
		switch operation {
		case spoolAcceptHead:
			return spool.acknowledge(key, ack)
		case spoolArchiveHead:
			name, err := archiveExpiredDelivery(cfg, store, id, spool, time.Now())
			outputAfterUnlock = []byte(name + "\n")
			return err
		case spoolSession:
			return drainSpoolSession(spool, key, input, output)
		case spoolDrain:
			if cfg.Delivery == nil {
				return errors.New("--spool-drain requires delivery settings in the service config")
			}
			sender, err := cfg.Delivery.sender(store, id)
			if err != nil {
				return err
			}
			defer sender.close()
			logf := func(format string, args ...any) { fmt.Fprintf(warnings, format+"\n", args...) }
			recoverDowngrade := newSpoolDowngradeRecovery(store, nil, spool, sender.controllerKey, nil, nil, time.Now, logf)
			return drainEvidenceWithRecovery(ctx, spool, sender.controllerKey, sender.send, nil, logf, recoverDowngrade)
		case spoolShowHead:
			data, envelope, err := spool.head()
			if err == nil {
				_, err = spool.markStartupAttempt(envelope)
			}
			outputAfterUnlock = data
			return err
		default:
			return errors.New("unknown spool operation")
		}
	})
	if errors.Is(err, io.EOF) {
		return errEmptySpool
	}
	if err != nil || len(outputAfterUnlock) == 0 {
		return err
	}
	_, err = output.Write(outputAfterUnlock)
	return err
}

func withEvidenceSpool(configPath string, warnings io.Writer, run func(serviceConfig, *identityStore, *identity, *evidenceSpool) error) error {
	cfg, err := loadServiceConfig(configPath)
	if err != nil {
		return err
	}
	store, err := openIdentityStore(cfg.StateDir, false)
	if err != nil {
		return err
	}
	i, receipt, err := store.admitted()
	if err != nil {
		store.close()
		return err
	}
	spool, err := openEvidenceSpool(cfg.EvidenceDir, cfg.MaxEvidenceBytes, cfg.MaxEvidenceRecords, i.signing.Public().(ed25519.PublicKey), receipt)
	if err != nil {
		store.close()
		return err
	}
	err = run(cfg, store, i, spool)
	recoveredTail := spool.recoveredTail
	spool.close()
	store.close()
	if recoveredTail {
		fmt.Fprintf(warnings, "preserved torn legacy evidence in %s\n", spoolLegacyTail)
	}
	return err
}

// Each line written to output is the exact queue head. The peer returns a
// newline-terminated signed acknowledgement. EOF leaves the current head queued.
func drainSpoolSession(spool *evidenceSpool, key ed25519.PublicKey, input io.Reader, output io.Writer) error {
	reader := bufio.NewReaderSize(input, maxSpoolAckBytes+1)
	for {
		data, envelope, err := spool.head()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if _, err := spool.markStartupAttempt(envelope); err != nil {
			return err
		}
		if _, err := output.Write(data); err != nil {
			return err
		}
		line, err := reader.ReadSlice('\n')
		if errors.Is(err, io.EOF) && len(line) == 0 {
			return nil
		}
		var ack contracts.AcknowledgementV1
		if err != nil || parseSpoolAck(line, &ack) != nil {
			return errors.New("read bounded newline-terminated acknowledgement")
		}
		if err := spool.acknowledge(key, ack); err != nil {
			return err
		}
	}
}

func parseSpoolAck(data []byte, ack *contracts.AcknowledgementV1) error {
	if len(data) > maxSpoolAckBytes || json.Unmarshal(data, ack) != nil {
		return errors.New("invalid signed acknowledgement")
	}
	return nil
}

// Expired diagnostic jobs remain signed and keep their evidence references in
// the protected identity directory. Only the oldest delivery can be archived.
func archiveExpiredDelivery(cfg serviceConfig, store *identityStore, id *identity, spool *evidenceSpool, now time.Time) (string, error) {
	if err := store.requireNoDiagnosticJob(); err == nil {
		return spool.archiveExpired(now)
	}
	if cfg.Delivery == nil || cfg.Delivery.DiagnosticControllerKeyFile == "" {
		return "", errors.New("configure the diagnostic controller key to archive a diagnostic job")
	}
	key, err := loadControllerPublicKey(cfg.Delivery.DiagnosticControllerKeyFile)
	if err != nil {
		return "", err
	}
	job, err := store.loadDiagnosticJob(key, id.signing.Public().(ed25519.PublicKey), spool.receipt)
	if err != nil {
		return "", err
	}
	if job == nil {
		return "", errors.New("inspect diagnostic outbox")
	}
	_, envelope, err := spool.head()
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	if err == nil && envelope.Sequence < job.ResultSequence {
		return spool.archiveExpired(now)
	}
	if !job.expired(now) {
		return "", errors.New("only an expired diagnostic outbox head may be archived")
	}
	name := fmt.Sprintf("diagnostic-expired-%016d.json", job.ResultSequence)
	return name, commitSpoolRename(store.root, activeDiagnosticJob, name)
}
