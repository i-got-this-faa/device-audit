package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/i-got-this-faa/device-audit/internal/releasekeys"
	"github.com/i-got-this-faa/device-audit/networking/mesh"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/telemetry"
)

const (
	daemonSpoolDir    = "evidence" // inside the state directory
	daemonSpoolBytes  = 64 << 20
	daemonSendTimeout = 30 * time.Second
)

// loadProvisionedDelivery reads the mesh delivery files that enrollment saved
// inside stateDir. It returns nil if any file is absent or invalid.
func loadProvisionedDelivery(stateDir string) *deliveryConfig {
	meshKeyBytes, err := os.ReadFile(filepath.Join(stateDir, provisionedMeshKeyFile))
	if err != nil {
		return nil
	}
	meshKey := strings.TrimSpace(string(meshKeyBytes))
	if _, err := contracts.NetworkPublicKeyV1(meshKey); err != nil {
		return nil
	}
	regionPath := filepath.Join(stateDir, provisionedDERPRegionFile)
	ackPath := filepath.Join(stateDir, provisionedAckKeyFile)
	addrPath := filepath.Join(stateDir, "mesh-address")
	for _, p := range []string{regionPath, ackPath, addrPath} {
		if info, err := os.Stat(p); err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			return nil
		}
	}
	region, err := os.ReadFile(regionPath)
	if err != nil {
		return nil
	}
	if _, err := mesh.DecodeRegion(region); err != nil {
		return nil
	}
	if _, err := loadControllerPublicKey(ackPath); err != nil {
		return nil
	}
	return &deliveryConfig{
		MeshServerKey:        meshKey,
		DERPRegionFile:       regionPath,
		ControllerAckKeyFile: ackPath,
	}
}

// openDaemonSpool opens the queue of undelivered reports. A damaged queue, or
// one signed with a rotated key, is set aside so the device keeps reporting.
func openDaemonSpool(stateDir string, interval time.Duration, id *identity, receipt contracts.EnrollmentAcceptedV1, logf func(string, ...any)) (*evidenceSpool, error) {
	dir := filepath.Join(stateDir, daemonSpoolDir)
	// Reports older than their lifetime are worthless, so the queue holds one
	// lifetime of them.
	records := min(int(evidenceLifetime/interval)+1, maxSpoolRecords)
	open := func() (*evidenceSpool, error) {
		if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, errors.New("create the report queue")
		}
		return openEvidenceSpool(dir, daemonSpoolBytes, records, id.signing.Public().(ed25519.PublicKey), receipt)
	}
	spool, err := open()
	if err == nil {
		return spool, nil
	}
	damaged := dir + ".damaged"
	logf("report queue unusable (%v); moved it to %s", err, damaged)
	if err := os.RemoveAll(damaged); err != nil {
		return nil, errors.New("remove the earlier damaged report queue")
	}
	if err := os.Rename(dir, damaged); err != nil {
		return nil, errors.New("set the damaged report queue aside")
	}
	return open()
}

// dropRefusedHeads lets delivery continue past a report that the controller
// can never accept. Reports for other refusals, such as a revoked device or a
// clock that is ahead, stay queued.
func dropRefusedHeads(spool *evidenceSpool, next downgradeRecoveryFunc, logf func(string, ...any)) downgradeRecoveryFunc {
	return func(envelope contracts.EvidenceEnvelopeV1, ack contracts.AcknowledgementV1, sendErr error) (bool, error) {
		if recovered, err := next(envelope, ack, sendErr); recovered || err != nil {
			return recovered, err
		}
		if !rejectedAs(ack, contracts.EnvelopeRejectionExpired, contracts.EnvelopeRejectionReplay, contracts.EnvelopeRejectionInvalidPayload) {
			return false, nil
		}
		logDeliveryFailure(logf, sendErr)
		logf("dropped report %d: %v", envelope.Sequence, sendErr)
		return true, spool.discardHead(envelope.Sequence)
	}
}

// deliverDaemonReports drains the queue until ctx ends. A blocked delivery is
// tried again after each interval, because an administrator can restore the
// device's admission. It returns an error only when the queue is unusable.
func deliverDaemonReports(ctx context.Context, spool *evidenceSpool, key ed25519.PublicKey, send sendEvidence, wake <-chan struct{}, interval time.Duration, recoverHead downgradeRecoveryFunc, logf func(string, ...any)) error {
	for {
		err := drainEvidenceWithRecovery(ctx, spool, key, send, wake, logf, recoverHead)
		if ctx.Err() != nil {
			return nil
		}
		if !errors.Is(err, errDeliveryBlocked) {
			return err
		}
		logf("report delivery blocked: %v", err)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(interval):
		}
	}
}

// runDaemon collects live endpoint telemetry on interval, signs each snapshot
// with the admitted identity in stateDir, and queues it on disk. A second
// goroutine delivers the queue over the provisioned mesh, oldest first, so an
// outage delays reports instead of losing them. It runs until ctx is canceled.
func runDaemon(ctx context.Context, stateDir string, interval time.Duration, logf func(string, ...any)) error {
	if interval < 10*time.Second || interval > 24*time.Hour {
		return errors.New("--daemon-interval must be between 10s and 24h")
	}
	delivery := loadProvisionedDelivery(stateDir)
	if delivery == nil {
		return errors.New("mesh delivery files are missing from --state-dir; rerun --enroll with the installer config to fetch them from the controller")
	}
	ackKey, err := loadControllerPublicKey(delivery.ControllerAckKeyFile)
	if err != nil {
		return fmt.Errorf("load provisioned controller acknowledgement key: %w", err)
	}
	store, err := openIdentityStore(stateDir, false)
	if err != nil {
		return err
	}
	defer store.close()
	id, receipt, err := store.admitted()
	if err != nil {
		return err
	}
	logf("endpoint daemon started for %s (interval %s)", receipt.DeviceID, interval)
	if regionData, err := os.ReadFile(delivery.DERPRegionFile); err == nil {
		if region, err := mesh.DecodeRegion(regionData); err == nil && len(region.Nodes) > 0 {
			relay := region.Nodes[0]
			relayHost := relay.IPv4
			if relayHost == "" {
				relayHost = relay.HostName
			}
			logf("delivery relay %q", net.JoinHostPort(relayHost, strconv.Itoa(relay.DERPPort)))
		}
	}

	sender, err := newMeshEvidenceSender(store, id, delivery.MeshServerKey, delivery.DERPRegionFile, ackKey)
	if err != nil {
		return err
	}
	defer sender.close()
	hardware := startHardwareReporter(ctx, store, sender, nil)
	// Capabilities are held strictly in memory and start disabled on every
	// process start so a controller downgrade cannot wedge delivery across a
	// restart.
	var allowPartNumber atomic.Bool
	sender.onCapabilities = func(caps []string) {
		allowPartNumber.Store(slices.Contains(caps, contracts.CapabilityComponentPartNumber))
		hardware.observe(caps)
	}
	// The service manager names this directory when it is set up for prompts.
	if dir := os.Getenv("RUNTIME_DIRECTORY"); dir != "" {
		sender.sessionReady = func() bool { return store.requireNoDiagnosticJob() == nil }
		stop, err := startDaemonSurveyBridge(ctx, dir, sessionBridge(ctx, sender, os.Getenv("DEVICE_AUDIT_PERIPHERAL_SURVEYS") == "1"))
		if err != nil {
			logf("desktop prompts unavailable: %s", err)
		} else {
			defer stop()
		}
	}
	components := telemetry.NewComponentReader()
	spool, err := openDaemonSpool(stateDir, interval, id, receipt, logf)
	if err != nil {
		return err
	}
	defer spool.close()
	var sequenceMu sync.Mutex
	recoverHead := dropRefusedHeads(spool, newSpoolDowngradeRecovery(store, &sequenceMu, spool, ackKey, &allowPartNumber, nil, time.Now, logf), logf)
	send := func(ctx context.Context, data []byte, envelope contracts.EvidenceEnvelopeV1) (contracts.AcknowledgementV1, error) {
		if err := store.requireNoDiagnosticJob(); err != nil {
			return contracts.AcknowledgementV1{}, fmt.Errorf("%w: %w", errDeliveryRetry, err)
		}
		sendCtx, cancel := context.WithTimeout(ctx, daemonSendTimeout)
		defer cancel()
		ack, err := sender.send(sendCtx, data, envelope)
		if err == nil {
			logf("telemetry delivered: status=%s sequence=%d", ack.Status, envelope.Sequence)
		}
		return ack, err
	}
	wake := make(chan struct{}, 1)
	drained := make(chan error, 1)
	ctx, stopDelivery := context.WithCancel(ctx)
	go func() { drained <- deliverDaemonReports(ctx, spool, ackKey, send, wake, interval, recoverHead, logf) }()
	joined := false
	defer func() {
		stopDelivery()
		if !joined {
			<-drained
		}
	}()
	// Set by the service only where the root updater is installed.
	if os.Getenv("DEVICE_AUDIT_UPDATES") == "1" {
		if trusted := releasekeys.Trusted(); len(trusted) == 0 {
			logf("agent updates are off: this build trusts no release key")
		} else {
			go newAgentUpdater(stateDir, receipt, trusted, sender, logf).run(ctx)
		}
	}
	inventoryReader := telemetry.NewInventoryReader()
	var pendingInventory bool
	reportOnce := func() error {
		sampleCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		inventory, fresh, _ := inventoryReader.Current(sampleCtx)
		pendingInventory = pendingInventory || fresh
		payload, err := collectEndpointTelemetryWithComponents(sampleCtx, receipt.DeviceID, inventory, pendingInventory, components, allowPartNumber.Load())
		if err != nil {
			logf("telemetry collection failed: %v", err)
			return nil
		}
		rawPayload, err := json.Marshal(payload)
		if err != nil {
			logf("encode telemetry payload failed: %v", err)
			return nil
		}
		sequenceMu.Lock()
		defer sequenceMu.Unlock()
		envelope, err := store.signEvidence(rawPayload, time.Now())
		if err != nil {
			logf("sign evidence failed: %v", err)
			return nil
		}
		if err := queueNewest(spool, envelope, logf); err != nil {
			return fmt.Errorf("queue report: %w", err)
		}
		pendingInventory = false
		select {
		case wake <- struct{}{}:
		default:
		}
		return nil
	}

	if err := reportOnce(); err != nil {
		return err
	}
	notifyReady()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-drained:
			joined = true
			return err
		case <-ticker.C:
			if err := reportOnce(); err != nil {
				return err
			}
		}
	}
}

// queueNewest appends a report and drops the oldest ones when the queue is full.
func queueNewest(spool *evidenceSpool, envelope contracts.EvidenceEnvelopeV1, logf func(string, ...any)) error {
	for {
		err := spool.append(envelope)
		if !errors.Is(err, errEvidenceFull) {
			return err
		}
		_, oldest, err := spool.head()
		if err != nil {
			return err
		}
		logf("report queue full; dropped the oldest report %d", oldest.Sequence)
		if err := spool.discardHead(oldest.Sequence); err != nil {
			return err
		}
	}
}
