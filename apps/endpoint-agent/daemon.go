package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/i-got-this-faa/device-audit/networking/mesh"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/telemetry"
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

// runDaemon collects live endpoint telemetry on interval, signs each snapshot
// with the admitted identity in stateDir, and delivers it over the provisioned
// mesh until ctx is canceled.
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
	receipt, err := store.status()
	store.close()
	if err != nil {
		return err
	}
	logf("endpoint daemon started for %s (interval %s)", receipt.DeviceID, interval)

	var meshTransport sync.Mutex
	if os.Getenv("DEVICE_AUDIT_SURVEY_GROUP") != "" {
		stop, err := startDaemonSurveyBridge(ctx, func(query context.Context, in surveyBridgeRequest) surveyBridgeReply {
			if !meshTransport.TryLock() {
				return surveyBridgeReply{Status: "retry"}
			}
			defer meshTransport.Unlock()
			if query.Err() != nil {
				return surveyBridgeReply{Status: "retry"}
			}
			st, err := openIdentityStore(stateDir, false)
			if err != nil {
				return surveyBridgeReply{Status: "retry"}
			}
			defer st.close()
			if err := st.requireNoDiagnosticJob(); err != nil {
				return surveyBridgeReply{Status: "retry"}
			}
			id, _, err := st.admitted()
			if err != nil {
				return surveyBridgeReply{Status: "retry"}
			}
			sender, err := newMeshEvidenceSender(st, id, delivery.MeshServerKey, delivery.DERPRegionFile, ackKey)
			if err != nil {
				return surveyBridgeReply{Status: "retry"}
			}
			defer sender.close()
			return sender.peripheralSurvey(query, in)
		})
		if err != nil {
			logf("peripheral survey prompt unavailable: %s", err)
		} else {
			defer stop()
		}
	}
	components := telemetry.NewComponentReader()
	reportOnce := func() {
		sampleCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		allowPartNumber := false
		if capStore, err := openIdentityStore(stateDir, false); err == nil {
			allowPartNumber = capStore.hasControllerCapability(contracts.CapabilityComponentPartNumber)
			capStore.close()
		}
		payload, err := collectEndpointTelemetryWithComponents(sampleCtx, receipt.DeviceID, components, allowPartNumber)
		if err != nil {
			logf("telemetry collection failed: %v", err)
			return
		}
		rawPayload, err := json.Marshal(payload)
		if err != nil {
			logf("encode telemetry payload failed: %v", err)
			return
		}
		s, err := openIdentityStore(stateDir, false)
		if err != nil {
			logf("open identity store failed: %v", err)
			return
		}
		envelope, err := s.signEvidence(rawPayload, time.Now())
		s.close()
		if err != nil {
			logf("sign evidence failed: %v", err)
			return
		}
		encoded, err := json.Marshal(envelope)
		if err != nil {
			logf("encode signed evidence failed: %v", err)
			return
		}
		meshTransport.Lock()
		ack, caps, err := sendMeshEvidenceWithCaps(sampleCtx, stateDir, delivery.MeshServerKey, ackKey, delivery.DERPRegionFile, bytes.NewReader(encoded))
		meshTransport.Unlock()
		if err != nil {
			logf("mesh delivery failed: %v", err)
			return
		}
		pendingInventory = nil
		if capStore, err := openIdentityStore(stateDir, false); err == nil {
			_ = capStore.saveControllerCapabilities(caps)
			capStore.close()
		}
		logf("telemetry delivered: status=%s sequence=%d", ack.Status, ack.LastSequence)
	}

	reportOnce()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			reportOnce()
		}
	}
}
