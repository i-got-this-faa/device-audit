package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/health"
	"github.com/i-got-this-faa/device-audit/packages/telemetry"
	"github.com/i-got-this-faa/device-audit/packages/workflows"
)

// TEL02 #26: the Windows service host for the real collector pipeline.
//
// The service loads the admitted identity, runs the TEL08 sampling schedule,
// signs each snapshot with the CT04 sequence and queues it for delivery.

const (
	serviceConfigSchema = "device-audit.endpoint-service.v1"
	// serviceName is the installed service and the per-service SID name.
	serviceName        = "DeviceAuditEndpoint"
	serviceLogFile     = "service.log"
	maxServiceConfig   = 16 << 10
	maxServiceLogBytes = 1 << 20
	minEvidenceCap     = 1 << 20
	maxEvidenceCap     = 1 << 30
	firstSampleLogged  = "first endpoint telemetry snapshot signed and queued"
)

// serviceEnrollment is the one-time first-start enrollment. It names either a
// bootstrap file, holding a one-use bootstrap-token.v1 for Origin, or a config
// file, holding an installer's enrollment-config.v1 with its own origins and
// CA. Either credential file is deleted once admission is confirmed.
type serviceEnrollment struct {
	Origin        string  `json:"origin,omitempty"`
	CAFile        *string `json:"ca_file"`
	BootstrapFile string  `json:"bootstrap_file,omitempty"`
	NameSuffix    string  `json:"name_suffix,omitempty"`
	ConfigFile    string  `json:"config_file,omitempty"`
}

// credentialFile is the secret file the service deletes after admission.
func (e serviceEnrollment) credentialFile() string {
	if e.ConfigFile != "" {
		return e.ConfigFile
	}
	return e.BootstrapFile
}

// serviceConfig is device-audit.endpoint-service.v1. Every path is absolute.
type serviceConfig struct {
	upgradeToken       string
	upgradePending     bool
	startUpdates       func(context.Context, string, contracts.EnrollmentAcceptedV1, *meshEvidenceSender, func(string, ...any))
	SchemaVersion      string             `json:"schema_version"`
	StateDir           string             `json:"state_dir"`
	EvidenceDir        string             `json:"evidence_dir"`
	MaxEvidenceBytes   int64              `json:"max_evidence_bytes"`
	MaxEvidenceRecords int                `json:"max_evidence_records,omitempty"`
	SamplingConfig     *string            `json:"sampling_config"`
	Enrollment         *serviceEnrollment `json:"enrollment"`
	Delivery           *deliveryConfig    `json:"delivery,omitempty"`
	Inference          *inferenceConfig   `json:"inference,omitempty"`
	PeripheralSurveys  bool               `json:"peripheral_surveys,omitempty"`
	RotateIdentity     *rotateRequest     `json:"rotate_identity,omitempty"`
}

// loadServiceConfig strictly decodes one bounded configuration file.
func loadServiceConfig(path string) (serviceConfig, error) {
	var cfg serviceConfig
	if err := checkEndpointState(path, false); err != nil {
		return cfg, err
	}
	f, err := os.Open(path)
	if err != nil {
		return cfg, errors.New("open service config")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxServiceConfig+1))
	if err != nil || len(data) > maxServiceConfig {
		return cfg, errors.New("service config is unreadable or too large")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&cfg); err != nil {
		return cfg, fmt.Errorf("service config: %w", err)
	}
	if err := decoder.Decode(new(json.RawMessage)); !errors.Is(err, io.EOF) {
		return cfg, errors.New("service config has trailing data")
	}
	return cfg, cfg.validate()
}

func (c serviceConfig) validate() error {
	if c.SchemaVersion != serviceConfigSchema {
		return fmt.Errorf("service config schema must be %s", serviceConfigSchema)
	}
	paths := []string{c.StateDir, c.EvidenceDir}
	if c.SamplingConfig != nil {
		paths = append(paths, *c.SamplingConfig)
	}
	if e := c.Enrollment; e != nil {
		if e.NameSuffix != "" && (e.ConfigFile == "" || !contracts.ValidDeviceNameSuffixV1(e.NameSuffix)) {
			return errors.New("name_suffix requires an installer config_file and 1–31 lowercase letters, digits or inner hyphens")
		}
		if (e.ConfigFile == "") == (e.BootstrapFile == "") || (e.ConfigFile != "" && (e.Origin != "" || e.CAFile != nil)) {
			return errors.New("enrollment needs origin and bootstrap_file, or config_file alone")
		}
		paths = append(paths, e.credentialFile())
		if e.CAFile != nil {
			paths = append(paths, *e.CAFile)
		}
	}
	if r := c.RotateIdentity; r != nil {
		if err := r.validate(); err != nil {
			return err
		}
		if c.Delivery == nil {
			return errors.New("rotate_identity requires delivery settings")
		}
	}
	if d := c.Delivery; d != nil {
		if _, err := contracts.NetworkPublicKeyV1(d.MeshServerKey); err != nil {
			return errors.New("delivery requires a valid mesh_server_key")
		}
		paths = append(paths, d.DERPRegionFile, d.ControllerAckKeyFile)
		if d.DiagnosticControllerKeyFile != "" {
			if within(c.EvidenceDir, d.DiagnosticControllerKeyFile) {
				return errors.New("diagnostic controller key must be outside the writable evidence directory")
			}
			paths = append(paths, d.DiagnosticControllerKeyFile)
		}
	}
	if c.Inference != nil {
		for _, p := range c.Inference.paths() {
			if within(c.EvidenceDir, p) {
				return errors.New("inference configuration must be outside the writable evidence directory")
			}
			paths = append(paths, p)
		}
	}
	for _, p := range paths {
		if !filepath.IsAbs(p) {
			return errors.New("service config paths must be absolute")
		}
	}
	// The service deletes the bootstrap file and writes evidence; no other
	// path may name identity storage or anything inside it.
	for _, p := range paths[1:] {
		if within(c.StateDir, p) {
			return errors.New("service config paths must be outside state_dir")
		}
	}
	if c.MaxEvidenceRecords < 0 || c.MaxEvidenceRecords > maxSpoolRecords {
		return fmt.Errorf("max_evidence_records must be between 1 and %d, or omitted for the default", maxSpoolRecords)
	}
	if c.MaxEvidenceBytes < minEvidenceCap || c.MaxEvidenceBytes > maxEvidenceCap {
		return fmt.Errorf("max_evidence_bytes must be from %d to %d", minEvidenceCap, maxEvidenceCap)
	}
	return nil
}

// preflightServiceConfig checks the local configuration before enrollment.
// Network reachability and the service token are checked on first start.
func preflightServiceConfig(path string) error {
	cfg, err := loadServiceConfig(path)
	if err != nil {
		return err
	}
	if cfg.SamplingConfig != nil {
		if _, err := loadSamplingConfig(*cfg.SamplingConfig); err != nil {
			return fmt.Errorf("invalid sampling config: %w", err)
		}
	}
	if e := cfg.Enrollment; e != nil && e.ConfigFile != "" {
		if err := preflightInstallerConfig(e.ConfigFile); err != nil {
			return err
		}
	} else if e != nil {
		var ca string
		if e.CAFile != nil {
			ca = *e.CAFile
		}
		client, _, err := enrollmentClient(e.Origin, ca)
		if err != nil {
			return err
		}
		client.CloseIdleConnections()
	}
	if cfg.Inference != nil {
		manifest, artifact, _, err := loadInferenceBundle(*cfg.Inference)
		if err != nil {
			return fmt.Errorf("validate bundled model: %w", err)
		}
		if err := health.ValidateLogisticArtifact(manifest, artifact); err != nil {
			return fmt.Errorf("validate bundled model: %w", err)
		}
		for _, fv := range slices.Sorted(maps.Keys(cfg.Inference.ExtraModels)) {
			extra := cfg.Inference.ExtraModels[fv]
			extraManifest, extraArtifact, _, err := loadInferenceBundle(extra)
			if err != nil {
				return fmt.Errorf("validate extra model %s: %w", fv, err)
			}
			if extraManifest.FeatureVersion != fv {
				return fmt.Errorf("validate extra model %s: manifest targets %s", fv, extraManifest.FeatureVersion)
			}
			if err := health.ValidateLogisticArtifact(extraManifest, extraArtifact); err != nil {
				return fmt.Errorf("validate extra model %s: %w", fv, err)
			}
		}
	}
	return nil
}

// preflightInstallerConfig checks an installer config that is still waiting to
// be used. The service deletes it once the identity is admitted, so a missing
// file passes, as a consumed bootstrap file does.
func preflightInstallerConfig(path string) error {
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	installer, err := readEnrollmentConfig(path)
	if err != nil {
		return err
	}
	// The authenticated controller clock decides expiry. A fast endpoint
	// clock must not cause deletion of a still-valid credential.
	var ca []byte
	if installer.CAPEM != nil {
		ca = []byte(*installer.CAPEM)
	}
	for _, origin := range installer.Origins {
		client, _, err := enrollmentClientPEM(origin, ca)
		if err != nil {
			return err
		}
		client.CloseIdleConnections()
	}
	return nil
}

// within reports whether p is dir or inside it. filepath.Rel compares Windows
// paths case-insensitively.
func within(dir, p string) bool {
	rel, err := filepath.Rel(dir, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// runServicePipeline runs until ctx ends or the pipeline fails. A clean stop
// returns nil after the sampling report is written.
func runServicePipeline(ctx context.Context, cfg serviceConfig, newScheduler func(telemetry.SamplingConfig) telemetry.Scheduler, logf func(string, ...any)) error {
	return runServicePipelineWithInference(ctx, cfg, newScheduler, logf, executeInferenceWorker)
}

func runServicePipelineWithInference(ctx context.Context, cfg serviceConfig, newScheduler func(telemetry.SamplingConfig) telemetry.Scheduler, logf func(string, ...any), runInference inferenceRunner) error {
	return runServicePipelineWithOptions(ctx, cfg, newScheduler, telemetry.NewErrorCollector(), logf, runInference)
}

func runServicePipelineWithOptions(ctx context.Context, cfg serviceConfig, newScheduler func(telemetry.SamplingConfig) telemetry.Scheduler, errorCollector telemetry.ErrorCollector, logf func(string, ...any), runInference inferenceRunner) error {
	return runServicePipelineWithCollectors(ctx, cfg, newScheduler, telemetry.NewConditionReader(), telemetry.NewInventoryReader(), errorCollector, logf, runInference)
}

func runServicePipelineWithCollectors(ctx context.Context, cfg serviceConfig, newScheduler func(telemetry.SamplingConfig) telemetry.Scheduler, condition *telemetry.ConditionReader, inventory *telemetry.InventoryReader, errorCollector telemetry.ErrorCollector, logf func(string, ...any), runInference inferenceRunner) error {
	return runServicePipelineWithComponents(ctx, cfg, newScheduler, condition, inventory, telemetry.NewComponentReader(), errorCollector, logf, runInference)
}

func runServicePipelineWithComponents(ctx context.Context, cfg serviceConfig, newScheduler func(telemetry.SamplingConfig) telemetry.Scheduler, condition *telemetry.ConditionReader, inventory *telemetry.InventoryReader, components *telemetry.ComponentReader, errorCollector telemetry.ErrorCollector, logf func(string, ...any), runInference inferenceRunner) error {
	if err := refuseEndedAdmission(cfg.EvidenceDir); err != nil {
		return err
	}
	store, err := openIdentityStore(cfg.StateDir, cfg.Enrollment != nil && cfg.upgradeToken == "")
	if err != nil {
		return err
	}
	defer store.close()
	var receipt contracts.EnrollmentAcceptedV1
	var startupCaps []string
	var enrolledNow bool
	if cfg.upgradeToken != "" {
		receipt, err = store.status()
	} else {
		receipt, startupCaps, enrolledNow, err = admitServiceWithCapabilities(ctx, store, cfg, logf)
	}
	if err != nil {
		return err
	}
	if !enrolledNow && cfg.upgradeToken == "" && cfg.Enrollment != nil && cfg.Enrollment.Origin != "" {
		caFile := ""
		if cfg.Enrollment.CAFile != nil {
			caFile = *cfg.Enrollment.CAFile
		}
		// Re-learn controller capabilities from live TLS-verified discovery at
		// startup before signing anything new, rather than trusting any
		// persisted capability state across restarts.
		startupCaps = probeStartupCapabilities(ctx, cfg.Enrollment.Origin, caFile, receipt.DeploymentID, logf)
	}
	logf("identity admitted: signing key %s, last receipt sequence %d", receipt.SigningKeyID, receipt.LastSequence)
	if cfg.Delivery == nil {
		if auto := loadProvisionedDelivery(cfg.StateDir); auto != nil {
			cfg.Delivery = auto
			logf("mesh delivery configured from enrollment")
		}
	}
	samplingPath := ""
	if cfg.SamplingConfig != nil {
		samplingPath = *cfg.SamplingConfig
	}
	sampling, err := loadSamplingConfig(samplingPath)
	if err != nil {
		return fmt.Errorf("invalid sampling config: %w", err)
	}
	if cfg.RotateIdentity != nil && cfg.upgradeToken == "" {
		if receipt, err = applyConfiguredRotation(ctx, cfg, store, logf); err != nil {
			return err
		}
	}
	i, err := store.load(false)
	if err != nil {
		return err
	}
	sink, err := openEvidenceSpool(cfg.EvidenceDir, cfg.MaxEvidenceBytes, cfg.MaxEvidenceRecords, i.signing.Public().(ed25519.PublicKey), receipt)
	if err != nil {
		return err
	}
	defer sink.close()
	if sink.recoveredTail {
		logf("preserved torn legacy evidence in %s", spoolLegacyTail)
	}
	if cfg.upgradeToken != "" {
		if err := checkUpgradeState(ctx, cfg, store, receipt, sink, runInference); err != nil {
			return fmt.Errorf("upgrade trial rejected: %w", err)
		}
	}
	var sequenceMu sync.Mutex
	var diagnostics *diagnosticDelivery
	if cfg.Delivery != nil && cfg.Delivery.DiagnosticControllerKeyFile != "" {
		key, err := loadControllerPublicKey(cfg.Delivery.DiagnosticControllerKeyFile)
		if err != nil {
			return fmt.Errorf("configure diagnostic assignment authority: %w", err)
		}
		boot, err := diagnosticBootID()
		if err != nil {
			return err
		}
		diagnostics = &diagnosticDelivery{
			store: store, identity: i, receipt: receipt, authority: key, bootID: boot,
			runner: workflows.NewProbeRunner(executeProbeWorker), sequenceMu: &sequenceMu,
		}
	} else if cfg.Delivery != nil {
		if err := store.requireNoDiagnosticJob(); err != nil {
			return err
		}
	}
	var emitComponents, emitStartup atomic.Bool
	var startup atomic.Pointer[contracts.StartupV1]
	emitStartup.Store(slices.Contains(startupCaps, contracts.CapabilityStartupV1))
	// Capabilities are never trusted from disk across restarts; they start from
	// live TLS-verified discovery/enrollment in this process (or false until
	// learned from a signature-verified mesh acknowledgement).
	emitComponents.Store(slices.Contains(startupCaps, contracts.CapabilityComponentPartNumber))
	var wake chan struct{}
	var deliveryDone chan error
	ctx, stopDelivery := context.WithCancel(ctx)
	defer stopDelivery()
	if cfg.Delivery != nil {
		sender, err := cfg.Delivery.sender(store, i)
		if err != nil {
			return fmt.Errorf("configure spool delivery: %w", err)
		}
		// Setup can read the public relay address here even when the
		// provisioned delivery files are private to the service. The client
		// dials IPv4 when the region sets it, so log that address.
		relay := sender.config.DERP.Region.Nodes[0]
		relayHost := relay.IPv4
		if relayHost == "" {
			relayHost = relay.HostName
		}
		logf("delivery relay %q", net.JoinHostPort(relayHost, strconv.Itoa(relay.DERPPort)))
		if cfg.startUpdates != nil {
			cfg.startUpdates(ctx, cfg.StateDir, receipt, sender, logf)
		}
		// An older agent refuses a spool with a field that it does not know. A
		// trial can still be rolled back to one, so it leaves startup data out.
		// Registration can lose the trial token before the journal is removed.
		if cfg.upgradeToken == "" && !cfg.upgradePending {
			go func() {
				timer := time.NewTimer(0)
				defer timer.Stop()
				for {
					select {
					case <-ctx.Done():
						return
					case <-timer.C:
						if emitStartup.Load() {
							retainStartup(&startup, telemetry.LatestStartup(ctx))
						}
						timer.Reset(5 * time.Minute)
					}
				}
			}()
		}
		hardware := startHardwareReporter(ctx, store, sender, startupCaps)
		sender.onCapabilities = func(caps []string) {
			hardware.observe(caps)
			emitStartup.Store(slices.Contains(caps, contracts.CapabilityStartupV1))
			supported := slices.Contains(caps, contracts.CapabilityComponentPartNumber)
			if prev := emitComponents.Swap(supported); prev != supported {
				logf("controller component_part_number capability=%v", supported)
			}
		}
		recoverDowngrade := archiveExpiredHeads(sink, newSpoolDowngradeRecovery(store, &sequenceMu, sink, sender.controllerKey, &emitComponents, &emitStartup, time.Now, logf), logf)
		if cfg.upgradeToken == "" {
			stopSurvey, err := startPeripheralSurveyBridge(ctx, sender, cfg.PeripheralSurveys)
			if err != nil {
				logf("desktop prompts unavailable: %s", err)
			} else {
				defer stopSurvey()
			}
		}
		wake = make(chan struct{}, 1)
		deliveryDone = make(chan error, 1)
		go func() {
			var err error
			if diagnostics != nil {
				diagnostics.transport = sender
				diagnostics.recoverDowngrade = recoverDowngrade
				err = diagnostics.run(ctx, sink, sender.controllerKey, sender.send, wake, logf)
			} else {
				err = drainEvidenceWithRecovery(ctx, sink, sender.controllerKey, sender.send, wake, logf, recoverDowngrade)
			}
			sender.close()
			err = finishDelivery(cfg.EvidenceDir, err, logf)
			if err != nil {
				stopDelivery()
			}
			deliveryDone <- err
		}()
	}
	if cfg.upgradeToken != "" {
		logf("endpoint upgrade ready %s", cfg.upgradeToken)
	}
	inference := startServiceInference(ctx, cfg.Inference, store, receipt.DeploymentID, runInference, logf)
	defer inference.close()
	unsigned, overflow := 0, 0
	firstSample := true
	// Condition counters change slowly: read them at most once per
	// telemetry.ConditionInterval and sign the last block with each sample.
	conditionFailed := false
	componentsFailed := false
	errorPoller := newServiceErrorPoller(store, errorCollector)
	report, err := newScheduler(sampling).Run(ctx, func(sample telemetry.SensorSample) error {
		block, conditionErr := condition.Current(ctx)
		if conditionErr != nil && !conditionFailed {
			conditionFailed = true
			reason, detail := telemetry.ClassifySensorError(conditionErr)
			logf("condition block not read (%s, %s); samples are signed without it", reason, detail)
		}
		hardware, fresh, _ := inventory.Current(ctx)
		allowComponents := emitComponents.Load()
		var collectedComponents []contracts.ComponentV2
		if allowComponents && components != nil {
			var compErr error
			collectedComponents, compErr = components.Current(ctx)
			if compErr != nil && !componentsFailed {
				componentsFailed = true
				logf("hardware components not read (%s); samples keep the last components read, if any", compErr)
			}
		}
		hardware = inventoryForSample(hardware, fresh, collectedComponents)
		errorSummaries, commitErrors := errorPoller.poll(ctx, logf)
		payload, err := telemetry.EndpointTelemetryV2(sample, receipt.DeviceID, block, errorSummaries, hardware, telemetry.WithComponents(collectedComponents, allowComponents))
		if err != nil {
			// A snapshot with no known metric is not valid telemetry v2. It is
			// counted rather than padded; sampling continues.
			if unsigned++; unsigned == 1 {
				logf("snapshot without any known metric was not signed")
			}
			return nil
		}
		if boot := startup.Load(); emitStartup.Load() && boot != nil && boot.Validate(payload.CollectedAt) == nil {
			payload.Startup = boot
		}
		data, err := json.Marshal(payload)
		if err != nil {
			return errors.New("encode sampled telemetry")
		}
		sequenceMu.Lock()
		envelope, err := store.signEvidence(data, time.Now())
		if err != nil {
			sequenceMu.Unlock()
			return fmt.Errorf("sign evidence: %w", err)
		}
		err = sink.append(envelope)
		sequenceMu.Unlock()
		if errors.Is(err, errEvidenceFull) {
			if overflow++; overflow == 1 {
				logf("%s", errEvidenceFull)
			}
			return nil
		} else if err != nil {
			return err
		}
		// Clear only the observation that reached the durable spool. A concurrent
		// refresh or a failed append leaves the latest reading for the next sample.
		if payload.Startup != nil {
			startup.CompareAndSwap(payload.Startup, nil)
		}
		if commitErrors != nil {
			if commitErr := commitErrors(); commitErr != nil {
				logf("error position state not saved; unread error records will retry")
			}
		}
		if firstSample {
			logf("%s", cfg.firstSampleMessage(envelope.Sequence))
			firstSample = false
		}
		inference.observe(payload, envelope.PayloadSHA256, time.Now())
		select {
		case wake <- struct{}{}:
		default:
		}
		return nil
	})
	if deliveryDone != nil {
		// Join the worker before closing the spool or reading the final mark.
		stopDelivery()
		err = errors.Join(err, <-deliveryDone)
	}
	if err != nil {
		if overflow > 0 {
			logf("%d snapshots rejected by spool before sampling failed", overflow)
		}
		return err
	}
	logf("%s; %d snapshots, %d not signed, %d rejected by spool, last spool sequence %d", budgetSummary(report), report.Emits, unsigned, overflow, sink.lastSequence())
	name := "sampling-report-" + report.EndedAt.Format("20060102T150405.000000000Z") + ".json"
	return writeSamplingReport(filepath.Join(cfg.EvidenceDir, name), report)
}

// Setup waits for spool.acknowledged to reach this sequence. Use the
// effective delivery settings, including those provisioned by enrollment.
func (c serviceConfig) firstSampleMessage(sequence uint64) string {
	if c.Delivery != nil {
		return fmt.Sprintf("first endpoint telemetry snapshot queued for controller delivery sequence %d", sequence)
	}
	return firstSampleLogged
}

// admitService returns the stored admission, enrolling first when none exists
// and a bootstrap file was provisioned. The one-use bootstrap file is deleted
// once admission is confirmed, or at once when it is invalid or expired; after
// a failed enrollment it stays in its protected directory for the retry.
func admitService(ctx context.Context, store *identityStore, cfg serviceConfig, logf func(string, ...any)) (contracts.EnrollmentAcceptedV1, error) {
	receipt, _, _, err := admitServiceWithCapabilities(ctx, store, cfg, logf)
	return receipt, err
}

func admitServiceWithCapabilities(ctx context.Context, store *identityStore, cfg serviceConfig, logf func(string, ...any)) (contracts.EnrollmentAcceptedV1, []string, bool, error) {
	_, statErr := store.root.Lstat(receiptFile)
	if statErr == nil {
		// A kept installer config means admission succeeded but mesh delivery
		// did not; retry the fetch before removing it.
		if cfg.Enrollment != nil && cfg.Enrollment.ConfigFile != "" && cfg.Delivery == nil && !store.hasMeshDelivery() {
			if _, err := os.Stat(cfg.Enrollment.ConfigFile); err == nil {
				receipt, caps, err := admitWithInstaller(ctx, store, cfg, logf)
				return receipt, caps, false, err
			}
		}
		receipt, err := store.status()
		if err == nil && cfg.Enrollment != nil {
			removeBootstrap(cfg.Enrollment.credentialFile(), cfg.StateDir, logf, "identity is already admitted")
		}
		return receipt, nil, false, err
	}
	if !errors.Is(statErr, os.ErrNotExist) {
		return contracts.EnrollmentAcceptedV1{}, nil, false, errors.New("inspect admission receipt")
	}
	if cfg.Enrollment == nil {
		return contracts.EnrollmentAcceptedV1{}, nil, false, errors.New("no admitted identity and no enrollment configured")
	}
	if cfg.Enrollment.ConfigFile != "" {
		receipt, caps, err := admitWithInstaller(ctx, store, cfg, logf)
		return receipt, caps, err == nil, err
	}
	// Validate the local TLS configuration first, so a configuration mistake
	// does not consume the one-use credential.
	caFile := ""
	if cfg.Enrollment.CAFile != nil {
		caFile = *cfg.Enrollment.CAFile
	}
	client, origin, err := enrollmentClient(cfg.Enrollment.Origin, caFile)
	if err != nil {
		return contracts.EnrollmentAcceptedV1{}, nil, false, err
	}
	defer client.CloseIdleConnections()
	f, err := os.Open(cfg.Enrollment.BootstrapFile)
	if err != nil {
		return contracts.EnrollmentAcceptedV1{}, nil, false, errors.New("no admitted identity and no readable bootstrap file")
	}
	token, err := readBootstrap(f)
	f.Close()
	if err != nil {
		// Invalid or expired: it can never be redeemed.
		removeBootstrap(cfg.Enrollment.BootstrapFile, cfg.StateDir, logf, "bootstrap unusable")
		return contracts.EnrollmentAcceptedV1{}, nil, false, err
	}
	logf("enrolling with the provisioned bootstrap credential")
	receipt, caps, err := enrollWithCapabilities(ctx, store, client, origin, token)
	if err != nil {
		// A failure before redemption, such as an unreachable controller, must
		// stay retryable after an SCM restart. A consumed token is rejected by
		// the controller, and the token expires on its own.
		logf("bootstrap file kept for retry after a failed enrollment")
		return receipt, nil, false, err
	}
	removeBootstrap(cfg.Enrollment.BootstrapFile, cfg.StateDir, logf, "identity admitted")
	return receipt, caps, true, nil
}

// admitWithInstaller enrolls from an installer config. The config holds a
// multi-use installer key, so it is deleted once admission is confirmed or
// once it can never succeed; after a failure it stays for the SCM retry.
func admitWithInstaller(ctx context.Context, store *identityStore, cfg serviceConfig, logf func(string, ...any)) (contracts.EnrollmentAcceptedV1, []string, error) {
	path := cfg.Enrollment.ConfigFile
	installer, err := readEnrollmentConfig(path)
	if err != nil {
		removeBootstrap(path, cfg.StateDir, logf, "installer config unusable")
		return contracts.EnrollmentAcceptedV1{}, nil, err
	}
	logf("enrolling with the provisioned installer config")
	receipt, caps, err := installerEnrollWithCapabilities(ctx, store, installer, cfg.Enrollment.NameSuffix, logf)
	if errors.Is(err, errInstallerDeployment) {
		removeBootstrap(path, cfg.StateDir, logf, "installer belongs to another deployment")
		return receipt, nil, err
	}
	var pending *meshDeliveryPending
	if errors.As(err, &pending) && cfg.Delivery != nil {
		// Delivery is configured explicitly, so enrollment's files are not needed.
		logf("%s; using the configured delivery", err)
		err = nil
	}
	if err != nil {
		// The mesh delivery read checks the installer key too, so its refusal
		// is as final as one from the token exchange.
		var rejection *enrollmentRejection
		if errors.As(err, &rejection) && (rejection.installerExchange || pending != nil) && rejection.status == http.StatusForbidden &&
			(rejection.reason == contracts.EnrollmentRejectionInstallerExpired || rejection.reason == contracts.EnrollmentRejectionInstallerRevoked) {
			removeBootstrap(path, cfg.StateDir, logf, "controller confirmed unusable installer")
			if pending != nil {
				err = fmt.Errorf("identity admitted, but mesh delivery cannot be fetched: %w. This device keeps reports in a local queue. To restore delivery, issue a new installer in Onboarding for the same deployment and rerun DeviceAuditSetup.exe /CONFIG=\"path-to-config.json\"", rejection)
			}
		} else if pending != nil {
			logf("installer config kept until mesh delivery is provisioned")
		} else {
			logf("installer config kept for retry after a failed enrollment")
		}
		return receipt, nil, err
	}
	removeBootstrap(path, cfg.StateDir, logf, "identity admitted")
	return receipt, caps, nil
}

// removeBootstrap deletes a bootstrap or installer config file unless its directory is identity
// storage under another name, such as a junction to state_dir. Identity
// storage has no subdirectories, so comparing the parent directory by file
// identity covers every alias.
func removeBootstrap(path, stateDir string, logf func(string, ...any), why string) {
	parent, perr := os.Stat(filepath.Dir(path))
	state, serr := os.Stat(stateDir)
	if perr != nil || serr != nil || os.SameFile(parent, state) {
		logf("enrollment credential file not removed (%s): its directory is identity storage or unreadable", why)
		return
	}
	err := os.Remove(path)
	switch {
	case err == nil:
		logf("enrollment credential file removed (%s)", why)
	case !errors.Is(err, os.ErrNotExist):
		logf("enrollment credential file could not be removed (%s); remove it manually", why)
	}
}

// serviceLog keeps the active log and one previous log.
// Messages are fixed text and public identifiers, never keys or tokens.
type serviceLog struct {
	path string
	mu   sync.Mutex
}

func (l *serviceLog) printf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	line := fmt.Sprintf("%s %s\n", time.Now().UTC().Format(time.RFC3339), fmt.Sprintf(format, args...))
	if len(line) > maxServiceLogBytes {
		return
	}
	f, err := os.OpenFile(l.path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return
	}
	if info.Size() > maxServiceLogBytes-int64(len(line)) {
		if f.Close() != nil || os.Rename(l.path, l.path+".previous") != nil {
			return
		}
		f, err = os.OpenFile(l.path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
		if err != nil {
			return
		}
	}
	defer f.Close()
	f.WriteString(line)
}

func retainStartup(pending *atomic.Pointer[contracts.StartupV1], observation *contracts.StartupV1) {
	if observation != nil {
		pending.Store(observation)
	}
}

func upgradeJournalPending(dir string) bool {
	_, err := os.Lstat(filepath.Join(dir, "upgrade-pending.json"))
	return !errors.Is(err, os.ErrNotExist)
}
