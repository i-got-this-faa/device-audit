package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/health"
	"github.com/i-got-this-faa/device-audit/packages/telemetry"
)

func testInferenceBundle(t *testing.T) (inferenceRequest, contracts.ModelManifestV1, ed25519.PrivateKey, []byte) {
	t.Helper()
	dir := t.TempDir()
	cfg := inferenceConfig{
		ManifestFile: filepath.Join(dir, "manifest.json"), ArtifactFile: filepath.Join(dir, "artifact.json"),
		PublisherKeyFile: filepath.Join(dir, "publisher.pem"), EvaluationFile: filepath.Join(dir, "evaluation.json"),
	}
	artifact, err := os.ReadFile("../../models/baseline/backblaze-2013/artifact.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.ArtifactFile, artifact, 0600); err != nil {
		t.Fatal(err)
	}
	// Generate a test-only publisher key. This does not sign or approve the
	// repository's artifact for deployment.
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.PublisherKeyFile, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: key}), 0600); err != nil {
		t.Fatal(err)
	}
	keyID, _ := contracts.SigningKeyIDV1(public)
	names, _, _ := contracts.FeatureNamesV1(contracts.FeatureVersionHDDSMART7DV1)
	runtime := health.EndpointInferenceRuntime()
	sum := sha256.Sum256(artifact)
	manifest := contracts.ModelManifestV1{
		SchemaVersion: contracts.ModelManifestV1Version, ModelVersion: "logistic-baseline.backblaze-2013.v1",
		ArtifactSHA256: hex.EncodeToString(sum[:]), Architecture: runtime.Architectures[0], ParameterCount: 7,
		RuntimeName: runtime.Name, RuntimeVersion: runtime.Version, FeatureVersion: contracts.FeatureVersionHDDSMART7DV1,
		Features: names, Purposes: []string{"inference"}, SigningKeyID: keyID,
	}
	signInferenceManifest(t, cfg, manifest, private)

	report, err := os.ReadFile("../../models/evaluation/results/logistic-baseline.backblaze-2013.v1.json")
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 11, 25, 8, 0, 0, 0, time.UTC)
	var readings []health.DriveReading
	var zero int64
	for n := 0; n < contracts.FeatureWindowDays; n++ {
		hours := int64(400 + 24*n)
		readings = append(readings, health.DriveReading{ObservedAt: at.AddDate(0, 0, n-6),
			Counters: contracts.FeatureSampleV1{SMART5Raw: &zero, SMART9Raw: &hours, SMART197Raw: &zero}})
	}
	vector, err := health.Preprocess(at, contracts.FeatureVersionHDDSMART7DV1, readings)
	if err != nil {
		t.Fatal(err)
	}
	return inferenceRequest{Config: cfg, Features: vector}, manifest, private, report
}

func signInferenceManifest(t *testing.T, cfg inferenceConfig, manifest contracts.ModelManifestV1, private ed25519.PrivateKey) {
	t.Helper()
	payload, err := manifest.SigningBytes()
	if err != nil {
		t.Fatal(err)
	}
	manifest.Signature = hex.EncodeToString(ed25519.Sign(private, payload))
	writeJSON(t, cfg.ManifestFile, manifest)
}

func pinInferenceReport(t *testing.T, req *inferenceRequest, report []byte) {
	t.Helper()
	if err := os.WriteFile(req.Config.EvaluationFile, report, 0600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(report)
	req.Config.EvaluationSHA256 = hex.EncodeToString(sum[:])
}

func passingInferenceFixture(t *testing.T, report []byte) []byte {
	t.Helper()
	var synthetic map[string]any
	if err := json.Unmarshal(report, &synthetic); err != nil {
		t.Fatal(err)
	}
	synthetic["gate"] = map[string]any{"status": "pass", "policy_sha256": inferencePolicy}
	synthetic["operating_points"] = map[string]float64{"degraded_logit": -0.3, "critical_logit": 5}
	payload, err := json.Marshal(synthetic)
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

func TestInferenceWorkerEnforcesActivationAndEvaluation(t *testing.T) {
	req, manifest, private, recordedReport := testInferenceBundle(t)
	pinInferenceReport(t, &req, recordedReport)
	if _, err := infer(req); err == nil || !strings.Contains(err.Error(), "passing evaluation") {
		t.Fatalf("recorded failed candidate was not rejected: %v", err)
	}
	pinInferenceReport(t, &req, passingInferenceFixture(t, recordedReport))
	result, err := infer(req)
	if err != nil || result.Health.Status != "degraded" || result.Model.SHA256 != manifest.ArtifactSHA256 {
		t.Fatalf("fixture inference = %+v, %v", result, err)
	}
	// Python ML02 computes this probability for the same CT03 fixture.
	if math.Abs(*result.Health.Probability-0.44727414821244543) > 1e-12 {
		t.Fatalf("probability = %.17g", *result.Health.Probability)
	}

	for _, tc := range []struct {
		name string
		code contracts.ModelRejection
		edit func(*contracts.ModelManifestV1)
	}{
		{"runtime", contracts.ModelRejectionRuntimeMismatch, func(m *contracts.ModelManifestV1) { m.RuntimeVersion = "2.0.0" }},
		{"artifact digest", contracts.ModelRejectionDigestMismatch, func(m *contracts.ModelManifestV1) { m.ArtifactSHA256 = strings.Repeat("a", 64) }},
		{"feature order", contracts.ModelRejectionFeatureOrder, func(m *contracts.ModelManifestV1) {
			m.Features[0], m.Features[1] = m.Features[1], m.Features[0]
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := manifest
			changed.Features = append([]string(nil), manifest.Features...)
			tc.edit(&changed)
			signInferenceManifest(t, req.Config, changed, private)
			if _, err := infer(req); !errors.Is(err, tc.code) {
				t.Fatalf("got %v, want %s", err, tc.code)
			}
		})
	}

	var signed contracts.ModelManifestV1
	signInferenceManifest(t, req.Config, manifest, private)
	data, err := os.ReadFile(req.Config.ManifestFile)
	if err != nil || json.Unmarshal(data, &signed) != nil {
		t.Fatal("could not read signed fixture")
	}
	signed.Signature = strings.Repeat("0", 128)
	writeJSON(t, req.Config.ManifestFile, signed)
	if _, err := infer(req); !errors.Is(err, contracts.ModelRejectionInvalidSignature) {
		t.Fatalf("invalid signature: %v", err)
	}
	signInferenceManifest(t, req.Config, manifest, private)
	req.Config.EvaluationSHA256 = strings.Repeat("b", 64)
	if _, err := infer(req); err == nil {
		t.Fatal("unapproved evaluation bytes were accepted")
	}
}

func TestInferenceSubprocess(t *testing.T) {
	if len(os.Args) > 1 && os.Args[len(os.Args)-2] == "--" {
		mode := os.Args[len(os.Args)-1]
		if mode != "infer" {
			if _, err := io.ReadAll(os.Stdin); err != nil {
				os.Exit(44)
			}
		}
		switch os.Args[len(os.Args)-1] {
		case "crash":
			os.Exit(42)
		case "hang":
			time.Sleep(time.Minute)
			os.Exit(43)
		case "memory", "cpu":
			exhaustInferenceTestBudget(mode)
		case "infer":
			os.Exit(runInferenceWorker(os.Stdin, os.Stdout, os.Stderr))
		}
	}

	req, _, _, report := testInferenceBundle(t)
	pinInferenceReport(t, &req, passingInferenceFixture(t, report))
	at, err := time.Parse(time.RFC3339, req.Features.AsOf)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GORACE", "atexit_sleep_ms=0")
	worker := os.Args[0]
	modes := []string{"crash", "hang"}
	if runtime.GOOS == "windows" {
		worker = filepath.Join(t.TempDir(), "inference-worker.test.exe")
		if data, err := exec.Command("go", "test", "-c", "-race=false", "-o", worker, ".").CombinedOutput(); err != nil {
			t.Fatalf("build isolated worker: %v %s", err, data)
		}
		modes = append(modes, "memory", "cpu")
	}
	child := func(mode string) inferenceRunner {
		return func(ctx context.Context, _ inferenceRequest) (inferenceResult, error) {
			result, usage, err := measureInferenceProcess(ctx, req, worker, "-test.run=^TestInferenceSubprocess$", "--", mode)
			if mode == "hang" && !errors.Is(err, context.DeadlineExceeded) ||
				mode == "memory" && !errors.Is(err, errInferenceMemory) ||
				mode == "cpu" && !errors.Is(err, errInferenceCPU) {
				t.Errorf("%s budget: %v, %+v", mode, err, usage)
			}
			if mode == "infer" && runtime.GOOS == "windows" && (usage.PeakRSS == 0 || usage.Latency <= 0) {
				t.Errorf("missing Windows accounting: %+v", usage)
			}
			return result, err
		}
	}
	sample := inferenceSample{deviceID: "fixture-device", digest: strings.Repeat("a", 64), at: at}
	for _, mode := range modes {
		got := predictSample(t.Context(), req.Config, sample, at, child(mode))
		if got.Validate() != nil || got.Health.Status != "unknown" || got.Health.UnknownReason != "model_unavailable" || got.Model != nil {
			t.Fatalf("%s reply = %+v", mode, got)
		}
	}
	if got := predictSample(t.Context(), req.Config, sample, at, child("infer")); got.Validate() != nil || got.Health.Status != "degraded" {
		t.Fatalf("restarted worker health = %+v", got.Health)
	}
}

func TestInferenceFailureDoesNotStopSignedServiceSampling(t *testing.T) {
	store, stateDir, identity, receipt := admittedStore(t)
	store.close()
	cfg := testServiceConfig(t, stateDir)
	cfg.MaxEvidenceBytes = 16 << 20
	sampling, err := loadSamplingConfig(*cfg.SamplingConfig)
	if err != nil {
		t.Fatal(err)
	}
	sampling.EmitInterval = telemetry.Duration(time.Minute)
	for i := range sampling.Sources {
		sampling.Sources[i].Interval = telemetry.Duration(time.Minute)
	}
	failures := map[string]error{
		telemetry.SensorBattery:   telemetry.ErrSensorNotApplicable,
		telemetry.SensorThermal:   telemetry.PDHFailure(telemetry.PDHCStatusNoObject),
		telemetry.SensorGPUEngine: telemetry.PDHFailure(telemetry.PDHAccessDenied),
	}
	for _, src := range telemetry.SensorSourceSpecs() {
		if failures[src.Name] != nil {
			sampling.Sources = append(sampling.Sources, telemetry.SourceSchedule{
				Source: src.Name, Interval: telemetry.Duration(time.Minute), Deadline: telemetry.Duration(2 * time.Second),
			})
		}
	}
	writeJSON(t, *cfg.SamplingConfig, sampling)
	scheduler := func(config telemetry.SamplingConfig) telemetry.Scheduler {
		s := cpuSource(new(atomic.Bool), false)(config)
		for _, src := range telemetry.SensorSourceSpecs() {
			if err := failures[src.Name]; err != nil {
				src.Read = func(context.Context) ([]telemetry.SensorReading, error) { return nil, err }
				s.Sources = append(s.Sources, src)
			}
		}
		return s
	}
	cfg.Inference = &inferenceConfig{}
	var calls atomic.Int32
	var logs []contracts.PredictionV2
	faults := []error{errInferenceCPU, errInferenceMemory, context.DeadlineExceeded, context.Canceled}
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Duration(len(faults))*inferenceCadence+3*time.Minute)
		defer cancel()
		logf := func(format string, args ...any) {
			if format == "endpoint inference: %s" {
				var prediction contracts.PredictionV2
				if err := json.Unmarshal(args[0].([]byte), &prediction); err != nil {
					t.Errorf("prediction decode: %v", err)
				}
				logs = append(logs, prediction)
			}
		}
		run := func(ctx context.Context, req inferenceRequest) (inferenceResult, error) {
			if n := int(calls.Add(1)); n <= len(faults) {
				return inferenceResult{}, faults[n-1]
			}
			return infer(req)
		}
		// Keep native disks and logs out of this synthetic failure test.
		if err := runServicePipelineWithCollectors(ctx, cfg, scheduler, nil, nil, telemetry.ErrorCollector{}, logf, run); err != nil {
			t.Fatal(err)
		}
	})
	envelopes := readEnvelopes(t, identity, receipt, cfg.EvidenceDir)
	if len(envelopes) < len(faults)+2 || int(calls.Load()) != len(faults)+1 || len(logs) != len(faults)+1 {
		t.Fatalf("signed telemetry=%d, worker starts=%d, predictions=%d", len(envelopes), calls.Load(), len(logs))
	}
	for idx, prediction := range logs {
		want := "model_unavailable"
		if idx == len(faults) {
			want = "insufficient_evidence"
		}
		if err := prediction.Validate(); err != nil || prediction.Health.Status != "unknown" ||
			prediction.Health.UnknownReason != want || prediction.Model != nil {
			t.Fatalf("prediction %d: health=%+v, validation=%v", idx, prediction.Health, err)
		}
		matched := false
		for _, envelope := range envelopes {
			if prediction.Evidence.Digest == envelope.PayloadSHA256 && prediction.DeviceID == envelope.DeviceID {
				matched = true
				break
			}
		}
		if !matched {
			t.Fatal("prediction did not reference its signed telemetry")
		}
	}
	// Each failed prediction must have a later signed sample with live CPU/memory
	// and the original reasons for all three unavailable metrics.
	for _, prediction := range logs {
		continued := false
		for _, envelope := range envelopes {
			payload, err := base64.StdEncoding.DecodeString(envelope.PayloadBase64)
			if err != nil {
				t.Fatal(err)
			}
			var sample contracts.TelemetryV2
			if err := json.Unmarshal(payload, &sample); err != nil {
				t.Fatal(err)
			}
			if !sample.CollectedAt.After(prediction.GeneratedAt) {
				continue
			}
			m := sample.Metrics
			isMissing := func(metric *contracts.MetricV2, reason string) bool {
				return metric != nil && metric.Value == nil && metric.MissingReason == reason
			}
			if m.CPUUtilization != nil && m.CPUUtilization.Value != nil &&
				m.MemoryPercent != nil && m.MemoryPercent.Value != nil &&
				isMissing(m.BatteryPercent, telemetry.ReasonNotApplicable) &&
				isMissing(m.TemperatureC, telemetry.ReasonSensorUnavailable) &&
				isMissing(m.GPUUtilization, telemetry.ReasonPermissionDenied) {
				continued = true
				break
			}
		}
		if !continued {
			t.Fatalf("no signed partial snapshot after prediction at %s", prediction.GeneratedAt)
		}
	}
}

// This signer and the passing evaluation are test fixtures. The package smoke
// test must be able to exercise a model-bearing install without release keys.
func TestGenerateInstallerModelFixture(t *testing.T) {
	output := os.Getenv("DEVICE_AUDIT_INSTALLER_MODEL_FIXTURE")
	if output == "" {
		t.Skip("no installer model fixture output directory requested")
	}
	req, _, _, report := testInferenceBundle(t)
	pinInferenceReport(t, &req, passingInferenceFixture(t, report))
	if err := os.Mkdir(output, 0700); err != nil {
		t.Fatal(err)
	}
	for _, source := range req.Config.paths() {
		data, err := os.ReadFile(source)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(output, filepath.Base(source)), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestServiceConfigPreflightRejectsUnapprovedModel(t *testing.T) {
	req, _, _, report := testInferenceBundle(t)
	cfg := testServiceConfig(t, filepath.Join(t.TempDir(), "identity"))
	path := filepath.Join(t.TempDir(), "service.json")
	pinInferenceReport(t, &req, report)
	cfg.Inference = &req.Config
	writeJSON(t, path, cfg)
	if err := preflightServiceConfig(path); err == nil || !strings.Contains(err.Error(), "passing evaluation") {
		t.Fatalf("preflight accepted the unapproved baseline: %v", err)
	}
	pinInferenceReport(t, &req, passingInferenceFixture(t, report))
	writeJSON(t, path, cfg)
	if err := preflightServiceConfig(path); err != nil {
		t.Fatal(err)
	}
}

func TestPredictSampleMultiModelPopulatesForecasts(t *testing.T) {
	at := time.Date(2026, 12, 7, 15, 0, 0, 0, time.UTC)
	var zero, hundred, temp, wear int64 = 0, 100, 44, 85
	hddDrive := health.Drive{ID: "disk-0", MediaType: "hdd", BusType: "sata"}
	nvmeDrive := health.Drive{ID: "disk-1", MediaType: "ssd", BusType: "nvme"}
	var obs []health.DriveObservation
	for i := range contracts.FeatureWindowDays {
		hours := int64(1000 + 24*i)
		day := at.AddDate(0, 0, i-6)
		obs = append(obs,
			health.DriveObservation{
				Drive: hddDrive,
				Reading: health.DriveReading{
					ObservedAt: day,
					Counters:   contracts.FeatureSampleV1{SMART5Raw: &zero, SMART9Raw: &hours, SMART197Raw: &zero},
				},
			},
			health.DriveObservation{
				Drive: nvmeDrive,
				Reading: health.DriveReading{
					ObservedAt: day,
					Counters: contracts.FeatureSampleV1{
						PercentageUsed:             &wear,
						AvailableSparePercent:      &hundred,
						MediaErrors:                &zero,
						UnsafeShutdowns:            &zero,
						PowerOnHours:               &hours,
						TemperatureC:               &temp,
						CriticalWarningFlags:       &zero,
						WarningTemperatureMinutes:  &zero,
						CriticalTemperatureMinutes: &zero,
						ErrorLogEntries:            &zero,
					},
				},
			},
		)
	}

	dir := t.TempDir()
	hddManPath := filepath.Join(dir, "hdd-manifest.json")
	nvmeManPath := filepath.Join(dir, "nvme-manifest.json")
	writeJSON(t, hddManPath, map[string]any{"feature_version": contracts.FeatureVersionHDDSMART7DV1})
	writeJSON(t, nvmeManPath, map[string]any{"feature_version": contracts.FeatureVersionNVMeHealth7DV1})
	cfg := inferenceConfig{
		ManifestFile: hddManPath,
		ExtraModels: map[string]inferenceConfig{
			contracts.FeatureVersionNVMeHealth7DV1: {ManifestFile: nvmeManPath},
		},
	}

	horizon := uint32(168)
	hddProb := 0.12
	nvmeProb := 0.88
	run := func(_ context.Context, req inferenceRequest) (inferenceResult, error) {
		switch req.Features.FeatureVersion {
		case contracts.FeatureVersionHDDSMART7DV1:
			return inferenceResult{
				Model:  &contracts.ModelReferenceV2{Version: "hdd.v1", SHA256: strings.Repeat("1", 64)},
				Health: contracts.HealthV2{Status: "healthy", Probability: &hddProb, ProbabilityUnit: "probability", HorizonHours: &horizon},
			}, nil
		case contracts.FeatureVersionNVMeHealth7DV1:
			return inferenceResult{
				Model:  &contracts.ModelReferenceV2{Version: "nvme.v1", SHA256: strings.Repeat("2", 64)},
				Health: contracts.HealthV2{Status: "critical", Probability: &nvmeProb, ProbabilityUnit: "probability", HorizonHours: &horizon},
			}, nil
		default:
			return unknownInference("model_unavailable"), nil
		}
	}

	pred := predictSample(t.Context(), cfg, inferenceSample{
		deviceID: "device:mixed", digest: strings.Repeat("a", 64), at: at, observations: obs,
	}, at, run)
	if err := pred.Validate(); err != nil {
		t.Fatalf("invalid PredictionV2: %v", err)
	}
	if pred.Health.Status != "critical" || pred.Model == nil || pred.Model.Version != "nvme.v1" {
		t.Fatalf("expected critical nvme.v1 verdict, got %+v", pred)
	}
	if len(pred.Forecasts) != 2 || pred.Forecasts[0].Probability != nvmeProb || pred.Forecasts[1].Probability != hddProb {
		t.Fatalf("expected 2 descending storage forecasts, got %+v", pred.Forecasts)
	}
}
