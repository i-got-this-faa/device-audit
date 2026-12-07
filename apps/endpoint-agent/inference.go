package main

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/health"
)

const (
	inferenceCadence    = time.Hour
	inferenceTimeout    = 2 * time.Second
	inferenceMaxLatency = time.Second
	inferencePolicy     = "9a5d1e1e490b81b701cd86fb739d80a3b4bdbe2330c489d38265ec40e84e3d48"
	inferenceHorizon    = 168
	maxModelMetadata    = 128 << 10
)

var (
	errInferenceCPU     = errors.New("cpu_budget")
	errInferenceMemory  = errors.New("memory_budget")
	errInferenceLatency = errors.New("latency_budget")
	errInferenceOutput  = errors.New("output_budget")
)

func inferenceFailureCode(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, errInferenceCPU), errors.Is(err, errInferenceMemory),
		errors.Is(err, errInferenceLatency), errors.Is(err, errInferenceOutput):
		return err.Error()
	default:
		return "worker_unavailable"
	}
}

type inferenceConfig struct {
	ManifestFile         string                     `json:"manifest_file"`
	ArtifactFile         string                     `json:"artifact_file"`
	PublisherKeyFile     string                     `json:"publisher_key_file"`
	EvaluationFile       string                     `json:"evaluation_file"`
	EvaluationSHA256     string                     `json:"evaluation_sha256"`
	StagedEvaluationFile string                     `json:"staged_evaluation_file,omitempty"`
	ExtraModels          map[string]inferenceConfig `json:"extra_models,omitempty"`
}

func (c inferenceConfig) paths() []string {
	paths := []string{c.ManifestFile, c.ArtifactFile, c.PublisherKeyFile, c.EvaluationFile}
	if c.StagedEvaluationFile != "" {
		paths = append(paths, c.StagedEvaluationFile)
	}
	for _, extra := range c.ExtraModels {
		paths = append(paths, extra.paths()...)
	}
	return paths
}

func (c inferenceConfig) configForFeatureVersion(featureVersion string) (inferenceConfig, bool) {
	if extra, ok := c.ExtraModels[featureVersion]; ok {
		return extra, true
	}
	// Read the manifest feature_version when available; if the file is missing or
	// unreadable, fall back to the primary config so the worker reports
	// model_unavailable fail-closed.
	if c.ManifestFile == "" {
		return inferenceConfig{}, false
	}
	raw, err := readInferenceFile(c.ManifestFile, maxModelMetadata)
	if err != nil {
		return c, true
	}
	var m struct {
		FeatureVersion string `json:"feature_version"`
	}
	if json.Unmarshal(raw, &m) != nil || m.FeatureVersion == "" {
		return c, true
	}
	if m.FeatureVersion == featureVersion {
		return c, true
	}
	return inferenceConfig{}, false
}

type inferenceRequest struct {
	Config   inferenceConfig           `json:"config"`
	Features contracts.FeatureVectorV1 `json:"features"`
}

type inferenceResult struct {
	Model  *contracts.ModelReferenceV2 `json:"model_reference"`
	Health contracts.HealthV2          `json:"health"`
}

func unknownInference(reason string) inferenceResult {
	return inferenceResult{Health: contracts.HealthV2{
		Status: "unknown", ProbabilityUnit: "probability", UnknownReason: reason,
	}}
}

type inferenceEvaluation struct {
	SchemaVersion  string `json:"schema_version"`
	PolicySHA256   string `json:"policy_sha256"`
	Partition      string `json:"partition"`
	HorizonHours   uint32 `json:"horizon_hours"`
	EvaluationRuns int    `json:"test_evaluations_for_candidate"`
	Model          struct {
		Version string `json:"version"`
		SHA256  string `json:"artifact_sha256"`
	} `json:"model"`
	Gate struct {
		Status       string `json:"status"`
		PolicySHA256 string `json:"policy_sha256"`
	} `json:"gate"`
	OperatingPoints struct {
		Degraded *float64 `json:"degraded_logit"`
		Critical *float64 `json:"critical_logit"`
	} `json:"operating_points"`
}

func approvedEvaluation(c inferenceConfig, m contracts.ModelManifestV1) (inferenceEvaluation, error) {
	var report inferenceEvaluation
	payload, err := readInferenceFile(c.EvaluationFile, maxModelMetadata)
	if err != nil {
		return report, err
	}
	return checkInferenceEvaluation(c.EvaluationSHA256, m, payload)
}

func checkInferenceEvaluation(expectedSHA string, m contracts.ModelManifestV1, payload []byte) (inferenceEvaluation, error) {
	var report inferenceEvaluation
	policy, ok := health.EvaluationPolicyForFeatureVersion(m.FeatureVersion)
	if !ok {
		return report, errors.New("unsupported feature version evaluation policy")
	}
	digest := sha256.Sum256(payload)
	if hex.EncodeToString(digest[:]) != expectedSHA ||
		json.Unmarshal(payload, &report) != nil ||
		report.SchemaVersion != "device-audit.evaluation-report.v1" ||
		report.PolicySHA256 != policy.PolicySHA256 || report.Gate.PolicySHA256 != policy.PolicySHA256 ||
		report.EvaluationRuns != 1 || report.Partition != "test" ||
		report.HorizonHours != policy.HorizonHours || report.Model.Version != m.ModelVersion ||
		report.Model.SHA256 != m.ArtifactSHA256 || report.Gate.Status != "pass" {
		return report, errors.New("approved passing evaluation for this artifact is unavailable")
	}
	points := report.OperatingPoints
	if points.Degraded == nil || points.Critical == nil ||
		math.IsNaN(*points.Degraded) || math.IsNaN(*points.Critical) ||
		math.IsInf(*points.Degraded, 0) || math.IsInf(*points.Critical, 0) ||
		*points.Critical < *points.Degraded {
		return report, errors.New("invalid evaluation operating points")
	}
	return report, nil
}

func readInferenceFile(path string, limit int64) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("inference file path must be absolute")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("inference file is unreadable")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errors.New("invalid inference file type or size")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errors.New("inference file is unreadable or too large")
	}
	return data, nil
}

func infer(req inferenceRequest) (inferenceResult, error) {
	if _, err := health.ModelInput(req.Features); err != nil {
		if errors.Is(err, health.ErrIncompleteFeatures) {
			return unknownInference("insufficient_evidence"), nil
		}
		return inferenceResult{}, err
	}
	manifest, artifact, report, err := loadInferenceBundle(req.Config)
	if err != nil {
		return inferenceResult{}, err
	}
	logit, err := health.LogisticLogit(manifest, artifact, req.Features)
	if err != nil {
		return inferenceResult{}, err
	}

	status := "healthy"
	switch {
	case logit >= *report.OperatingPoints.Critical:
		status = "critical"
	case logit >= *report.OperatingPoints.Degraded:
		status = "degraded"
	}
	p := 1 / (1 + math.Exp(-logit))
	return inferenceResult{
		Model:  &contracts.ModelReferenceV2{Version: manifest.ModelVersion, SHA256: manifest.ArtifactSHA256},
		Health: contracts.HealthV2{Status: status, Probability: &p, ProbabilityUnit: "probability", HorizonHours: &report.HorizonHours},
	}, nil
}

func loadInferenceBundle(c inferenceConfig) (contracts.ModelManifestV1, []byte, inferenceEvaluation, error) {
	var manifest contracts.ModelManifestV1
	manifestBytes, err := readInferenceFile(c.ManifestFile, maxModelMetadata)
	if err != nil {
		return manifest, nil, inferenceEvaluation{}, err
	}
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		return manifest, nil, inferenceEvaluation{}, err
	}
	key, err := loadPinnedEd25519Key(c.PublisherKeyFile)
	if err != nil {
		return manifest, nil, inferenceEvaluation{}, err
	}
	artifact, err := readInferenceFile(c.ArtifactFile, contracts.ModelArtifactMaxBytesV1)
	if err != nil {
		return manifest, nil, inferenceEvaluation{}, err
	}
	if err := manifest.CheckActivation(contracts.ModelActivationV1{
		Runtime: health.EndpointInferenceRuntime(), Purpose: "inference", Artifact: artifact, TrustedKey: key,
	}); err != nil {
		return manifest, nil, inferenceEvaluation{}, err
	}
	report, err := approvedEvaluation(c, manifest)
	if err != nil {
		return manifest, nil, inferenceEvaluation{}, err
	}
	return manifest, artifact, report, nil
}

func runInferenceWorker(in io.Reader, out, stderr io.Writer) int {
	const maxRequest = 32 << 10
	payload, err := io.ReadAll(io.LimitReader(in, maxRequest+1))
	var req inferenceRequest
	if err != nil || len(payload) > maxRequest || json.Unmarshal(payload, &req) != nil {
		fmt.Fprintln(stderr, "invalid inference request")
		return 1
	}
	result, err := infer(req)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if json.NewEncoder(out).Encode(result) != nil {
		return 1
	}
	return 0
}

type inferenceRunner func(context.Context, inferenceRequest) (inferenceResult, error)

func executeInferenceWorker(ctx context.Context, req inferenceRequest) (inferenceResult, error) {
	path, err := os.Executable()
	if err != nil {
		return inferenceResult{}, err
	}
	return runInferenceProcess(ctx, req, path, "--inference-worker")
}

func runInferenceProcess(ctx context.Context, req inferenceRequest, path string, args ...string) (inferenceResult, error) {
	result, _, err := measureInferenceProcess(ctx, req, path, args...)
	return result, err
}

type inferenceUsage struct {
	Latency time.Duration
	CPU     time.Duration
	PeakRSS uint64
}

func measureInferenceProcess(ctx context.Context, req inferenceRequest, path string, args ...string) (inferenceResult, inferenceUsage, error) {
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, inferenceTimeout)
	defer cancel()
	data, err := json.Marshal(req)
	if err != nil {
		return inferenceResult{}, inferenceUsage{}, err
	}
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.WaitDelay = 100 * time.Millisecond
	output := &limitedWorkerOutput{limit: 4096, cancel: cancel}
	cmd.Stdout = output
	usage, err := runInferenceChild(ctx, cmd, data)
	usage.Latency = time.Since(start)
	if output.exceeded {
		return inferenceResult{}, usage, errInferenceOutput
	}
	if ctx.Err() != nil {
		return inferenceResult{}, usage, ctx.Err()
	}
	if err != nil {
		return inferenceResult{}, usage, err
	}
	if usage.Latency > inferenceMaxLatency {
		return inferenceResult{}, usage, errInferenceLatency
	}
	var result inferenceResult
	if err := json.Unmarshal(output.data, &result); err != nil {
		return inferenceResult{}, usage, errors.New("invalid inference worker reply")
	}
	return result, usage, nil
}

type inferenceSample struct {
	deviceID string
	digest   string
	at       time.Time
	// observations are the per-drive daily readings the window holds.
	observations []health.DriveObservation
}

func predictSample(ctx context.Context, c inferenceConfig, sample inferenceSample, now time.Time, run inferenceRunner) contracts.PredictionV2 {
	p := contracts.PredictionV2{
		SchemaVersion: contracts.PredictionV2Version, DeviceID: sample.deviceID,
		GeneratedAt: now, ExpiresAt: now.Add(inferenceCadence),
		Evidence:  &contracts.EvidenceV2{Digest: sample.digest, TelemetrySchemaVersion: contracts.TelemetryV2Version},
		Forecasts: []contracts.FaultForecastV2{},
	}
	if sample.at.After(now) || now.Sub(sample.at) >= inferenceCadence {
		res := unknownInference("stale_evidence")
		p.Model, p.Health = res.Model, res.Health
		return p
	}
	drives, err := health.PreprocessDrives(sample.at, sample.observations)
	if err != nil {
		res := unknownInference("model_unavailable")
		p.Model, p.Health = res.Model, res.Health
		return p
	}
	// If no drive observations exist at all, run the primary bundle against an
	// empty HDD vector so missing-evidence returns insufficient_evidence.
	if len(drives) == 0 {
		vector, err := health.HDDModelFeatures(sample.at, nil)
		if err == nil {
			timeout, cancel := context.WithTimeout(ctx, inferenceTimeout)
			defer cancel()
			if reply, err := run(timeout, inferenceRequest{Config: c, Features: vector}); err == nil && timeout.Err() == nil {
				p.Model, p.Health = reply.Model, reply.Health
				if p.Validate() == nil {
					return p
				}
			}
		}
		res := unknownInference("model_unavailable")
		p.Model, p.Health = res.Model, res.Health
		return p
	}

	type scoredDrive struct {
		driveID string
		reply   inferenceResult
	}
	var scored []scoredDrive
	sawInsufficient := false
	sawFailure := false
	for _, d := range drives {
		cfg, ok := c.configForFeatureVersion(d.Vector.FeatureVersion)
		if !ok {
			sawInsufficient = true
			continue
		}
		timeout, cancel := context.WithTimeout(ctx, inferenceTimeout)
		reply, runErr := run(timeout, inferenceRequest{Config: cfg, Features: d.Vector})
		timedOut := timeout.Err() != nil
		cancel()
		if runErr != nil || timedOut {
			sawFailure = true
			continue
		}
		if reply.Health.Status == "unknown" {
			if reply.Health.UnknownReason == "insufficient_evidence" {
				sawInsufficient = true
			} else {
				sawFailure = true
			}
			continue
		}
		if reply.Model != nil && reply.Health.Probability != nil && reply.Health.HorizonHours != nil {
			scored = append(scored, scoredDrive{driveID: d.Drive.ID, reply: reply})
		}
	}
	if len(scored) == 0 {
		reason := "model_unavailable"
		if sawInsufficient && !sawFailure {
			reason = "insufficient_evidence"
		}
		res := unknownInference(reason)
		p.Model, p.Health = res.Model, res.Health
		return p
	}
	statusRank := func(s string) int {
		switch s {
		case "critical":
			return 3
		case "degraded":
			return 2
		case "healthy":
			return 1
		default:
			return 0
		}
	}
	primary := scored[0]
	for _, s := range scored[1:] {
		if statusRank(s.reply.Health.Status) > statusRank(primary.reply.Health.Status) ||
			(statusRank(s.reply.Health.Status) == statusRank(primary.reply.Health.Status) &&
				*s.reply.Health.Probability > *primary.reply.Health.Probability) {
			primary = s
		}
	}
	slices.SortStableFunc(scored, func(a, b scoredDrive) int {
		if c := cmp.Compare(*b.reply.Health.Probability, *a.reply.Health.Probability); c != 0 {
			return c
		}
		return cmp.Compare(a.driveID, b.driveID)
	})
	limit := min(len(scored), 8)
	forecasts := make([]contracts.FaultForecastV2, 0, limit)
	for _, s := range scored[:limit] {
		forecasts = append(forecasts, contracts.FaultForecastV2{
			Category:        "storage",
			Probability:     *s.reply.Health.Probability,
			ProbabilityUnit: "probability",
			HorizonHours:    *s.reply.Health.HorizonHours,
		})
	}
	p.Model, p.Health, p.Forecasts = primary.reply.Model, primary.reply.Health, forecasts
	if p.Validate() == nil {
		return p
	}
	res := unknownInference("model_unavailable")
	p.Model, p.Health, p.Forecasts = res.Model, res.Health, []contracts.FaultForecastV2{}
	return p
}

// sampleHDDFeatures builds every drive's vector and returns the one the active
// hdd-smart-7d.v1 model scores. An NVMe-only device gives an incomplete vector.
func sampleHDDFeatures(sample inferenceSample) (contracts.FeatureVectorV1, error) {
	drives, err := health.PreprocessDrives(sample.at, sample.observations)
	if err != nil {
		return contracts.FeatureVectorV1{}, err
	}
	return health.HDDModelFeatures(sample.at, drives)
}
