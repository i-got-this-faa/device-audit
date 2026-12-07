package health_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/health"
)

func signManifestForArtifact(t *testing.T, key ed25519.PrivateKey, artifact []byte, arch, version, featureVersion string, paramCount uint32) contracts.ModelManifestV1 {
	t.Helper()
	names, _, err := contracts.FeatureNamesV1(featureVersion)
	if err != nil {
		t.Fatal(err)
	}
	keyID, err := contracts.SigningKeyIDV1(key.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(artifact)
	rt := health.ControllerInferenceRuntime()
	m := contracts.ModelManifestV1{
		SchemaVersion:  contracts.ModelManifestV1Version,
		ModelVersion:   version,
		ArtifactSHA256: hex.EncodeToString(sum[:]),
		Architecture:   arch,
		ParameterCount: paramCount,
		RuntimeName:    rt.Name,
		RuntimeVersion: rt.Version,
		FeatureVersion: featureVersion,
		Features:       names,
		Purposes:       []string{contracts.ModelPurposeInference},
		SigningKeyID:   keyID,
	}
	msg, err := m.SigningBytes()
	if err != nil {
		t.Fatal(err)
	}
	m.Signature = hex.EncodeToString(ed25519.Sign(key, msg))
	return m
}

// TestCalibratedLogisticParityWithPython verifies that Go health.LogisticLogit
// matches Python baseline.predict_logit within 1e-12 on calibrated
// logistic-calibrated.v1 artifacts for both hdd-smart-7d.v1 and nvme-health-7d.v1.
func TestCalibratedLogisticParityWithPython(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	script := `
import json, sys
from array import array
from pathlib import Path
sys.path.insert(0, str(Path("models/src").resolve()))
from device_audit_models import baseline, features

def make_case(feature_version, seed):
    names = [n for n, _ in features.feature_names(feature_version)]
    width = len(names)
    spec = {
        "schema_version": baseline.SPEC_SCHEMA,
        "spec_version": "test.calibrated.v1",
        "architecture": baseline.ARCH_CALIBRATED,
        "model_version": f"calibrated.{feature_version}.v1",
        "feature_version": feature_version,
        "features": names,
        "class_weight": "balanced",
        "calibration": {"method": "platt_oof_device_grouped", "folds": 5, "iterations": 15, "l2": 0},
        "optimizer": "newton",
        "initialization": "zeros",
        "standardize": "population_stddev",
        "incomplete_vectors": "excluded",
        "positives": "never_subsampled",
        "l2_applies_to": "standardized_weights",
        "declared_before_held_out_evaluation": True,
        "iterations": 15,
        "l2": 1.0,
        "seed": seed,
        "predictor_clip": 40,
        "intercept_penalty": 0,
        "zero_variance_scale": 1,
        "fit_split": "train",
        "held_out_splits": ["validation", "test"],
        "negative_keep_numerator": 1,
        "negative_keep_denominator": 1,
        "rerun_atol": 1e-8,
        "rerun_rtol": 1e-7,
    }
    collected = baseline.Collected(width=width)
    for dev in range(60):
        pos = dev < 6
        for day in range(5):
            row = [0.0] * width
            row[0] = (3.5 if pos else 0.1) + 0.05 * (dev % 7) + 0.02 * day
            row[1] = (1.2 if pos else 0.0) + 0.01 * day
            row[2] = 6.0 + 0.03 * dev
            if width > 10:
                row[10] = 3.8 + (0.6 if pos else 0.0)
                row[12] = row[10] + 0.2
            collected.values.extend(row)
            collected.labels.append(1 if pos else 0)
            collected.device_keys.append(f"dev-{dev:03d}")
            if pos:
                collected.positive += 1
            else:
                collected.negative += 1
    artifact_bytes = baseline.fit_collected(collected, spec, "a" * 64)
    artifact = baseline.load_artifact(artifact_bytes)
    probe = [0.0] * width
    probe[0] = 2.4
    probe[1] = 0.7
    probe[2] = 6.5
    if width > 10:
        probe[10] = 4.1
        probe[12] = 4.5
    return {
        "feature_version": feature_version,
        "artifact": artifact_bytes.decode("utf-8"),
        "probe": probe,
        "logit": baseline.predict_logit(artifact, probe),
        "probability": baseline.predict_probability(artifact, probe),
    }

print(json.dumps([
    make_case(features.FEATURE_VERSION, 350),
    make_case(features.NVME_FEATURE_VERSION, 355),
]))
`
	cmd := exec.Command(python, "-c", script)
	cmd.Dir = filepath.Join("..", "..")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("python calibrated parity failed: %v\n%s", err, out)
	}
	var cases []struct {
		FeatureVersion string    `json:"feature_version"`
		Artifact       string    `json:"artifact"`
		Probe          []float64 `json:"probe"`
		Logit          float64   `json:"logit"`
		Probability    float64   `json:"probability"`
	}
	if err := json.Unmarshal(out, &cases); err != nil {
		t.Fatalf("decode python output: %v\n%s", err, out)
	}

	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{35}, 32))
	asOf := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	for _, tc := range cases {
		t.Run(tc.FeatureVersion, func(t *testing.T) {
			names, units, err := contracts.FeatureNamesV1(tc.FeatureVersion)
			if err != nil {
				t.Fatal(err)
			}
			artifactBytes := []byte(tc.Artifact)
			manifest := signManifestForArtifact(
				t, key, artifactBytes,
				health.LogisticCalibratedArchitecture,
				"calibrated."+tc.FeatureVersion+".v1",
				tc.FeatureVersion,
				uint32(len(names)+3),
			)
			vec := contracts.FeatureVectorV1{
				SchemaVersion:  contracts.FeatureVectorV1Version,
				FeatureVersion: tc.FeatureVersion,
				AsOf:           asOf.Format(time.RFC3339),
				WindowStart:    asOf.AddDate(0, 0, -6).Format(time.DateOnly),
				WindowEnd:      asOf.Format(time.DateOnly),
				Status:         contracts.FeatureStatusComplete,
				Features:       make([]contracts.FeatureValueV1, len(names)),
			}
			for i := range names {
				v := tc.Probe[i]
				vec.Features[i] = contracts.FeatureValueV1{Name: names[i], Value: &v, Unit: units[i]}
			}
			gotLogit, err := health.LogisticLogit(manifest, artifactBytes, vec)
			if err != nil {
				t.Fatalf("LogisticLogit: %v", err)
			}
			if math.Abs(gotLogit-tc.Logit) > contracts.FeatureTolerance*(1+math.Abs(tc.Logit)) {
				t.Fatalf("logit parity mismatch: go=%.17g py=%.17g", gotLogit, tc.Logit)
			}
			gotProb := 1.0 / (1.0 + math.Exp(-gotLogit))
			if math.Abs(gotProb-tc.Probability) > contracts.FeatureTolerance*(1+math.Abs(tc.Probability)) {
				t.Fatalf("probability parity mismatch: go=%.17g py=%.17g", gotProb, tc.Probability)
			}

			// Mismatched parameter count must be rejected.
			badParamManifest := signManifestForArtifact(
				t, key, artifactBytes,
				health.LogisticCalibratedArchitecture,
				"calibrated."+tc.FeatureVersion+".v1",
				tc.FeatureVersion,
				uint32(len(names)+1),
			)
			if err := health.ValidateLogisticArtifact(badParamManifest, artifactBytes); err == nil {
				t.Fatal("accepted calibrated artifact with uncalibrated parameter_count")
			}
		})
	}
}
