package health

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"slices"
	"strconv"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

const (
	LogisticBaselineArchitecture   = "logistic-baseline.v1"
	LogisticCalibratedArchitecture = "logistic-calibrated.v1"
	CalibrationMethodPlattOOF      = "platt_oof_device_grouped"
)

// EndpointInferenceRuntime identifies the exact endpoint implementation of the
// ML02 logistic artifacts. A publisher manifest must target this runtime explicitly.
func EndpointInferenceRuntime() contracts.ModelRuntimeV1 {
	return contracts.ModelRuntimeV1{
		Name: "device-audit-endpoint-go", Version: "1.0.0",
		Architectures: []string{LogisticBaselineArchitecture, LogisticCalibratedArchitecture},
	}
}

// ControllerInferenceRuntime identifies the exact controller implementation of
// the ML02 logistic artifacts. A publisher manifest for controller inference must
// target this runtime explicitly.
func ControllerInferenceRuntime() contracts.ModelRuntimeV1 {
	return contracts.ModelRuntimeV1{
		Name: "device-audit-controller-go", Version: "1.0.0",
		Architectures: []string{LogisticBaselineArchitecture, LogisticCalibratedArchitecture},
	}
}

type logisticCalibration struct {
	Method     string `json:"method"`
	Folds      int    `json:"folds"`
	Iterations int    `json:"iterations"`
	L2         string `json:"l2"`
	Slope      string `json:"slope"`
	Intercept  string `json:"intercept"`
}

type logisticArtifact struct {
	SchemaVersion  string               `json:"schema_version"`
	Architecture   string               `json:"architecture"`
	ModelVersion   string               `json:"model_version"`
	FeatureVersion string               `json:"feature_version"`
	Features       []string             `json:"features"`
	Intercept      string               `json:"intercept"`
	Mean           []string             `json:"mean"`
	Scale          []string             `json:"scale"`
	Weights        []string             `json:"weights"`
	PredictorClip  string               `json:"predictor_clip"`
	Calibration    *logisticCalibration `json:"calibration,omitempty"`
}

type logisticParameters struct {
	weights, mean, scale []float64
	clip                 float64
	calibrated           bool
	calSlope, calOffset  float64
}

func (m logisticParameters) score(values []float64) (float64, error) {
	if len(values) != len(m.mean) || len(m.weights) != len(values)+1 {
		return 0, errors.New("logistic feature vector length mismatch")
	}
	score := m.weights[0]
	for i, value := range values {
		score += m.weights[i+1] * ((value - m.mean[i]) / m.scale[i])
	}
	if math.IsNaN(score) || math.IsInf(score, 0) {
		return 0, errors.New("logistic score is not finite")
	}
	score = min(m.clip, max(-m.clip, score))
	if m.calibrated {
		score = m.calSlope*score + m.calOffset
		if math.IsNaN(score) || math.IsInf(score, 0) {
			return 0, errors.New("calibrated logistic score is not finite")
		}
		score = min(m.clip, max(-m.clip, score))
	}
	return score, nil
}

// LogisticLogit scores one complete CT03 vector with an artifact that the
// caller has authenticated through CT10.
func LogisticLogit(manifest contracts.ModelManifestV1, artifact []byte, vector contracts.FeatureVectorV1) (float64, error) {
	values, err := ModelInput(vector)
	if err != nil {
		return 0, err
	}
	if vector.FeatureVersion != manifest.FeatureVersion {
		return 0, errors.New("logistic feature version mismatch")
	}
	model, err := readLogisticParameters(manifest, artifact)
	if err != nil {
		return 0, err
	}
	return model.score(values)
}

// ValidateLogisticArtifact checks the endpoint runtime's artifact format and
// feature layout. The caller authenticates the manifest and bytes separately.
func ValidateLogisticArtifact(manifest contracts.ModelManifestV1, artifact []byte) error {
	_, err := readLogisticParameters(manifest, artifact)
	return err
}

func readLogisticParameters(manifest contracts.ModelManifestV1, artifact []byte) (logisticParameters, error) {
	var params logisticParameters
	names, _, err := contracts.FeatureNamesV1(manifest.FeatureVersion)
	if err != nil {
		return params, err
	}
	featureCount := len(names)
	var model logisticArtifact
	decoder := json.NewDecoder(bytes.NewReader(artifact))
	if decoder.Decode(&model) != nil || decoder.Decode(&struct{}{}) != io.EOF ||
		model.SchemaVersion != "device-audit.logistic-baseline.v1" ||
		model.Architecture != manifest.Architecture || model.ModelVersion != manifest.ModelVersion ||
		model.FeatureVersion != manifest.FeatureVersion || !slices.Equal(model.Features, manifest.Features) ||
		len(model.Mean) != featureCount || len(model.Scale) != featureCount || len(model.Weights) != featureCount {
		return params, errors.New("logistic artifact layout mismatch")
	}

	expectedParams := uint32(featureCount + 1)
	switch model.Architecture {
	case LogisticBaselineArchitecture:
		if model.Calibration != nil {
			return params, errors.New("logistic-baseline.v1 must not include calibration")
		}
	case LogisticCalibratedArchitecture:
		if model.Calibration == nil {
			return params, errors.New("logistic-calibrated.v1 requires calibration")
		}
		expectedParams = uint32(featureCount + 3)
	default:
		return params, errors.New("unsupported logistic architecture")
	}
	if manifest.ParameterCount != expectedParams {
		return params, errors.New("logistic parameter count mismatch")
	}

	intercept, interceptOK := modelNumber(model.Intercept)
	clip, clipOK := modelNumber(model.PredictorClip)
	if !interceptOK || !clipOK || clip <= 0 {
		return params, errors.New("invalid logistic intercept or clip")
	}
	params = logisticParameters{
		weights: make([]float64, featureCount+1), mean: make([]float64, featureCount),
		scale: make([]float64, featureCount), clip: clip,
	}
	params.weights[0] = intercept
	for i := range featureCount {
		mean, meanOK := modelNumber(model.Mean[i])
		scale, scaleOK := modelNumber(model.Scale[i])
		weight, weightOK := modelNumber(model.Weights[i])
		if !meanOK || !scaleOK || !weightOK || scale <= 0 {
			return logisticParameters{}, errors.New("invalid logistic feature parameter")
		}
		params.mean[i], params.scale[i], params.weights[i+1] = mean, scale, weight
	}
	if model.Calibration != nil {
		cal := model.Calibration
		slope, slopeOK := modelNumber(cal.Slope)
		offset, offsetOK := modelNumber(cal.Intercept)
		l2, l2OK := modelNumber(cal.L2)
		if cal.Method != CalibrationMethodPlattOOF || cal.Folds < 2 || cal.Folds > 20 ||
			cal.Iterations < 1 || cal.Iterations > 100 ||
			!slopeOK || !offsetOK || !l2OK || slope <= 0 || l2 < 0 {
			return logisticParameters{}, errors.New("invalid logistic calibration parameters")
		}
		params.calibrated = true
		params.calSlope = slope
		params.calOffset = offset
	}
	return params, nil
}

func modelNumber(encoded string) (float64, bool) {
	// ML02 stores exact hexadecimal binary64 values.
	value, err := strconv.ParseFloat(encoded, 64)
	return value, err == nil && !math.IsNaN(value) && !math.IsInf(value, 0)
}
