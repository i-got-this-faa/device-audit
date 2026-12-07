package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/health"
)

// featureLine is one --features output line: one drive's frozen vector.
type featureLine struct {
	DriveID   string                    `json:"drive_id"`
	MediaType string                    `json:"media_type"`
	BusType   string                    `json:"bus_type"`
	Vector    contracts.FeatureVectorV1 `json:"vector"`
}

// runFeatures reads one telemetry v2 payload per line, as --sample prints them,
// and writes one line per hard disk and NVMe drive with the frozen vector for
// what they held at asOf. It reads no collector and signs nothing. Telemetry
// without a condition block names no drive, so it writes nothing.
func runFeatures(asOf string, in io.Reader, out io.Writer) error {
	at, err := time.Parse(time.RFC3339, asOf)
	if err != nil {
		return fmt.Errorf("--as-of must be an RFC 3339 time: %w", err)
	}
	scanner := bufio.NewScanner(in)
	scanner.Buffer(nil, contracts.MaxEvidencePayloadBytes)
	var observations []health.DriveObservation
	for line := 1; scanner.Scan(); line++ {
		var telemetry contracts.TelemetryV2
		if err := json.Unmarshal(scanner.Bytes(), &telemetry); err != nil {
			return fmt.Errorf("telemetry line %d: %w", line, err)
		}
		if err := telemetry.Validate(); err != nil {
			return fmt.Errorf("telemetry line %d: %w", line, err)
		}
		observations = append(observations, health.DriveReadingsFromTelemetry(telemetry)...)
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("read telemetry: %w", err)
	}
	drives, err := health.PreprocessDrives(at, observations)
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(out)
	for _, d := range drives {
		if err := encoder.Encode(featureLine{DriveID: d.Drive.ID, MediaType: d.Drive.MediaType, BusType: d.Drive.BusType, Vector: d.Vector}); err != nil {
			return err
		}
	}
	return nil
}
