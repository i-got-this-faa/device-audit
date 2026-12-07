package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/health"
)

// FaultTypeUnclassified is used only for legacy or unsummarized log references
// that do not carry structured error_summaries.
const FaultTypeUnclassified = "unclassified"

// ClassifyErrorSummary maps one structured telemetry error summary into a
// stable opaque fault-type identifier matching contracts.OpaqueIDPattern.
// Classification depends deterministically on (log, provider/provider_sha256,
// event_id, level) so unrelated application faults never merge with critical
// storage, WHEA/thermal, power, GPU, or memory faults.
func ClassifyErrorSummary(s contracts.ErrorSummaryV1) string {
	logSlug := sanitizeFaultSlug(s.Log)
	if logSlug == "" {
		logSlug = "event"
	}
	providerLower := strings.ToLower(strings.TrimSpace(s.Provider))
	category := classifyFaultCategory(providerLower, logSlug)

	sourceSlug := sanitizeFaultSlug(providerLower)
	if sourceSlug == "" {
		hash := strings.ToLower(strings.TrimSpace(s.ProviderSHA256))
		if len(hash) > 12 {
			hash = hash[:12]
		}
		sourceSlug = sanitizeFaultSlug(hash)
		if sourceSlug == "" {
			sourceSlug = "unknown"
		}
	}

	suffix := fmt.Sprintf(":%d:l%d", s.EventID, s.Level)
	prefix := category + ":"
	maxSourceLen := 128 - len(prefix) - len(suffix)
	if maxSourceLen < 1 {
		maxSourceLen = 1
	}
	if len(sourceSlug) > maxSourceLen {
		sourceSlug = strings.TrimRight(sourceSlug[:maxSourceLen], "._-:/")
		if sourceSlug == "" {
			sourceSlug = "src"
		}
	}
	return prefix + sourceSlug + suffix
}

func classifyFaultCategory(providerLower, logSlug string) string {
	switch providerLower {
	case "disk", "stornvme", "nvme", "storahci", "stornvm", "storport", "ntfs",
		"volmgr", "volsnap", "partmgr", "iastora", "iastorav", "iastorac", "iastorvd",
		"raidport", "microsoft-windows-ntfs", "microsoft-windows-storage-storport",
		"microsoft-windows-storsvc", "microsoft-windows-diskdiagnostic",
		"microsoft-windows-storagespaces-driver":
		return "storage"
	case "microsoft-windows-whea-logger", "whea-logger",
		"microsoft-windows-kernel-processor-power",
		"microsoft-windows-thermal-polling", "thermalzone":
		return "thermal"
	case "microsoft-windows-kernel-power", "acpi", "microsoft-windows-acpi",
		"microsoft-windows-battery", "microsoft-windows-power-troubleshooter",
		"bugcheck", "microsoft-windows-wer-systemerrorreporting":
		return "power"
	case "nvlddmkm", "amdkmdag", "amdkmdap", "igfx", "igdkmd64", "display",
		"dxgkrnl", "microsoft-windows-dxgi":
		return "gpu"
	case "microsoft-windows-memorydiagnostics-results",
		"memorydiagnostics-results", "application popup":
		return "memory"
	default:
		return logSlug
	}
}

func sanitizeFaultSlug(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	lastDash := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			b.WriteByte(c)
			lastDash = false
		} else if !lastDash && b.Len() > 0 {
			b.WriteByte('-')
			lastDash = true
		}
	}
	return strings.Trim(b.String(), "._-")
}

// DeviceFaultHistory is one device's ML10 #106 comparison with what it read.
// It is an internal Go type, not a wire contract, and no route serves it.
type DeviceFaultHistory struct {
	DeploymentID string
	DeviceID     string
	// SamplesRead counts persisted samples in both windows.
	SamplesRead int
	// LastSequence is the highest evidence sequence read, or 0 for none.
	LastSequence uint64
	History      health.FaultHistory
}

// DeviceFaultHistory compares one device's fault reports in the seven UTC days
// ending at asOf with the 21 days before them. Each telemetry log reference is
// one report of FaultTypeUnclassified, keyed by its content digest, at the
// collected_at of the sample that carried it. A sample collected after asOf is
// never read. An unknown device is ErrRepositoryNotFound, not an empty history.
//
// An empty log_references list does not show that error collection ran, so a
// sampled day without a report is "no report", not "no fault". Health rules
// that read this result (#35) must keep that distinction.
func (s *PostgresRepository) DeviceFaultHistory(ctx context.Context, deviceID string, asOf time.Time) (DeviceFaultHistory, error) {
	return s.deviceFaultHistory(ctx, s.db, deviceID, asOf)
}

func (s *PostgresRepository) deviceFaultHistory(ctx context.Context, q dbQueryer, deviceID string, asOf time.Time) (DeviceFaultHistory, error) {
	current, baseline := health.FaultWindows(asOf)
	from, to := baseline.From, current.To
	if !repositoryIDPattern.MatchString(deviceID) || to.Sub(from) > contracts.TelemetryHistoryWindowMaxV1 {
		return DeviceFaultHistory{}, ErrDeviceStateInvalid
	}
	var exists bool
	if err := q.QueryRowContext(ctx, `SELECT true FROM device_enrollments WHERE deployment_id=$1 AND device_id=$2`, s.deploymentID, deviceID).Scan(&exists); err != nil {
		return DeviceFaultHistory{}, repositoryReadError(err)
	}
	result := DeviceFaultHistory{DeploymentID: s.deploymentID, DeviceID: deviceID}
	var evidence health.FaultEvidence

	// Coverage reads no payload: a sampled day is one row however many samples it holds.
	rows, err := q.QueryContext(ctx, `SELECT date_trunc('day', collected_at AT TIME ZONE 'UTC'), count(*), max(sequence)
		FROM device_evidence WHERE deployment_id=$1 AND device_id=$2 AND collected_at >= $3 AND collected_at < $4
		GROUP BY 1 ORDER BY 1`, s.deploymentID, deviceID, from, to)
	if err != nil {
		return DeviceFaultHistory{}, repositoryUnavailable(err)
	}
	defer rows.Close()
	for rows.Next() {
		var day time.Time
		var samples int
		var last uint64
		if err := rows.Scan(&day, &samples, &last); err != nil {
			return DeviceFaultHistory{}, repositoryUnavailable(err)
		}
		evidence.SampleDays = append(evidence.SampleDays, time.Date(day.Year(), day.Month(), day.Day(), 0, 0, 0, 0, time.UTC))
		result.SamplesRead += samples
		result.LastSequence = max(result.LastSequence, last)
	}
	if err := rows.Err(); err != nil {
		return DeviceFaultHistory{}, repositoryUnavailable(err)
	}
	rows.Close()

	// Read structured error_summaries (preferred) and fallback log_references.
	// When a sample includes structured error_summaries, those classify the
	// sample's error evidence and raw log_references are not double-counted as
	// FaultTypeUnclassified.
	rows, err = q.QueryContext(ctx, `SELECT e.sequence, e.collected_at, r.refs, r.summaries
		FROM device_evidence e,
		LATERAL (
			SELECT convert_from(e.payload_bytes, 'UTF8')::jsonb -> 'log_references' AS refs,
			       convert_from(e.payload_bytes, 'UTF8')::jsonb -> 'error_summaries' AS summaries
		) r
		WHERE e.deployment_id=$1 AND e.device_id=$2 AND e.collected_at >= $3 AND e.collected_at < $4
		AND (
			(jsonb_typeof(r.refs) = 'array' AND jsonb_array_length(r.refs) > 0)
			OR (jsonb_typeof(r.summaries) = 'array' AND jsonb_array_length(r.summaries) > 0)
		)
		ORDER BY e.collected_at, e.sequence`, s.deploymentID, deviceID, from, to)
	if err != nil {
		return DeviceFaultHistory{}, repositoryUnavailable(err)
	}
	defer rows.Close()
	for rows.Next() {
		var sequence uint64
		var collectedAt time.Time
		var refsRaw, summariesRaw []byte
		if err := rows.Scan(&sequence, &collectedAt, &refsRaw, &summariesRaw); err != nil {
			return DeviceFaultHistory{}, repositoryUnavailable(err)
		}
		var summaries []contracts.ErrorSummaryV1
		if len(summariesRaw) > 0 && string(summariesRaw) != "null" {
			if err := json.Unmarshal(summariesRaw, &summaries); err != nil {
				return DeviceFaultHistory{}, repositoryUnavailable(fmt.Errorf("stored sample %d error summaries: %w", sequence, err))
			}
		}
		if len(summaries) > 0 {
			for _, summary := range summaries {
				faultType := ClassifyErrorSummary(summary)
				evidence.Reports = append(evidence.Reports, health.FaultReport{
					Type:           faultType,
					ReportedAt:     collectedAt.UTC(),
					EvidenceSHA256: typedFaultEvidenceSHA256(faultType, summary.DigestSHA256),
					Sequence:       sequence,
				})
			}
			continue
		}
		if len(refsRaw) > 0 && string(refsRaw) != "null" {
			var refs []contracts.LogReferenceV2
			if err := json.Unmarshal(refsRaw, &refs); err != nil {
				return DeviceFaultHistory{}, repositoryUnavailable(fmt.Errorf("stored sample %d log references: %w", sequence, err))
			}
			for _, ref := range refs {
				evidence.Reports = append(evidence.Reports, health.FaultReport{Type: FaultTypeUnclassified, ReportedAt: collectedAt.UTC(),
					EvidenceSHA256: strings.ToLower(ref.SHA256), Sequence: sequence})
			}
		}
	}
	if err := rows.Err(); err != nil {
		return DeviceFaultHistory{}, repositoryUnavailable(err)
	}
	if result.History, err = health.CompareFaultHistory(asOf, evidence); err != nil {
		return DeviceFaultHistory{}, fmt.Errorf("compare fault history: %w", err)
	}
	return result, nil
}

// typedFaultEvidenceSHA256 binds an error summary's digest to its classified
// fault type so untrusted cross-type digest reuse cannot fail fault comparison,
// while duplicate reports of the same classified type still deduplicate.
func typedFaultEvidenceSHA256(faultType, rawSHA256 string) string {
	sum := sha256.Sum256([]byte("device-audit.fault-evidence.v1\x00" + faultType + "\x00" + strings.ToLower(rawSHA256)))
	return hex.EncodeToString(sum[:])
}
