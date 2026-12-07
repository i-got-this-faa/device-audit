package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/health"
)

func TestClassifyErrorSummary(t *testing.T) {
	opaque := regexp.MustCompile(contracts.OpaqueIDPattern)
	hash := strings.Repeat("a", 64)
	cases := []struct {
		name string
		in   contracts.ErrorSummaryV1
		want string
	}{
		{
			name: "nvme storage error",
			in:   contracts.ErrorSummaryV1{Log: "System", Provider: "stornvme", ProviderSHA256: hash, EventID: 129, Level: 2},
			want: "storage:stornvme:129:l2",
		},
		{
			name: "disk critical error",
			in:   contracts.ErrorSummaryV1{Log: "System", Provider: "Disk", ProviderSHA256: hash, EventID: 7, Level: 1},
			want: "storage:disk:7:l1",
		},
		{
			name: "whea thermal hardware error",
			in:   contracts.ErrorSummaryV1{Log: "System", Provider: "Microsoft-Windows-WHEA-Logger", ProviderSHA256: hash, EventID: 17, Level: 2},
			want: "thermal:microsoft-windows-whea-logger:17:l2",
		},
		{
			name: "kernel power critical",
			in:   contracts.ErrorSummaryV1{Log: "System", Provider: "Microsoft-Windows-Kernel-Power", ProviderSHA256: hash, EventID: 41, Level: 1},
			want: "power:microsoft-windows-kernel-power:41:l1",
		},
		{
			name: "gpu display driver",
			in:   contracts.ErrorSummaryV1{Log: "System", Provider: "nvlddmkm", ProviderSHA256: hash, EventID: 14, Level: 2},
			want: "gpu:nvlddmkm:14:l2",
		},
		{
			name: "memory diagnostic",
			in:   contracts.ErrorSummaryV1{Log: "System", Provider: "MemoryDiagnostics-Results", ProviderSHA256: hash, EventID: 1101, Level: 2},
			want: "memory:memorydiagnostics-results:1101:l2",
		},
		{
			name: "generic application provider",
			in:   contracts.ErrorSummaryV1{Log: "Application", Provider: "Application Error", ProviderSHA256: hash, EventID: 1000, Level: 2},
			want: "application:application-error:1000:l2",
		},
		{
			name: "unregistered provider falls back to provider_sha256 prefix",
			in:   contracts.ErrorSummaryV1{Log: "Application", Provider: "", ProviderSHA256: "0123456789abcdef" + strings.Repeat("0", 48), EventID: 1001, Level: 2},
			want: "application:0123456789ab:1001:l2",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ClassifyErrorSummary(tc.in)
			if got != tc.want {
				t.Fatalf("ClassifyErrorSummary = %q, want %q", got, tc.want)
			}
			if !opaque.MatchString(got) {
				t.Fatalf("classified type %q violates OpaqueIDPattern", got)
			}
		})
	}
	longProvider := contracts.ErrorSummaryV1{
		Log:            "Application",
		Provider:       strings.Repeat("VeryLongProviderName", 10),
		ProviderSHA256: hash,
		EventID:        65535,
		Level:          2,
	}
	gotLong := ClassifyErrorSummary(longProvider)
	if len(gotLong) > 128 || !opaque.MatchString(gotLong) {
		t.Fatalf("long provider classification invalid: len=%d val=%q", len(gotLong), gotLong)
	}
}

// ML10 #106 over real PostgreSQL: persisted log references become fault
// reports, sampled days become coverage, and the windows exclude rows after
// asOf, before the baseline and from other devices.
func TestDeviceFaultHistoryReadsPersistedEvidence(t *testing.T) {
	b := newEnrollmentTestBed(t)
	for _, id := range []string{"device:a", "device:b", "device:new"} {
		token := b.issue(t, id)
		keys := newEnrollmentKeys(t)
		b.submit(t, token, admissionForChallenge(t, b.clock, b.challenge(t, token, keys), keys), http.StatusCreated)
	}
	asOf := time.Date(2026, 11, 24, 15, 0, 0, 0, time.UTC)
	day := func(offset int) time.Time { return time.Date(2026, 11, 24, 6, 0, 0, 0, time.UTC).AddDate(0, 0, offset) }
	ref := func(label string, at time.Time) contracts.LogReferenceV2 {
		sum := sha256.Sum256([]byte(label))
		return contracts.LogReferenceV2{ReferenceID: "errors:" + label, SHA256: hex.EncodeToString(sum[:]), ByteSize: 512, WindowStart: at.Add(-time.Minute), WindowEnd: at}
	}
	sequences := map[string]int{}
	insert := func(device string, collected time.Time, refs ...contracts.LogReferenceV2) {
		t.Helper()
		if refs == nil {
			refs = []contracts.LogReferenceV2{}
		}
		sequences[device]++
		payload, err := json.Marshal(contracts.TelemetryV2{SchemaVersion: contracts.TelemetryV2Version, DeviceID: device, CollectedAt: collected,
			Source: "endpoint", LogReferences: refs})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := b.db.Exec(`INSERT INTO device_evidence (deployment_id, device_id, sequence, envelope, payload_bytes, request_sha256, collected_at, received_at)
			VALUES ($1,$2,$3,'{}',$4,decode($5,'hex'),$6,$7)`, b.repo.deploymentID, device, sequences[device]+1, payload, strings.Repeat("ab", 32), collected, collected.Add(time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	// device:a has a sample on each of the 28 days. "disk" is reported in the
	// baseline and again today; "burst" once, then re-sent by the next sample.
	for offset := -27; offset <= 0; offset++ {
		switch offset {
		case -20:
			insert("device:a", day(offset), ref("disk-1", day(offset)))
		case -2:
			insert("device:a", day(offset), ref("burst", day(offset)))
		case -1:
			insert("device:a", day(offset), ref("burst", day(-2)))
		case 0:
			insert("device:a", day(offset), ref("disk-2", day(offset)))
		default:
			insert("device:a", day(offset))
		}
	}
	insert("device:a", asOf.Add(time.Microsecond), ref("future", asOf)) // after asOf
	insert("device:a", day(-28), ref("too-old", day(-28)))              // before the baseline
	insert("device:b", day(-1), ref("other-device", day(-1)))

	got, err := b.repo.DeviceFaultHistory(context.Background(), "device:a", asOf)
	if err != nil {
		t.Fatal(err)
	}
	if got.DeploymentID != b.repo.deploymentID || got.SamplesRead != 28 || got.LastSequence != 29 {
		t.Fatalf("provenance %+v", got)
	}
	h := got.History
	if !h.Current.Sufficient || !h.Baseline.Sufficient || h.Current.SampledDays != 7 || h.Baseline.SampledDays != 21 {
		t.Fatalf("windows %+v / %+v", h.Current, h.Baseline)
	}
	if len(h.Faults) != 1 || h.Faults[0].Type != FaultTypeUnclassified {
		t.Fatalf("faults %+v", h.Faults)
	}
	f := h.Faults[0]
	// disk-1 in the baseline; burst and disk-2 today; burst re-sent once.
	if f.Recurrence != health.FaultRecurrent || f.CurrentReports != 2 || f.BaselineReports != 1 || f.DuplicateReports != 1 || len(f.Evidence) != 3 {
		t.Fatalf("comparison %+v", f)
	}
	for _, e := range f.Evidence {
		if e.ReportedAt.After(asOf) || e.ReportedAt.Before(h.Baseline.From) {
			t.Fatalf("read evidence outside the windows: %+v", e)
		}
	}

	// A device enrolled with one week of samples: one report is not isolated.
	for offset := -6; offset <= 0; offset++ {
		if offset == -3 {
			insert("device:new", day(offset), ref("new-1", day(offset)))
		} else {
			insert("device:new", day(offset))
		}
	}
	fresh, err := b.repo.DeviceFaultHistory(context.Background(), "device:new", asOf)
	if err != nil {
		t.Fatal(err)
	}
	if fresh.History.Baseline.Sufficient || len(fresh.History.Faults) != 1 || fresh.History.Faults[0].Recurrence != health.FaultInsufficientHistory ||
		fresh.History.Faults[0].CountChange != health.FaultCountUnknown {
		t.Fatalf("missing history was read as a baseline: %+v", fresh.History)
	}

	if _, err := b.repo.DeviceFaultHistory(context.Background(), "device:unknown", asOf); !errors.Is(err, ErrRepositoryNotFound) {
		t.Fatalf("unknown device: %v", err)
	}
}

func TestDeviceFaultHistoryClassifiesErrorSummaries(t *testing.T) {
	b := newEnrollmentTestBed(t)
	token := b.issue(t, "device:classified")
	keys := newEnrollmentKeys(t)
	b.submit(t, token, admissionForChallenge(t, b.clock, b.challenge(t, token, keys), keys), http.StatusCreated)

	asOf := time.Date(2026, 11, 24, 15, 0, 0, 0, time.UTC)
	day := func(offset int) time.Time { return time.Date(2026, 11, 24, 6, 0, 0, 0, time.UTC).AddDate(0, 0, offset) }
	sha := func(s string) string {
		sum := sha256.Sum256([]byte(s))
		return hex.EncodeToString(sum[:])
	}
	makeSummary := func(logName, provider string, eventID uint16, level uint8, label string, at time.Time) contracts.ErrorSummaryV1 {
		return contracts.ErrorSummaryV1{
			Log:            logName,
			Provider:       provider,
			ProviderSHA256: sha("prov:" + provider),
			EventID:        eventID,
			Level:          level,
			RecordCount:    1,
			WindowStart:    at.Add(-time.Minute),
			WindowEnd:      at,
			DigestSHA256:   sha(label),
		}
	}
	seq := 1
	insert := func(collected time.Time, refs []contracts.LogReferenceV2, summaries []contracts.ErrorSummaryV1) {
		t.Helper()
		seq++
		if refs == nil {
			refs = []contracts.LogReferenceV2{}
		}
		payload, err := json.Marshal(contracts.TelemetryV2{
			SchemaVersion:  contracts.TelemetryV2Version,
			DeviceID:       "device:classified",
			CollectedAt:    collected,
			Source:         "endpoint",
			LogReferences:  refs,
			ErrorSummaries: summaries,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := b.db.Exec(`INSERT INTO device_evidence (deployment_id, device_id, sequence, envelope, payload_bytes, request_sha256, collected_at, received_at)
			VALUES ($1,$2,$3,'{}',$4,decode($5,'hex'),$6,$7)`,
			b.repo.deploymentID, "device:classified", seq, payload, strings.Repeat("cd", 32), collected, collected.Add(time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	for offset := -27; offset <= 0; offset++ {
		at := day(offset)
		switch offset {
		case -14:
			insert(at,
				[]contracts.LogReferenceV2{{ReferenceID: "errors:d14", SHA256: sha("ref-14"), ByteSize: 128, WindowStart: at.Add(-time.Minute), WindowEnd: at}},
				[]contracts.ErrorSummaryV1{makeSummary("System", "stornvme", 129, 2, "nvme-base", at)},
			)
		case -2:
			insert(at,
				[]contracts.LogReferenceV2{{ReferenceID: "errors:d2", SHA256: sha("ref-2"), ByteSize: 128, WindowStart: at.Add(-time.Minute), WindowEnd: at}},
				[]contracts.ErrorSummaryV1{
					makeSummary("System", "stornvme", 129, 2, "nvme-cur-1", at),
					// Reuse the same raw digest across a different classified fault type;
					// untrusted cross-type digest reuse must not break fault history.
					makeSummary("Application", "", 1000, 2, "nvme-cur-1", at),
				},
			)
		case -1:
			// Duplicate of nvme-cur-1 must deduplicate; new nvme-cur-2 counts.
			insert(at, nil, []contracts.ErrorSummaryV1{
				makeSummary("System", "stornvme", 129, 2, "nvme-cur-1", day(-2)),
				makeSummary("System", "stornvme", 129, 2, "nvme-cur-2", at),
			})
		default:
			insert(at, nil, nil)
		}
	}

	got, err := b.repo.DeviceFaultHistory(context.Background(), "device:classified", asOf)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.History.Faults) != 2 {
		t.Fatalf("expected 2 classified fault buckets (no unclassified double-count), got %+v", got.History.Faults)
	}
	byType := map[string]health.FaultComparison{}
	for _, f := range got.History.Faults {
		byType[f.Type] = f
	}
	nvme, ok := byType["storage:stornvme:129:l2"]
	if !ok || nvme.Recurrence != health.FaultRecurrent || nvme.CurrentReports != 2 || nvme.BaselineReports != 1 || nvme.DuplicateReports != 1 {
		t.Fatalf("unexpected nvme fault bucket: %+v", nvme)
	}
	appKey := ClassifyErrorSummary(makeSummary("Application", "", 1000, 2, "app-once", day(-2)))
	app, ok := byType[appKey]
	if !ok || app.Recurrence != health.FaultIsolated || app.CurrentReports != 1 || app.BaselineReports != 0 {
		t.Fatalf("unexpected isolated app fault bucket (%s): %+v", appKey, app)
	}
}
