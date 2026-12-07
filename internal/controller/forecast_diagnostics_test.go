package controller

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/internal/controller/auth"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/federated"
	"github.com/i-got-this-faa/device-audit/packages/health"
	"github.com/i-got-this-faa/device-audit/packages/workflows"
)

// forecastDiagnosticBed has two enrolled devices whose newest assessment came
// from a promoted, evaluated and active model.
type forecastDiagnosticBed struct {
	*registryBed
	cfg      HealthConfig
	actor    contracts.ModelActorV1
	manifest contracts.ModelManifestV1
	digest   string
	devices  map[string]enrollmentKeys
	startDay time.Time
}

func newForecastDiagnosticBed(t *testing.T, devices ...string) *forecastDiagnosticBed {
	t.Helper()
	b := &forecastDiagnosticBed{registryBed: newRegistryBed(t), devices: map[string]enrollmentKeys{}}
	ctx := context.Background()
	pub := b.publisher.Public().(ed25519.PublicKey)
	b.actor = contracts.ModelActorV1(federated.Actor{Issuer: "https://id.example.test", Subject: "admin:test"})
	evalDir := t.TempDir()
	b.cfg = HealthConfig{PublisherKey: pub, EvaluationReports: EvaluationReportDir(evalDir)}
	for _, device := range devices {
		b.devices[device] = enrollTestDevice(t, b.enrollmentTestBed, device)
	}
	artifact := artifactWithVersion(t, loadBaselineModelBytes(t), "baseline.forecast-diagnostics.v1")
	b.manifest = buildSignedControllerManifest(t, b.publisher, artifact, health.ControllerInferenceRuntime())
	if _, _, err := b.repo.PutModelArtifact(ctx, upload(b.manifest, artifact), pub, b.actor); err != nil {
		t.Fatal(err)
	}
	report, digest := buildPassingML05Report(t, b.manifest, 0.0, 2.0)
	b.digest = digest
	writeEvalReportFile(t, evalDir, digest, report)
	if _, _, err := b.repo.PutModelEvaluation(ctx, signEvaluation(b.manifest, report, b.publisher), pub, b.actor); err != nil {
		t.Fatal(err)
	}
	request := contracts.ModelReferenceRequestV1{SchemaVersion: contracts.ModelReferenceRequestV1Version, ModelVersion: b.manifest.ModelVersion, ArtifactSHA256: b.manifest.ArtifactSHA256}
	if _, err := b.repo.SetModelReference(ctx, contracts.ModelSlotCandidate, request, b.actor); err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.repo.PromoteModel(ctx, promotionRequestFor(b.manifest, digest), b.actor); err != nil {
		t.Fatal(err)
	}
	b.startDay = b.clock.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, 2).Add(12 * time.Hour)
	for device, keys := range b.devices {
		for i := range 28 {
			acceptTelemetrySample(t, b.enrollmentTestBed, device, keys, uint64(2+i), b.startDay.AddDate(0, 0, i), nil)
		}
	}
	return b
}

var (
	forecastHealthySMART = map[uint64][3]int64{
		23: {0, 11000, 0}, 24: {0, 11024, 0}, 25: {0, 11048, 0}, 26: {0, 11072, 0},
		27: {0, 11096, 0}, 28: {0, 11120, 0}, 29: {0, 11144, 0},
	}
	// Complete-week reallocations: the active model scores this degraded.
	forecastDegradedSMART = map[uint64][3]int64{
		23: {0, 11000, 0}, 24: {0, 11024, 0}, 25: {0, 11048, 0}, 26: {0, 11072, 0},
		27: {8, 11096, 0}, 28: {8, 11120, 0}, 29: {16, 11144, 0},
	}
)

// assess records an assessment for device at asOf from smart counters.
func (b *forecastDiagnosticBed) assess(t *testing.T, repo *PostgresRepository, device string, asOf time.Time, smart map[uint64][3]int64) {
	t.Helper()
	if delta := asOf.Sub(b.clock.Now()); delta > 0 {
		b.clock.Advance(delta)
	}
	if _, err := repo.evaluateAndRecordDeviceHealth(context.Background(), b.cfg, device, asOf, makeSMARTMapReader(smart)); err != nil {
		t.Fatal(err)
	}
}

func (b *forecastDiagnosticBed) count(t *testing.T, table string) int {
	t.Helper()
	var n int
	if err := b.db.QueryRow(`SELECT count(*) FROM `+table+` WHERE deployment_id=$1`, b.repo.deploymentID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestForecastDrivenDiagnosticsAreEvaluatedFreshDeduplicatedAndTraceable(t *testing.T) {
	b := newForecastDiagnosticBed(t, "device:fd-a", "device:fd-b", "device:fd-healthy")
	ctx := context.Background()
	diagKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x46}, ed25519.SeedSize))
	diagPub := diagKey.Public().(ed25519.PublicKey)
	actor := workflows.Actor{Issuer: "https://id.example.test", Subject: "admin:fd"}
	const devA, devB, devC = "device:fd-a", "device:fd-b", "device:fd-healthy"
	trigger := func(repo *PostgresRepository, device string) contracts.ForecastDiagnosticsV1 {
		t.Helper()
		out, err := repo.TriggerForecastDiagnostics(ctx, device, diagKey, actor)
		if err != nil {
			t.Fatalf("trigger %s: %v", device, err)
		}
		return out
	}

	if _, err := b.repo.TriggerForecastDiagnostics(ctx, "device:unknown", diagKey, actor); !errors.Is(err, ErrRepositoryNotFound) {
		t.Fatalf("unknown device: %v", err)
	}
	// No assessment at all: nothing is launched and the reason is stable.
	none := trigger(b.repo, devA)
	if none.ForecastStatus != contracts.ForecastUnavailable || none.ForecastReason != contracts.ForecastReasonNoPrediction || len(none.Decisions) != 0 {
		t.Fatalf("no prediction: %+v", none)
	}

	asOf := b.startDay.AddDate(0, 0, 27).Add(20 * time.Minute)
	b.assess(t, b.repo, devA, asOf, forecastDegradedSMART)
	b.assess(t, b.repo, devB, asOf, forecastDegradedSMART)
	b.assess(t, b.repo, devC, asOf, forecastHealthySMART)

	// A healthy forecast does not call for a diagnostic.
	healthy := trigger(b.repo, devC)
	if healthy.ForecastStatus != contracts.ForecastAvailable || len(healthy.Decisions) != 0 {
		t.Fatalf("healthy forecast: %+v", healthy)
	}
	if b.count(t, "diagnostic_assignments") != 0 || b.count(t, "forecast_diagnostic_triggers") != 0 {
		t.Fatal("a healthy forecast queued work")
	}

	// A degraded, evaluated, fresh forecast launches one bounded storage probe on each endpoint.
	first := trigger(b.repo, devA)
	if first.ForecastStatus != contracts.ForecastAvailable || first.PolicyVersion != workflows.ForecastDiagnosticPolicyVersion || len(first.Decisions) != 1 {
		t.Fatalf("first trigger: %+v", first)
	}
	d := first.Decisions[0]
	if d.Category != "storage" || d.ProbeID != contracts.DiagnosticProbeStorageHealthV1 || d.Outcome != contracts.ForecastDiagnosticLaunched ||
		d.AssignmentStatus != string(workflows.StatusPending) || d.Probability < 0.5 || d.HorizonHours != 168 {
		t.Fatalf("launched decision: %+v", d)
	}
	assignmentA := d.AssignmentID
	rec, err := b.repo.DiagnosticAssignment(ctx, assignmentA)
	if err != nil {
		t.Fatal(err)
	}
	if rec.DeviceID != devA || rec.ProbeID != contracts.DiagnosticProbeStorageHealthV1 || rec.SignedAssignment.VerifySignature(diagPub) != nil ||
		rec.SignedAssignment.Arguments.ComponentID == nil || *rec.SignedAssignment.Arguments.ComponentID != "storage:disk-0" ||
		rec.SignedAssignment.Budget.WallSeconds != 30 || rec.RequestedBy != actor {
		t.Fatalf("assignment is not the bounded signed storage probe: %+v", rec)
	}
	secondEndpoint := trigger(b.repo, devB)
	if len(secondEndpoint.Decisions) != 1 || secondEndpoint.Decisions[0].Outcome != contracts.ForecastDiagnosticLaunched || secondEndpoint.Decisions[0].AssignmentID == assignmentA {
		t.Fatalf("second endpoint: %+v", secondEndpoint)
	}
	assignmentB := secondEndpoint.Decisions[0].AssignmentID

	// Repeated delivery of the same forecast, including after a restart, keeps one job.
	restarted, err := NewPostgresRepository(ctx, b.db, RepositoryConfig{DeploymentID: b.repo.deploymentID, Now: b.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	for _, repo := range []*PostgresRepository{b.repo, b.repo, restarted} {
		again := trigger(repo, devA)
		if len(again.Decisions) != 1 || again.Decisions[0].Outcome != contracts.ForecastDiagnosticDeduplicated ||
			again.Decisions[0].AssignmentID != assignmentA || again.Decisions[0].AssignmentStatus != string(workflows.StatusPending) {
			t.Fatalf("repeat delivery: %+v", again)
		}
	}
	if b.count(t, "diagnostic_assignments") != 2 || b.count(t, "forecast_diagnostic_triggers") != 2 {
		t.Fatalf("repeat delivery changed state: assignments=%d triggers=%d", b.count(t, "diagnostic_assignments"), b.count(t, "forecast_diagnostic_triggers"))
	}

	// A newer assessment while the earlier job is unfinished adds no second job.
	newer := asOf.Add(10 * time.Minute)
	b.assess(t, b.repo, devB, newer, forecastDegradedSMART)
	inFlight := trigger(b.repo, devB)
	if len(inFlight.Decisions) != 1 || inFlight.Decisions[0].Outcome != contracts.ForecastDiagnosticSkipped ||
		inFlight.Decisions[0].Reason != contracts.ForecastDiagnosticReasonJobInFlight || inFlight.Decisions[0].AssignmentID != assignmentB {
		t.Fatalf("in-flight: %+v", inFlight)
	}
	if b.count(t, "diagnostic_assignments") != 2 {
		t.Fatal("an unfinished job was duplicated")
	}

	// Each endpoint runs its job and reports a device-signed local result.
	devices := map[string]struct{ assignment, evidence string }{devA: {assignmentA, "ref:forecast:a"}, devB: {assignmentB, "ref:forecast:b"}}
	runner := workflows.NewProbeRunner(func(_ context.Context, _ workflows.Request) ([]byte, error) {
		return []byte(`{"schema_version":"device-audit.probe-evidence.v1","health":"ok"}`), nil
	})
	for device, job := range devices {
		poll, err := b.repo.PollDiagnosticAssignments(ctx, device, time.Minute)
		if err != nil || len(poll.Assignments) != 1 || poll.Assignments[0].AssignmentID != job.assignment {
			t.Fatalf("poll %s: %+v err=%v", device, poll, err)
		}
		result, err := workflows.ExecuteAssignedToResult(ctx, runner, poll.Assignments[0], diagPub, b.devices[device].signing,
			b.repo.deploymentID, device, "boot:fd:1", job.evidence, 30, b.clock.Now)
		if err != nil {
			t.Fatal(err)
		}
		if _, created, err := b.repo.SubmitDiagnosticResult(ctx, result); err != nil || !created {
			t.Fatalf("submit %s: created=%v err=%v", device, created, err)
		}
	}
	for device, job := range devices {
		trace, err := restarted.ForecastDiagnosticTrace(ctx, device, 10)
		if err != nil || len(trace.Links) != 1 {
			t.Fatalf("trace %s: %+v err=%v", device, trace, err)
		}
		link := trace.Links[0]
		if link.AssignmentID != job.assignment || link.AssignmentStatus != string(workflows.StatusSucceeded) || link.Category != "storage" ||
			link.ResultState == nil || *link.ResultState != "succeeded" || len(link.Evidence) != 1 || link.Evidence[0].ReferenceID != job.evidence ||
			link.ModelVersion != b.manifest.ModelVersion || link.ArtifactSHA256 != b.manifest.ArtifactSHA256 || link.EvaluationSHA256 != b.digest ||
			link.EvidenceSequence == nil || *link.EvidenceSequence != 29 || link.PolicyVersion != workflows.ForecastDiagnosticPolicyVersion ||
			!link.AsOf.Equal(asOf) || link.TriggeredBy != contracts.ModelActorV1(actor) {
			t.Fatalf("forecast-to-job-to-insight trace %s: %+v", device, link)
		}
	}

	// Once the job finished, a newer fresh forecast may launch the next one.
	again := trigger(b.repo, devB)
	if len(again.Decisions) != 1 || again.Decisions[0].Outcome != contracts.ForecastDiagnosticLaunched || again.Decisions[0].AssignmentID == assignmentB {
		t.Fatalf("next forecast after a finished job: %+v", again)
	}
	if b.count(t, "diagnostic_assignments") != 3 || b.count(t, "forecast_diagnostic_triggers") != 3 {
		t.Fatal("unexpected job count after the next forecast")
	}

	// The link and the model behind it cannot be rewritten.
	if _, err := b.db.Exec(`UPDATE forecast_diagnostic_triggers SET probability=0`); err == nil {
		t.Fatal("trigger link was updated")
	}
	if _, err := b.db.Exec(`DELETE FROM forecast_diagnostic_triggers`); err == nil {
		t.Fatal("trigger link was deleted")
	}

	// A different active model makes the forecast stale; nothing is launched.
	jobs := b.count(t, "diagnostic_assignments")
	other := artifactWithVersion(t, loadBaselineModelBytes(t), "baseline.forecast-diagnostics-other.v1")
	registerAndActivateModel(t, b.repo, b.publisher, other, health.ControllerInferenceRuntime(), b.digest, health.ML05PolicyVersion)
	superseded := trigger(b.repo, devA)
	if superseded.ForecastStatus != contracts.ForecastStale || superseded.ForecastReason != contracts.ForecastReasonModelSuperseded || len(superseded.Decisions) != 0 {
		t.Fatalf("superseded model: %+v", superseded)
	}
	// Past expiry the same assessment is stale too, also after a restart.
	b.clock.Advance(3 * time.Hour)
	expired := trigger(restarted, devB)
	if expired.ForecastStatus != contracts.ForecastStale || len(expired.Decisions) != 0 {
		t.Fatalf("expired: %+v", expired)
	}
	if b.count(t, "diagnostic_assignments") != jobs {
		t.Fatal("a stale forecast launched work")
	}
}

func TestForecastDiagnosticRoutesAuthorizeAndServeTheTrace(t *testing.T) {
	b := newForecastDiagnosticBed(t, "device:fd-route")
	const device = "device:fd-route"
	diagKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x47}, ed25519.SeedSize))
	service, err := NewDiagnosticService(b.repo, b.admin, diagKey)
	if err != nil {
		t.Fatal(err)
	}
	handler := NewAPI(Config{MaxDevices: 1, Auth: b.admin, Diagnostics: service}).Handler()
	b.assess(t, b.repo, device, b.startDay.AddDate(0, 0, 27).Add(20*time.Minute), forecastDegradedSMART)
	admin, csrf := b.addSession(t, "admin:fd-route", auth.RoleAdmin, 0)
	viewer, _ := b.addSession(t, "viewer:fd-route", auth.RoleViewer, 0)
	do := func(method, target, body, cookie, token string, want int) []byte {
		t.Helper()
		r := httptest.NewRequest(method, target, bytes.NewReader([]byte(body)))
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		if cookie != "" {
			r.AddCookie(&http.Cookie{Name: "__Host-device-audit-session", Value: cookie})
		}
		if token != "" {
			r.Header.Set("Origin", "https://console.example.test")
			r.Header.Set("X-CSRF-Token", token)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s: %d want %d: %s", method, target, w.Code, want, w.Body.String())
		}
		return w.Body.Bytes()
	}
	post := "/console/api/devices/" + device + "/forecast-diagnostics"
	do(http.MethodPost, post, "", "", "", http.StatusUnauthorized)
	do(http.MethodPost, post, "", viewer, csrf, http.StatusForbidden)
	do(http.MethodPost, post+"?force=1", "", admin, csrf, http.StatusBadRequest)
	do(http.MethodPost, post, `{"probe_id":"arbitrary_shell.v1"}`, admin, csrf, http.StatusBadRequest)
	do(http.MethodPost, "/console/api/devices/device:missing/forecast-diagnostics", "", admin, csrf, http.StatusNotFound)
	if b.count(t, "diagnostic_assignments") != 0 {
		t.Fatal("a refused request queued work")
	}

	var out contracts.ForecastDiagnosticsV1
	if err := json.Unmarshal(do(http.MethodPost, post, "", admin, csrf, http.StatusOK), &out); err != nil ||
		len(out.Decisions) != 1 || out.Decisions[0].Outcome != contracts.ForecastDiagnosticLaunched {
		t.Fatalf("launch over HTTP: %+v err=%v", out, err)
	}
	if err := json.Unmarshal(do(http.MethodPost, post, "{}", admin, csrf, http.StatusOK), &out); err != nil ||
		len(out.Decisions) != 1 || out.Decisions[0].Outcome != contracts.ForecastDiagnosticDeduplicated {
		t.Fatalf("repeat over HTTP: %+v err=%v", out, err)
	}

	scope := "?deployment_id=" + b.repo.deploymentID
	do(http.MethodGet, post+scope, "", "", "", http.StatusUnauthorized)
	do(http.MethodGet, post, "", viewer, "", http.StatusBadRequest)
	do(http.MethodGet, post+"?deployment_id=deployment:other", "", viewer, "", http.StatusForbidden)
	do(http.MethodGet, post+scope+"&limit=0", "", viewer, "", http.StatusBadRequest)
	do(http.MethodGet, "/console/api/devices/device:missing/forecast-diagnostics"+scope, "", viewer, "", http.StatusNotFound)
	var trace contracts.ForecastDiagnosticTraceV1
	if err := json.Unmarshal(do(http.MethodGet, post+scope, "", viewer, "", http.StatusOK), &trace); err != nil ||
		len(trace.Links) != 1 || trace.Links[0].AssignmentID != out.Decisions[0].AssignmentID || trace.Links[0].AssignmentStatus != string(workflows.StatusPending) ||
		len(trace.Links[0].Evidence) != 0 || trace.Links[0].ResultState != nil {
		t.Fatalf("trace over HTTP: %+v err=%v", trace, err)
	}
}

func TestTriggerForecastDiagnosticsTargetsExactAtRiskNVMeDisk(t *testing.T) {
	b := newEnrollmentTestBed(t)
	ctx := context.Background()
	publisher := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x57}, ed25519.SeedSize))
	diagKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x58}, ed25519.SeedSize))
	evalDir := t.TempDir()
	dev := "device:fd-nvme-disk1"
	keys := enrollTestDevice(t, b, dev)

	nvmeNames, _, err := contracts.FeatureNamesV1(contracts.FeatureVersionNVMeHealth7DV1)
	if err != nil {
		t.Fatal(err)
	}
	zeros, ones, weights := make([]string, len(nvmeNames)), make([]string, len(nvmeNames)), make([]string, len(nvmeNames))
	for i := range nvmeNames {
		zeros[i], ones[i], weights[i] = "0x0p+0", "0x1p+0", "0x0p+0"
	}
	weights[0] = "0x1p+0"
	nvmeArtifact, err := json.Marshal(map[string]any{
		"schema_version": "device-audit.logistic-baseline.v1", "architecture": health.LogisticBaselineArchitecture,
		"model_version": "nvme.fd.v1", "feature_version": contracts.FeatureVersionNVMeHealth7DV1,
		"features": nvmeNames, "intercept": "-0x1p+1", "mean": zeros, "scale": ones, "weights": weights, "predictor_clip": "0x1.4p+5",
	})
	if err != nil {
		t.Fatal(err)
	}
	keyID, err := contracts.SigningKeyIDV1(publisher.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	rt := health.ControllerInferenceRuntime()
	man := contracts.ModelManifestV1{
		SchemaVersion: contracts.ModelManifestV1Version, ModelVersion: "nvme.fd.v1",
		ArtifactSHA256: sha256DigestHex(nvmeArtifact), Architecture: health.LogisticBaselineArchitecture,
		ParameterCount: uint32(len(nvmeNames) + 1), RuntimeName: rt.Name, RuntimeVersion: rt.Version,
		FeatureVersion: contracts.FeatureVersionNVMeHealth7DV1, Features: nvmeNames,
		Purposes: []string{contracts.ModelPurposeInference}, SigningKeyID: keyID,
	}
	msg, err := man.SigningBytes()
	if err != nil {
		t.Fatal(err)
	}
	man.Signature = hex.EncodeToString(ed25519.Sign(publisher, msg))
	baseReport, _ := buildPassingML05Report(t, man, 0.0, 2.0)
	var reportMap map[string]any
	if err := json.Unmarshal(baseReport, &reportMap); err != nil {
		t.Fatal(err)
	}
	reportMap["policy_sha256"] = health.ML05NVMePolicySHA256
	reportMap["partition_manifest_sha256"] = health.ML05NVMePartitionManifestSHA256
	reportMap["bootstrap"] = map[string]any{"unit": "device", "replicates": 2000, "seed": health.ML05NVMeBootstrapSeed, "interval": 0.95, "method": "percentile"}
	reportMap["gate"].(map[string]any)["policy_sha256"] = health.ML05NVMePolicySHA256
	reportBytes, err := json.Marshal(reportMap)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256DigestHex(reportBytes)
	writeEvalReportFile(t, evalDir, digest, reportBytes)

	actor := contracts.ModelActorV1{Issuer: "https://issuer.test", Subject: "admin:1"}
	if _, _, err := b.repo.PutModelArtifact(ctx, contracts.ModelArtifactUploadV1{
		SchemaVersion: contracts.ModelArtifactUploadV1Version, Manifest: man, Artifact: nvmeArtifact, SourceReference: "nvme:fd:1",
	}, publisher.Public().(ed25519.PublicKey), actor); err != nil {
		t.Fatal(err)
	}
	sub := contracts.ModelEvaluationSubmissionV1{
		SchemaVersion: contracts.ModelEvaluationSubmissionV1Version, ModelVersion: man.ModelVersion,
		ArtifactSHA256: man.ArtifactSHA256, Report: reportBytes, SigningKeyID: keyID,
	}
	sub.Signature = hex.EncodeToString(ed25519.Sign(publisher, sub.SigningBytes()))
	if _, _, err := b.repo.PutModelEvaluation(ctx, sub, publisher.Public().(ed25519.PublicKey), actor); err != nil {
		t.Fatal(err)
	}
	if _, err := b.repo.SetModelReference(ctx, contracts.ModelSlotCandidate, contracts.ModelReferenceRequestV1{
		SchemaVersion: contracts.ModelReferenceRequestV1Version, ModelVersion: man.ModelVersion, ArtifactSHA256: man.ArtifactSHA256,
	}, actor); err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.repo.PromoteModel(ctx, contracts.ModelPromotionRequestV1{
		SchemaVersion: contracts.ModelPromotionRequestV1Version, ModelVersion: man.ModelVersion, ArtifactSHA256: man.ArtifactSHA256, EvaluationSHA256: digest,
	}, actor); err != nil {
		t.Fatal(err)
	}

	metric := func(v float64, unit string) *contracts.MetricV2 { return &contracts.MetricV2{Value: &v, Unit: unit} }
	startDay := b.clock.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, 2).Add(12 * time.Hour)
	seq := uint64(2)
	for i := range 28 {
		at := startDay.AddDate(0, 0, i)
		hours := float64(1000 + 24*i)
		cond := &contracts.ConditionV1{
			SchemaVersion: contracts.ConditionV1Version,
			Batteries:     []contracts.BatteryConditionV1{},
			Storage: []contracts.StorageConditionV1{
				{ID: "disk-0", MediaType: "hdd", BusType: "sata", ReallocatedSectors: metric(0, "count"), PowerOnHours: metric(hours, "hours"), PendingSectors: metric(0, "count")},
				{
					ID: "disk-1", MediaType: "ssd", BusType: "nvme",
					PercentageUsed: metric(88, "percent"), AvailableSpare: metric(100, "percent"),
					MediaErrors: metric(0, "count"), UnsafeShutdowns: metric(1, "count"),
					PowerOnHours: metric(hours, "hours"), TemperatureC: metric(48, "celsius"),
					CriticalWarningFlags: metric(0x04, "bitmask"), WarningTemperatureMinutes: metric(0, "minutes"),
					CriticalTemperatureMinutes: metric(0, "minutes"), ErrorLogEntries: metric(0, "count"),
				},
			},
		}
		var refs []contracts.LogReferenceV2
		if i == 10 || i == 25 || i == 26 {
			sum := sha256.Sum256([]byte(fmt.Sprintf("nvme-fault-day-%d", i)))
			refs = []contracts.LogReferenceV2{{
				ReferenceID: fmt.Sprintf("err:%d", i),
				SHA256:      hex.EncodeToString(sum[:]),
				ByteSize:    128,
				WindowStart: at.Add(-time.Minute),
				WindowEnd:   at,
			}}
		}
		acceptTelemetrySampleWithCondition(t, b, dev, keys, seq, at, refs, cond)
		seq++
	}
	asOf := startDay.AddDate(0, 0, 27).Add(20 * time.Minute)
	b.clock.Advance(asOf.Sub(b.clock.Now()))

	cfg := HealthConfig{PublisherKey: publisher.Public().(ed25519.PublicKey), EvaluationReports: EvaluationReportDir(evalDir)}
	if _, err := b.repo.EvaluateAndRecordDeviceHealth(ctx, cfg, dev, asOf); err != nil {
		t.Fatalf("EvaluateAndRecordDeviceHealth: %v", err)
	}
	res, err := b.repo.TriggerForecastDiagnostics(ctx, dev, diagKey, workflows.Actor{Issuer: "https://issuer.test", Subject: "admin:1"})
	if err != nil {
		t.Fatalf("TriggerForecastDiagnostics: %v", err)
	}
	if len(res.Decisions) != 2 {
		t.Fatalf("expected 2 launched diagnostics (fault_recurrence + storage), got %+v", res)
	}
	byCat := map[string]contracts.ForecastDiagnosticDecisionV1{}
	for _, d := range res.Decisions {
		if d.Outcome != contracts.ForecastDiagnosticLaunched {
			t.Fatalf("expected launched outcome for %s, got %+v", d.Category, d)
		}
		byCat[d.Category] = d
	}
	if byCat["fault_recurrence"].ProbeID != contracts.DiagnosticProbeSystemErrorsV1 {
		t.Fatalf("expected fault_recurrence -> system_errors.v1, got %+v", byCat["fault_recurrence"])
	}
	storageDecision, ok := byCat["storage"]
	if !ok || storageDecision.ProbeID != contracts.DiagnosticProbeStorageHealthV1 {
		t.Fatalf("expected storage -> storage_health.v1, got %+v", storageDecision)
	}
	assignment, err := b.repo.DiagnosticAssignment(ctx, storageDecision.AssignmentID)
	if err != nil {
		t.Fatal(err)
	}
	if assignment.SignedAssignment.Arguments.ComponentID == nil || *assignment.SignedAssignment.Arguments.ComponentID != "storage:disk-1" {
		t.Fatalf("expected exact NVMe disk target storage:disk-1, got %+v", assignment.SignedAssignment.Arguments.ComponentID)
	}
}
