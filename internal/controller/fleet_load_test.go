package controller

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/internal/controller/auth"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"golang.org/x/crypto/nacl/box"
)

// OPS05 #144: reproducible fleet load scenarios against real PostgreSQL.
//
// The harness drives the controller's real HTTP handlers (device enrollment on
// the API listener, evidence on the mesh listener, console reads) from
// in-process goroutines. The "devices" are synthetic: they hold real Ed25519
// keys and sign real envelopes, but they sense nothing. The numbers therefore
// bound what the controller and its database can absorb on the recorded
// hardware. They say nothing about what an endpoint can sense, how a Windows
// collector behaves, or how the WireGuard transport performs (see
// docs/operations/capacity-limits.md).
//
// Run it with `make fleet-load`. It is skipped unless DEVICE_AUDIT_FLEET_LOAD=1
// and TEST_DATABASE_URL are set. FLEET_LOAD_PROFILE selects "ci" (default,
// seconds) or "full" (minutes). FLEET_LOAD_REPORT names a JSON report file.
//
// The assertions are invariants, never timing thresholds: an overloaded or
// slow shared runner must not fail the build, but a lost, duplicated or
// unbounded request always does.

type loadProfile struct {
	Name string `json:"name"`
	// Devices is the fleet enrolled in stage 1, in four equal chunks.
	Devices int `json:"devices"`
	// Samples is the evidence envelopes each device sends in stage 2.
	Samples int `json:"samples_per_device"`
	// FleetPageRequests are repeated at each fleet-size checkpoint.
	FleetPageRequests int `json:"fleet_page_requests_per_checkpoint"`
	// HistoryRequests are issued in each history scenario.
	HistoryRequests int `json:"history_requests"`
	// HistorySamples are stored for the one device the history scenarios read.
	HistorySamples int `json:"history_samples"`
}

func loadProfileFor(name string) (loadProfile, bool) {
	switch name {
	case "", "ci":
		return loadProfile{Name: "ci", Devices: 40, Samples: 6, FleetPageRequests: 10, HistoryRequests: 60, HistorySamples: 250}, true
	case "full":
		return loadProfile{Name: "full", Devices: 800, Samples: 24, FleetPageRequests: 30, HistoryRequests: 400, HistorySamples: 3000}, true
	}
	return loadProfile{}, false
}

// loadTight is the deliberately small limiter used to force overload so that
// refusals, the bounded queue and recovery are observable on any hardware.
var loadTight = map[string]AdmissionConfig{
	AdmissionEvidence:   {Class: AdmissionEvidence, MaxInFlight: 2, MaxQueue: 4, MaxWait: 150 * time.Millisecond},
	AdmissionEnrollment: {Class: AdmissionEnrollment, MaxInFlight: 2, MaxQueue: 4, MaxWait: 150 * time.Millisecond},
	AdmissionQuery:      {Class: AdmissionQuery, MaxInFlight: 1, MaxQueue: 2, MaxWait: 100 * time.Millisecond},
}

type loadLatency struct {
	Requests   int     `json:"requests"`
	OK         int     `json:"ok"`
	Refused    int     `json:"refused_503"`
	Other      int     `json:"other"`
	Retries    int     `json:"retries,omitempty"`
	WallMillis float64 `json:"wall_ms"`
	PerSecond  float64 `json:"ok_per_second"`
	P50        float64 `json:"p50_ms"`
	P95        float64 `json:"p95_ms"`
	P99        float64 `json:"p99_ms"`
	Max        float64 `json:"max_ms"`
}

type loadRecorder struct {
	mu                          sync.Mutex
	lat                         []time.Duration
	ok, refused, other, retries int
}

func (r *loadRecorder) add(code int, d time.Duration, retry bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lat = append(r.lat, d)
	switch {
	case code >= 200 && code < 300:
		r.ok++
	case code == http.StatusServiceUnavailable:
		r.refused++
	default:
		r.other++
	}
	if retry {
		r.retries++
	}
}

func (r *loadRecorder) summary(wall time.Duration) loadLatency {
	r.mu.Lock()
	defer r.mu.Unlock()
	sorted := append([]time.Duration(nil), r.lat...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	at := func(q float64) float64 {
		if len(sorted) == 0 {
			return 0
		}
		return float64(sorted[min(len(sorted)-1, int(q*float64(len(sorted))))].Microseconds()) / 1000
	}
	out := loadLatency{Requests: len(sorted), OK: r.ok, Refused: r.refused, Other: r.other, Retries: r.retries,
		WallMillis: float64(wall.Microseconds()) / 1000, P50: at(0.50), P95: at(0.95), P99: at(0.99), Max: at(1)}
	if wall > 0 {
		out.PerSecond = float64(r.ok) / wall.Seconds()
	}
	return out
}

// runLoad runs n jobs on the given number of workers and returns the wall time.
func runLoad(workers, n int, job func(i int)) time.Duration {
	var next atomic.Int64
	var wg sync.WaitGroup
	start := time.Now()
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(next.Add(1)) - 1
				if i >= n {
					return
				}
				job(i)
			}
		}()
	}
	wg.Wait()
	return time.Since(start)
}

type loadStageReport struct {
	Name    string `json:"name"`
	Workers int    `json:"workers"`
	// Limiter is the limiter configuration in force, or nil when none.
	Limiter  *AdmissionStats `json:"limiter,omitempty"`
	Latency  loadLatency     `json:"latency"`
	Findings []string        `json:"findings,omitempty"`
}

type loadReport struct {
	Profile   loadProfile `json:"profile"`
	Generated string      `json:"generated_at"`
	Hardware  struct {
		OS, Arch   string
		CPUs       int
		GoVersion  string
		Postgres   string
		DBPool     int    `json:"database_pool"`
		Transport  string `json:"transport"`
		Disclaimer string `json:"disclaimer"`
	} `json:"environment"`
	Defaults map[string]AdmissionConfig `json:"default_admission"`
	Tight    map[string]AdmissionConfig `json:"overload_admission"`
	Stages   []loadStageReport          `json:"stages"`
	Fleet    []loadFleetPoint           `json:"fleet_page_by_fleet_size"`
	Storage  loadStorage                `json:"storage"`
}

type loadFleetPoint struct {
	Devices int         `json:"devices"`
	Latency loadLatency `json:"latency"`
}

type loadStorage struct {
	Samples            int              `json:"samples"`
	Devices            int              `json:"devices"`
	TableBytes         map[string]int64 `json:"table_total_bytes"`
	BytesPerSample     float64          `json:"bytes_per_sample"`
	BytesPerDeviceBase float64          `json:"bytes_per_enrolled_device"`
	Note               string           `json:"note"`
}

type loadDevice struct {
	meshTestDevice
	envelopes []contracts.EvidenceEnvelopeV1
}

type loadEnrollJob struct {
	token contractsToken
	keys  enrollmentKeys
}

type contractsToken = contracts.BootstrapTokenV1

func loadClient(s *httptest.Server) *http.Client {
	c := *s.Client() // a copy: workers must not write the shared client
	c.Timeout = 30 * time.Second
	return &c
}

// loadRetry sends request until it is not refused with 503, as the endpoint's
// spool does. It records every attempt. A refusal must carry Retry-After.
func loadRetry(rec *loadRecorder, attempts int, do func() (int, http.Header, []byte, error)) (int, []byte, error) {
	for attempt := 0; attempt < attempts; attempt++ {
		start := time.Now()
		code, header, body, err := do()
		if err != nil {
			return 0, nil, err
		}
		rec.add(code, time.Since(start), attempt > 0)
		if code != http.StatusServiceUnavailable {
			return code, body, nil
		}
		if header.Get("Retry-After") == "" {
			return code, body, fmt.Errorf("503 without Retry-After")
		}
		time.Sleep(time.Duration(5+attempt) * time.Millisecond) // the test shortens the 1s production floor
	}
	return http.StatusServiceUnavailable, nil, fmt.Errorf("still refused after %d attempts", attempts)
}

func loadPost(client *http.Client, target string, body any, headers map[string]string) (int, http.Header, []byte, error) {
	encoded, err := json.Marshal(body)
	if err != nil {
		return 0, nil, nil, err
	}
	request, err := http.NewRequest(http.MethodPost, target, bytes.NewReader(encoded))
	if err != nil {
		return 0, nil, nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		request.Header.Set(k, v)
	}
	return loadDo(client, request)
}

func loadDo(client *http.Client, request *http.Request) (int, http.Header, []byte, error) {
	response, err := client.Do(request)
	if err != nil {
		return 0, nil, nil, err
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	return response.StatusCode, response.Header, data, err
}

// loadEnroll runs one device's challenge and admission through the limiter.
func loadEnroll(rec *loadRecorder, client *http.Client, base string, clock *enrollmentClock, job loadEnrollJob) error {
	token, keys := job.token, job.keys
	start := contracts.EnrollmentStartV1{SchemaVersion: contracts.EnrollmentStartV1Version, DeploymentID: token.DeploymentID, DeviceID: token.DeviceID, PublicKey: hex.EncodeToString(keys.signing.Public().(ed25519.PublicKey)), NetworkPublicKey: hex.EncodeToString(keys.networkPublic[:])}
	auth := map[string]string{"Authorization": "Bearer " + token.Token}
	code, body, err := loadRetry(rec, 400, func() (int, http.Header, []byte, error) {
		return loadPost(client, base+"/v1/enrollment/challenges", start, auth)
	})
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("challenge %s: status=%d err=%v", token.DeviceID, code, err)
	}
	var challenge contracts.EnrollmentChallengeV1
	if err := json.Unmarshal(body, &challenge); err != nil {
		return err
	}
	request, err := loadAdmission(clock, challenge, keys)
	if err != nil {
		return err
	}
	code, body, err = loadRetry(rec, 400, func() (int, http.Header, []byte, error) {
		return loadPost(client, base+"/v1/enrollment", request, auth)
	})
	if err != nil || code != http.StatusCreated {
		return fmt.Errorf("admission %s: status=%d err=%v body=%s", token.DeviceID, code, err, body)
	}
	return nil
}

func loadAdmission(clock *enrollmentClock, challenge contracts.EnrollmentChallengeV1, keys enrollmentKeys) (contracts.EnrollmentAdmissionV1, error) {
	var request contracts.EnrollmentAdmissionV1
	sealed, err := base64.StdEncoding.DecodeString(challenge.NetworkChallenge)
	if err != nil {
		return request, err
	}
	proof, ok := box.OpenAnonymous(nil, sealed, keys.networkPublic, keys.networkPrivate)
	if !ok {
		return request, fmt.Errorf("network challenge did not decrypt")
	}
	request = contracts.EnrollmentAdmissionV1{SchemaVersion: contracts.EnrollmentAdmissionV1Version, Enrollment: contracts.EnrollmentEnvelopeV1{EnvelopeHeaderV1: contracts.EnvelopeHeaderV1{SchemaVersion: contracts.EnrollmentV1Version, DeploymentID: challenge.DeploymentID, DeviceID: challenge.DeviceID, SigningKeyID: challenge.SigningKeyID, Sequence: 1, IssuedAt: clock.Now().Format(time.RFC3339), ExpiresAt: challenge.ExpiresAt}, PublicKey: hex.EncodeToString(keys.signing.Public().(ed25519.PublicKey)), ChallengeID: challenge.ChallengeID}, NetworkPublicKey: challenge.NetworkPublicKey, NetworkProof: hex.EncodeToString(proof)}
	inner, err := request.Enrollment.SigningBytes()
	if err != nil {
		return request, err
	}
	request.Enrollment.Signature = hex.EncodeToString(ed25519.Sign(keys.signing, inner))
	outer, err := request.SigningBytes()
	if err != nil {
		return request, err
	}
	request.Signature = hex.EncodeToString(ed25519.Sign(keys.signing, outer))
	return request, nil
}

// loadTelemetry returns the valid telemetry fixture, read once.
func loadTelemetry(t *testing.T) contracts.TelemetryV2 {
	t.Helper()
	var telemetry contracts.TelemetryV2
	if err := json.Unmarshal(meshTestTelemetry(t, "device:template", time.Unix(0, 0).UTC()), &telemetry); err != nil {
		t.Fatal(err)
	}
	return telemetry
}

func loadEnvelope(template contracts.TelemetryV2, deployment string, d meshTestDevice, sequence uint64, issued, collected time.Time) (contracts.EvidenceEnvelopeV1, error) {
	telemetry := template
	telemetry.DeviceID, telemetry.CollectedAt = d.id, collected
	payload, err := json.Marshal(telemetry)
	if err != nil {
		return contracts.EvidenceEnvelopeV1{}, err
	}
	e := contracts.EvidenceEnvelopeV1{EnvelopeHeaderV1: contracts.EnvelopeHeaderV1{SchemaVersion: contracts.EvidenceEnvelopeV1Version, DeploymentID: deployment, DeviceID: d.id, SigningKeyID: d.keyID, Sequence: sequence, IssuedAt: issued.Format(time.RFC3339), ExpiresAt: issued.Add(time.Hour).Format(time.RFC3339)}, PayloadSchemaVersion: contracts.TelemetryV2Version}
	digest := sha256.Sum256(payload)
	e.PayloadBase64, e.PayloadSHA256 = base64.StdEncoding.EncodeToString(payload), hex.EncodeToString(digest[:])
	message, err := e.SigningBytes()
	if err != nil {
		return e, err
	}
	e.Signature = hex.EncodeToString(ed25519.Sign(d.signing, message))
	return e, nil
}

// loadMeshServer serves the real mesh handler over HTTP. The tunnel identifies
// the peer in production; here the peer travels in a header the test controls.
func loadMeshServer(t *testing.T, b *enrollmentTestBed, limiter *AdmissionLimiter) *httptest.Server {
	t.Helper()
	mesh, err := MeshHTTPServer(MeshConfig{Node: &meshTestNode{}, Repository: b.repo, AcknowledgementKey: meshTestAckKey, Logger: slog.New(slog.DiscardHandler), Now: b.clock.Now, EvidenceAdmission: limiter})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := context.WithValue(r.Context(), meshPeerContextKey{}, r.Header.Get("X-Load-Peer"))
		mesh.Handler.ServeHTTP(w, r.WithContext(ctx))
	}))
	t.Cleanup(server.Close)
	return server
}

func loadAPIServer(t *testing.T, b *enrollmentTestBed, enroll, query *AdmissionLimiter) *httptest.Server {
	t.Helper()
	enrollment, err := NewEnrollmentService(b.repo, b.admin)
	if err != nil {
		t.Fatal(err)
	}
	state, err := NewDeviceStateService(b.repo, b.admin)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(NewAPI(Config{MaxDevices: 1, Auth: b.admin, Enrollment: enrollment, DeviceState: state, EnrollmentAdmission: enroll, QueryAdmission: query}).Handler())
	t.Cleanup(server.Close)
	return server
}

func loadLimiter(t *testing.T, cfg AdmissionConfig) *AdmissionLimiter {
	t.Helper()
	l, err := NewAdmissionLimiter(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func (r *loadReport) stage(name string, workers int, l *AdmissionLimiter, rec *loadRecorder, wall time.Duration, findings ...string) {
	s := loadStageReport{Name: name, Workers: workers, Latency: rec.summary(wall), Findings: findings}
	if stats, ok := l.Stats(); ok {
		s.Limiter = &stats
	}
	r.Stages = append(r.Stages, s)
}

// loadCheckLimiter asserts the limiter's own books against what clients saw.
func loadCheckLimiter(t *testing.T, name string, l *AdmissionLimiter, rec *loadRecorder, cfg AdmissionConfig) {
	t.Helper()
	s, _ := l.Stats()
	rec.mu.Lock()
	refused, handled := rec.refused, rec.ok+rec.other
	rec.mu.Unlock()
	if s.PeakInFlight > cfg.MaxInFlight || s.PeakQueued > cfg.MaxQueue {
		t.Fatalf("%s: limiter exceeded its bounds: %+v", name, s)
	}
	if got := int(s.Rejected()); got != refused {
		t.Fatalf("%s: limiter counted %d refusals, clients saw %d", name, got, refused)
	}
	if int(s.Admitted) != handled {
		t.Fatalf("%s: limiter admitted %d, clients got %d handled answers", name, s.Admitted, handled)
	}
	if s.InFlight != 0 || s.Queued != 0 {
		t.Fatalf("%s: limiter did not drain: %+v", name, s)
	}
}

func TestFleetLoad(t *testing.T) {
	if os.Getenv("DEVICE_AUDIT_FLEET_LOAD") != "1" {
		t.Skip("set DEVICE_AUDIT_FLEET_LOAD=1 to run the fleet load scenarios (make fleet-load)")
	}
	profile, ok := loadProfileFor(os.Getenv("FLEET_LOAD_PROFILE"))
	if !ok {
		t.Fatalf("unknown FLEET_LOAD_PROFILE %q", os.Getenv("FLEET_LOAD_PROFILE"))
	}
	b := newEnrollmentTestBed(t)
	report := &loadReport{Profile: profile, Generated: time.Now().UTC().Format(time.RFC3339), Defaults: map[string]AdmissionConfig{}, Tight: loadTight}
	for _, class := range AdmissionClasses {
		report.Defaults[class] = DefaultAdmission(class)
	}
	report.Hardware.OS, report.Hardware.Arch, report.Hardware.CPUs, report.Hardware.GoVersion = runtime.GOOS, runtime.GOARCH, runtime.NumCPU(), runtime.Version()
	report.Hardware.DBPool = b.db.Stats().MaxOpenConnections
	report.Hardware.Transport = "in-process HTTP and HTTPS over loopback; no WireGuard tunnel, no real endpoints"
	report.Hardware.Disclaimer = "Load-generator evidence only. Synthetic devices sign real envelopes but sense nothing; this is not a measurement of endpoint sensing capability."
	_ = b.db.QueryRow(`SELECT version()`).Scan(&report.Hardware.Postgres)

	// Stage 1: enroll the fleet in four chunks. Odd chunks run inside the
	// default limits; even chunks run against the tight limiter to force
	// overload. A fleet-page checkpoint follows every chunk.
	chunk := profile.Devices / 4
	type enrolled struct {
		meshTestDevice
		keys enrollmentKeys
	}
	all := make([]enrolled, 0, profile.Devices)
	viewer, _ := b.addSession(t, "viewer:load", auth.RoleViewer, 0)
	defaultEnroll := loadLimiter(t, DefaultAdmission(AdmissionEnrollment))
	_ = defaultEnroll
	defaultQuery := loadLimiter(t, DefaultAdmission(AdmissionQuery))
	fleetCheckpoint := func(api *httptest.Server, size int) {
		rec := &loadRecorder{}
		target := api.URL + "/console/api/fleet/devices?deployment_id=" + url.QueryEscape(b.repo.deploymentID) + "&limit=100"
		client := loadClient(api)
		for range profile.FleetPageRequests {
			request, _ := http.NewRequest(http.MethodGet, target, nil)
			request.Header.Set("Cookie", "__Host-device-audit-session="+viewer)
			start := time.Now()
			code, _, _, err := loadDo(client, request)
			if err != nil || code != http.StatusOK {
				t.Fatalf("fleet page at %d devices: status=%d err=%v", size, code, err)
			}
			rec.add(code, time.Since(start), false)
		}
		report.Fleet = append(report.Fleet, loadFleetPoint{Devices: size, Latency: rec.summary(0)})
	}
	for c := 0; c < 4; c++ {
		jobs := make([]loadEnrollJob, 0, chunk)
		for i := 0; i < chunk; i++ {
			id := fmt.Sprintf("device:load-%04d", c*chunk+i)
			jobs = append(jobs, loadEnrollJob{token: b.issue(t, id), keys: newEnrollmentKeys(t)})
		}
		overload := c%2 == 1
		limiter, cfg, workers, name := loadLimiter(t, DefaultAdmission(AdmissionEnrollment)), DefaultAdmission(AdmissionEnrollment), cfgWorkers(DefaultAdmission(AdmissionEnrollment)), "enrollment within default limits"
		if overload {
			cfg = loadTight[AdmissionEnrollment]
			limiter, workers, name = loadLimiter(t, cfg), 24, "enrollment overload (tight limiter)"
		}
		api := loadAPIServer(t, b, limiter, defaultQuery)
		rec := &loadRecorder{}
		var failures atomic.Int64
		wall := runLoad(workers, len(jobs), func(i int) {
			if err := loadEnroll(rec, loadClient(api), api.URL, b.clock, jobs[i]); err != nil {
				failures.Add(1)
				t.Errorf("%v", err)
			}
		})
		if failures.Load() != 0 {
			t.FailNow()
		}
		if overload {
			if s, _ := limiter.Stats(); s.Rejected() == 0 {
				t.Fatalf("%s: the tight limiter never refused; the scenario did not reach overload", name)
			}
		}
		loadCheckLimiter(t, name, limiter, rec, cfg)
		report.stage(fmt.Sprintf("%s (chunk %d of 4, %d devices)", name, c+1, len(jobs)), workers, limiter, rec, wall)
		for _, job := range jobs {
			var d enrolled
			d.id, d.keys = job.token.DeviceID, job.keys
			all = append(all, d)
		}
		fleetCheckpoint(api, len(all))
	}
	var enrolledRows int
	if err := b.db.QueryRow(`SELECT count(*) FROM device_enrollments`).Scan(&enrolledRows); err != nil || enrolledRows != profile.Devices {
		t.Fatalf("enrolled %d devices, want %d (err=%v)", enrolledRows, profile.Devices, err)
	}
	// Recover each device's registered key id and network key from its admission.
	devices := make([]loadDevice, len(all))
	for i, d := range all {
		var keyID string
		if err := b.db.QueryRow(`SELECT signing_key_id FROM device_enrollments WHERE device_id=$1`, d.id).Scan(&keyID); err != nil {
			t.Fatal(err)
		}
		devices[i].meshTestDevice = meshTestDevice{id: d.id, keyID: keyID, peer: hex.EncodeToString(d.keys.networkPublic[:]), signing: d.keys.signing}
	}

	// Stage 2: evidence ingestion. The first half of the fleet runs inside the
	// default limits, the second half against the tight limiter.
	template := loadTelemetry(t)
	now := b.clock.Now()
	for i := range devices {
		samples := profile.Samples
		if i == 0 {
			samples = max(samples, profile.HistorySamples)
		}
		for s := 0; s < samples; s++ {
			collected := now.Add(-time.Duration(samples-s) * 10 * time.Second)
			e, err := loadEnvelope(template, b.repo.deploymentID, devices[i].meshTestDevice, contracts.FirstEvidenceSequenceV1+uint64(s), now, collected)
			if err != nil {
				t.Fatal(err)
			}
			devices[i].envelopes = append(devices[i].envelopes, e)
		}
	}
	half := len(devices) / 2
	ingest := func(name string, group []loadDevice, cfg AdmissionConfig, workers int, mustRefuse bool) {
		limiter := loadLimiter(t, cfg)
		server := loadMeshServer(t, b, limiter)
		rec := &loadRecorder{}
		var failures atomic.Int64
		sent := atomic.Int64{}
		wall := runLoad(workers, len(group), func(i int) {
			d, client := group[i], server.Client()
			for _, e := range d.envelopes {
				code, body, err := loadRetry(rec, 400, func() (int, http.Header, []byte, error) {
					return loadPostWithPeer(client, server.URL+"/v1/evidence", e, d.peer)
				})
				if err != nil || code != http.StatusOK {
					failures.Add(1)
					t.Errorf("evidence %s sequence %d: status=%d err=%v body=%s", d.id, e.Sequence, code, err, body)
					return
				}
				var ack contracts.AcknowledgementV1
				if json.Unmarshal(body, &ack) != nil || ack.VerifyForEvidence(meshTestAckKey.Public().(ed25519.PublicKey), e) != nil || ack.Status != "accepted" {
					failures.Add(1)
					t.Errorf("evidence %s sequence %d: acknowledgement is not a valid signed acceptance", d.id, e.Sequence)
					return
				}
				sent.Add(1)
			}
		})
		if failures.Load() != 0 {
			t.FailNow()
		}
		if mustRefuse {
			if s, _ := limiter.Stats(); s.Rejected() == 0 {
				t.Fatalf("%s: the tight limiter never refused; the scenario did not reach overload", name)
			}
		}
		loadCheckLimiter(t, name, limiter, rec, cfg)
		report.stage(name, workers, limiter, rec, wall)
		// No loss, no duplicate: every device holds exactly its sequences.
		for _, d := range group {
			var mark uint64
			var stored int
			if err := b.db.QueryRow(`SELECT last_sequence FROM device_enrollments WHERE device_id=$1`, d.id).Scan(&mark); err != nil {
				t.Fatal(err)
			}
			if err := b.db.QueryRow(`SELECT count(*) FROM device_evidence WHERE device_id=$1`, d.id).Scan(&stored); err != nil {
				t.Fatal(err)
			}
			if want := len(d.envelopes); mark != contracts.FirstEvidenceSequenceV1+uint64(want)-1 || stored != want {
				t.Fatalf("%s: %s lost or duplicated evidence: mark=%d stored=%d want=%d", name, d.id, mark, stored, want)
			}
		}
	}
	ingest("evidence within default limits", devices[:half], DefaultAdmission(AdmissionEvidence), DefaultAdmission(AdmissionEvidence).MaxInFlight, false)
	ingest("evidence overload (tight limiter)", devices[half:], loadTight[AdmissionEvidence], 32, true)

	// Stage 3: history reads of the one device with the longest history.
	target := devices[0]
	historyURL := func(base, after string) string {
		q := url.Values{"deployment_id": {b.repo.deploymentID}, "from": {now.Add(-24 * time.Hour).Format(time.RFC3339)}, "to": {now.Add(time.Minute).Format(time.RFC3339)}, "limit": {"100"}}
		if after != "" {
			q.Set("after", after)
		}
		return base + "/console/api/devices/" + url.PathEscape(target.id) + "/history?" + q.Encode()
	}
	pageThrough := func(client *http.Client, base string) (int, error) {
		total, after := 0, ""
		for {
			request, _ := http.NewRequest(http.MethodGet, historyURL(base, after), nil)
			request.Header.Set("Cookie", "__Host-device-audit-session="+viewer)
			code, _, body, err := loadDo(client, request)
			if err != nil || code != http.StatusOK {
				return total, fmt.Errorf("history page: status=%d err=%v", code, err)
			}
			var page contracts.TelemetryHistoryV1
			if err := json.Unmarshal(body, &page); err != nil {
				return total, err
			}
			if len(page.Samples) > contracts.TelemetryHistoryPageMaxV1 {
				return total, fmt.Errorf("history page holds %d samples, above the bound %d", len(page.Samples), contracts.TelemetryHistoryPageMaxV1)
			}
			total += len(page.Samples)
			if page.NextAfter == nil {
				return total, nil
			}
			after = *page.NextAfter
		}
	}
	history := func(name string, cfg AdmissionConfig, workers int, mustRefuse bool) {
		limiter := loadLimiter(t, cfg)
		api := loadAPIServer(t, b, defaultEnroll, limiter)
		client := loadClient(api)
		rec := &loadRecorder{}
		var failures atomic.Int64
		want := len(target.envelopes)
		wall := runLoad(workers, profile.HistoryRequests, func(int) {
			code, _, body, err := historyDo(client, historyURL(api.URL, ""), viewer, rec)
			if err != nil || (code != http.StatusOK && code != http.StatusServiceUnavailable) {
				failures.Add(1)
				t.Errorf("history: status=%d err=%v body=%s", code, err, body)
			}
		})
		if failures.Load() != 0 {
			t.FailNow()
		}
		if mustRefuse {
			if s, _ := limiter.Stats(); s.Rejected() == 0 {
				t.Fatalf("%s: the tight limiter never refused", name)
			}
		}
		loadCheckLimiter(t, name, limiter, rec, cfg)
		// After the burst a client still reads the complete history, in bounded pages.
		total, err := pageThrough(client, api.URL)
		if err != nil || total != want {
			t.Fatalf("%s: paged history returned %d samples, want %d (err=%v)", name, total, want, err)
		}
		report.stage(name, workers, limiter, rec, wall)
	}
	history("history reads within default limits", DefaultAdmission(AdmissionQuery), DefaultAdmission(AdmissionQuery).MaxInFlight, false)
	history("history reads overload (tight limiter)", loadTight[AdmissionQuery], 24, true)

	// Stage 4: storage footprint.
	st := loadStorage{TableBytes: map[string]int64{}, Devices: profile.Devices}
	for _, table := range []string{"device_evidence", "telemetry_samples", "device_enrollments", "device_network_bindings", "bootstrap_tokens", "enrollment_challenges"} {
		var size int64
		if err := b.db.QueryRow(`SELECT pg_total_relation_size($1::regclass)`, table).Scan(&size); err != nil {
			t.Fatal(err)
		}
		st.TableBytes[table] = size
	}
	if err := b.db.QueryRow(`SELECT count(*) FROM device_evidence`).Scan(&st.Samples); err != nil {
		t.Fatal(err)
	}
	if st.Samples > 0 {
		st.BytesPerSample = float64(st.TableBytes["device_evidence"]) / float64(st.Samples)
	}
	st.BytesPerDeviceBase = float64(st.TableBytes["device_enrollments"]+st.TableBytes["device_network_bindings"]) / float64(profile.Devices)
	st.Note = "Bytes include heap, indexes and TOAST of a freshly loaded table (no bloat, no WAL). telemetry samples and device evidence have no retention: storage grows without bound until the retention follow-up lands."
	report.Storage = st

	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if path := os.Getenv("FLEET_LOAD_REPORT"); path != "" {
		if err := os.WriteFile(path, append(data, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("fleet load report (%s profile):\n%s", profile.Name, data)
}

func cfgWorkers(cfg AdmissionConfig) int { return cfg.MaxInFlight }

func loadPostWithPeer(client *http.Client, target string, body any, peer string) (int, http.Header, []byte, error) {
	return loadPost(client, target, body, map[string]string{"X-Load-Peer": peer})
}

func historyDo(client *http.Client, target, session string, rec *loadRecorder) (int, http.Header, []byte, error) {
	request, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		return 0, nil, nil, err
	}
	request.Header.Set("Cookie", "__Host-device-audit-session="+session)
	start := time.Now()
	code, header, body, err := loadDo(client, request)
	if err == nil {
		rec.add(code, time.Since(start), false)
	}
	return code, header, body, err
}
