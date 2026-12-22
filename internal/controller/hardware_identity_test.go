package controller

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/internal/controller/auth"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

func hardwareFixture(t *testing.T) contracts.HardwareIdentityV1 {
	t.Helper()
	data, err := os.ReadFile("../../packages/contracts/fixtures/hardware-identity/valid.json")
	if err != nil {
		t.Fatal(err)
	}
	h, err := contracts.DecodeHardwareIdentityV1(data)
	if err != nil {
		t.Fatal(err)
	}
	return h
}
func postHardware(server *http.Server, peer string, data []byte) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/v1/hardware-identity", bytes.NewReader(data))
	r.Header.Set("Content-Type", "application/json")
	r = r.WithContext(context.WithValue(r.Context(), meshPeerContextKey{}, peer))
	w := httptest.NewRecorder()
	server.Handler.ServeHTTP(w, r)
	return w
}

type failingHardwareRepo struct{ meshTestRepository }

func (*failingHardwareRepo) AcceptHardwareIdentity(context.Context, string, contracts.HardwareIdentityV1) error {
	return errors.New("private repository failure")
}

func TestHardwareLogsAndErrors(t *testing.T) {
	var logs bytes.Buffer
	repo := &failingHardwareRepo{meshTestRepository{binding: DeviceNetworkBinding{DeviceID: "device:one", NetworkPublicKey: "peer"}}}
	server := newMeshTestServer(t, MeshConfig{Repository: repo, Node: &meshTestNode{}, Logger: slog.New(slog.NewTextHandler(&logs, nil))})
	data, _ := hardwareFixture(t).Canonical()
	for _, tc := range []struct {
		body []byte
		want int
	}{{data, 503}, {bytes.Replace(data, []byte("board_serial"), []byte("TEST-123"), 1), 400}} {
		w := postHardware(server, "peer", tc.body)
		if w.Code != tc.want || strings.Contains(w.Body.String()+logs.String(), "TEST-") || strings.Contains(w.Body.String(), "private repository failure") {
			t.Fatal("unsafe hardware error handling")
		}
	}
}

func TestHardwareIdentityHistory(t *testing.T) {
	b := newEnrollmentTestBed(t)
	d := enrollMeshTestDevice(t, b, "device:parts")
	server := newMeshTestServer(t, MeshConfig{Repository: b.repo, Node: &meshTestNode{}})
	h := hardwareFixture(t)
	send := func(status int) {
		t.Helper()
		data, err := h.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		if got := postHardware(server, d.peer, data).Code; got != status {
			t.Fatalf("POST got %d want %d", got, status)
		}
	}
	history := func(want string) {
		t.Helper()
		var actual string
		if err := b.db.QueryRow(`SELECT string_agg(kind,',' ORDER BY change_id) FROM hardware_changes WHERE device_id=$1`, d.id).Scan(&actual); err != nil || actual != want {
			t.Fatalf("history %q want %q", actual, want)
		}
	}
	start := b.clock.Now()
	send(204)
	b.clock.Advance(time.Second)
	send(204)
	history("installed")
	var received time.Time
	if b.db.QueryRow("SELECT received_at FROM hardware_identity WHERE device_id=$1", d.id).Scan(&received) != nil || !received.Equal(start) {
		t.Fatal("repeat advanced timestamp")
	}
	h.Components[0].Serial = contracts.HardwareSerial{Reason: "not_collected"}
	send(204)
	disk := h.Components[0]
	h.Components = []contracts.HardwarePart{}
	h.IncompleteTypes = append(h.IncompleteTypes, "storage")
	send(204)
	history("installed")
	if changed, err := b.repo.HardwareChangedSince(t.Context(), d.id, time.Time{}); err != nil || changed {
		t.Fatal("false positive change")
	}
	disk.Serial = contracts.NewHardwareSerial("fixture-swap")
	h.Components = []contracts.HardwarePart{disk}
	h.IncompleteTypes = []string{}
	send(204)
	send(204)
	history("installed,replaced")
	if changed, err := b.repo.HardwareChangedSince(t.Context(), d.id, start); err != nil || !changed {
		t.Fatal("missing swap")
	}
	h.Components = []contracts.HardwarePart{}
	send(204)
	history("installed,replaced,removed")
	if _, _, err := b.repo.RevokeDevice(t.Context(), revocationRequest(d.id, "incident:11"), "https://id.example.test", "admin:rev"); err != nil {
		t.Fatal(err)
	}
	send(403)
	if !errors.Is(b.repo.AcceptHardwareIdentity(t.Context(), d.id, h), errHardwareDenied) {
		t.Fatal("storage allowed revoked device")
	}
}

func TestHardwareIdentityConsole(t *testing.T) {
	b := newEnrollmentTestBed(t)
	d := enrollMeshTestDevice(t, b, "device:console")
	h := hardwareFixture(t)
	h.System.BoardSerial = contracts.NewHardwareSerial("TEST-board")
	h.System.ChassisSerial = contracts.NewHardwareSerial("TEST-chassis")
	h.Components[0].Manufacturer = "TEST-456"
	if err := b.repo.AcceptHardwareIdentity(t.Context(), d.id, h); err != nil {
		t.Fatal(err)
	}
	viewer, _ := b.addSession(t, "viewer:hardware", auth.RoleViewer, 0)
	for _, tc := range []struct {
		session string
		admin   bool
	}{{viewer, false}, {b.session, true}} {
		req := httptest.NewRequest("GET", "/console/api/hardware-identity?device_id="+d.id, nil)
		req.AddCookie(&http.Cookie{Name: "__Host-device-audit-session", Value: tc.session})
		w := httptest.NewRecorder()
		b.handler.ServeHTTP(w, req)
		body := w.Body.String()
		if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(body, "SSD") || !strings.Contains(body, "installed") || strings.Contains(body, `"serials_withheld":true`) == tc.admin {
			t.Fatal("incorrect hardware response")
		}
		for _, v := range []string{"TEST-123", "TEST-456", "TEST-board", "TEST-chassis"} {
			if strings.Contains(body, v) != tc.admin || strings.Contains(b.logs.String(), v) {
				t.Fatal("incorrect serial disclosure")
			}
		}
	}
}
