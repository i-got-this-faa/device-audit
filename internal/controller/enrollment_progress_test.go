package controller

import (
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

func TestEnrollmentProgress(t *testing.T) {
	b := newEnrollmentTestBed(t)
	service, err := NewEnrollmentService(b.repo, b.admin)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	service.Register(mux)
	check := func(mesh, reported bool) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "https://console.example.test/admin/enrollment-progress", nil)
		req.Header.Set("Cookie", b.adminHeaders()["Cookie"])
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		want := map[string]bool{"mesh_configured": mesh, "endpoint_reported": reported}
		var got map[string]bool
		if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(w.Body.Bytes(), &got) != nil || !maps.Equal(got, want) {
			t.Fatalf("unexpected enrollment progress (HTTP %d), want mesh=%t reported=%t", w.Code, mesh, reported)
		}
	}
	check(false, false)
	status, data := b.do(t, http.MethodGet, "/admin/enrollment-installers", nil, b.adminHeaders())
	var list contracts.EnrollmentInstallerListV1
	if status != http.StatusOK || json.Unmarshal(data, &list) != nil || list.Validate() != nil || len(list.Installers) != 0 {
		t.Fatal("new deployment must return an empty installer list")
	}
	service.meshDelivery = &contracts.MeshDeliveryConfigV1{MeshAddress: "must-never-be-returned"}
	check(true, false)
	token := b.issue(t, "device:progress")
	keys := newEnrollmentKeys(t)
	service.meshDelivery = nil
	b.submit(t, token, admissionForChallenge(t, b.clock, b.challenge(t, token, keys), keys), http.StatusCreated)
	for i, source := range []string{"fixture", "endpoint"} {
		seq := i + 2
		if _, err := b.db.Exec(`INSERT INTO device_evidence (deployment_id,device_id,sequence,envelope,payload_bytes,request_sha256,collected_at,received_at)
			VALUES ($1,'device:progress',$2,'{}',$3,decode(repeat('ab',32),'hex'),now(),now())`, b.repo.deploymentID, seq, []byte(`{"source":"`+source+`"}`)); err != nil {
			t.Fatal(err)
		}
		if _, err := b.db.Exec(`UPDATE device_enrollments SET last_sequence=$1 WHERE device_id='device:progress'`, seq); err != nil {
			t.Fatal(err)
		}
		check(false, source == "endpoint")
	}

	// An unreadable report must not turn into a prompt to install again.
	if _, err := b.db.Exec("ALTER TABLE device_evidence RENAME TO unavailable_evidence"); err != nil {
		t.Fatal(err)
	}
	if status, _ := b.do(t, http.MethodGet, "/admin/enrollment-progress", nil, b.adminHeaders()); status != http.StatusServiceUnavailable {
		t.Fatalf("unavailable evidence returned HTTP %d", status)
	}
}
