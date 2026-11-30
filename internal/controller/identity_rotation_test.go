package controller

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"golang.org/x/crypto/nacl/box"
)

func postMeshJSON(s *http.Server, peer, path string, body any) *httptest.ResponseRecorder {
	data, _ := json.Marshal(body)
	r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(data))
	r = r.WithContext(context.WithValue(r.Context(), meshPeerContextKey{}, peer))
	w := httptest.NewRecorder()
	s.Handler.ServeHTTP(w, r)
	return w
}

func TestIdentityRotationIndependentHistoryAndRevocation(t *testing.T) {
	b := newEnrollmentTestBed(t)
	device := enrollMeshTestDevice(t, b, "device:rotation")
	originalKey := device.signing
	originalKeyID := device.keyID
	originalPeer := device.peer
	// SEC13 #312: the relay admission file follows the rotation.
	admission, admissionPath, controllerKey := newTestAdmission(t, b.repo)
	if _, err := admission.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := admitted(t, admissionPath); !got[device.peer] || !got[controllerKey] {
		t.Fatalf("enrolled key not admitted: %v", got)
	}
	node := &meshTestNode{peer: device.peer}
	server := newMeshTestServer(t, MeshConfig{Node: node, Repository: b.repo, Now: b.clock.Now})
	ctx := context.Background()

	oldEvidence := meshReplayEvidence(t, b, device, 2)
	received, err := b.repo.AcceptEvidence(ctx, oldEvidence)
	if err != nil {
		t.Fatal(err)
	}
	if mark := enrollmentSequence(t, b, device.id); mark != 2 {
		t.Fatalf("evidence mark = %d", mark)
	}

	nextKey := newRotationSigningKey(t)
	signingRequest := signingRotationRequest(t, b, device, 3, nextKey)
	first := postMeshJSON(server, device.peer, "/v1/identity/signing-rotation", signingRequest)
	signingReceipt := requireRotationReceipt(t, first, http.StatusCreated)
	if signingReceipt.Kind != contracts.IdentityRotationKindSigning || signingReceipt.PreviousSigningKeyID != originalKeyID || signingReceipt.SigningKeyID != signingRequest.NewSigningKeyID || signingReceipt.NetworkPublicKey != originalPeer || signingReceipt.PreviousNetworkPublicKey != originalPeer || signingReceipt.Sequence != 3 {
		t.Fatalf("signing receipt did not keep the network key: %+v", signingReceipt)
	}
	retry := postMeshJSON(server, device.peer, "/v1/identity/signing-rotation", signingRequest)
	if retry.Code != http.StatusOK {
		t.Fatalf("exact signing retry status=%d body=%s", retry.Code, retry.Body.Bytes())
	}
	device.signing = nextKey
	device.keyID = signingRequest.NewSigningKeyID

	if err := b.repo.VerifyStoredEvidence(ctx, device.id, 2); err != nil {
		t.Fatal(err)
	}
	again, err := b.repo.AcceptEvidence(ctx, oldEvidence)
	if err != nil || !again.Equal(received) {
		t.Fatalf("old evidence after signing rotation: %v %s", err, again)
	}
	fresh := meshReplayEvidence(t, b, device, 4)
	if _, err := b.repo.AcceptEvidence(ctx, fresh); err != nil {
		t.Fatal(err)
	}
	stale := meshReplayEvidence(t, b, meshTestDevice{id: device.id, keyID: originalKeyID, signing: originalKey}, 5)
	requireRepositoryRejection(t, evidenceErr(b.repo.AcceptEvidence(ctx, stale)), contracts.EnvelopeRejectionKeyMismatch)
	if mark := enrollmentSequence(t, b, device.id); mark != 4 {
		t.Fatalf("rejected historical signature advanced the mark to %d", mark)
	}

	history, err := b.repo.DeviceLifecycleHistory(ctx, device.id)
	if err != nil || len(history.Keys) != 2 || keyEndReason(history.Keys, originalKeyID) != "superseded" || keyEndReason(history.Keys, device.keyID) != "" {
		t.Fatalf("signing history = %+v err=%v", history.Keys, err)
	}
	if err := history.Validate(); err != nil {
		t.Fatalf("rotated history violates the contract: %v", err)
	}

	pub, priv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	newPeer := hex.EncodeToString(pub[:])
	start := networkStartRequest(t, b, device, 5, newPeer)
	challengeResp := postMeshJSON(server, device.peer, "/v1/identity/network-rotation/challenges", start)
	if challengeResp.Code != http.StatusCreated {
		t.Fatalf("challenge status=%d body=%s", challengeResp.Code, challengeResp.Body.Bytes())
	}
	var challenge contracts.NetworkRotationChallengeV1
	if json.Unmarshal(challengeResp.Body.Bytes(), &challenge) != nil || challenge.VerifySignature(meshTestAckKey.Public().(ed25519.PublicKey)) != nil || challenge.PreviousNetworkPublicKey != originalPeer || challenge.NetworkPublicKey != newPeer || challenge.SigningKeyID != device.keyID {
		t.Fatalf("challenge = %+v", challenge)
	}
	sealed, _ := base64.StdEncoding.DecodeString(challenge.NetworkChallenge)
	proof, ok := box.OpenAnonymous(nil, sealed, pub, priv)
	if !ok {
		t.Fatal("new network key could not open the possession challenge")
	}
	completion := networkCompletionRequest(t, b, device, challenge, hex.EncodeToString(proof))
	created := postMeshJSON(server, originalPeer, "/v1/identity/network-rotation", completion)
	networkReceipt := requireRotationReceipt(t, created, http.StatusCreated)
	if networkReceipt.Kind != contracts.IdentityRotationKindNetwork || networkReceipt.SigningKeyID != device.keyID || networkReceipt.PreviousSigningKeyID != device.keyID || networkReceipt.NetworkPublicKey != newPeer || networkReceipt.PreviousNetworkPublicKey != originalPeer || networkReceipt.Sequence != 5 {
		t.Fatalf("network receipt did not keep the signing key: %+v", networkReceipt)
	}
	if _, err := b.repo.NetworkPeerBinding(ctx, originalPeer); err == nil {
		t.Fatal("superseded network identity can rejoin")
	}
	if _, err := admission.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if got := admitted(t, admissionPath); got[originalPeer] || !got[newPeer] || !got[controllerKey] {
		t.Fatalf("a superseded network key must leave the relay admission set and its replacement enter it: %v", got)
	}
	binding, err := b.repo.NetworkPeerBinding(ctx, newPeer)
	if err != nil || binding.SigningKeyID != device.keyID || binding.NetworkPublicKey != newPeer {
		t.Fatalf("new network identity was not admitted: %v %+v", err, binding)
	}
	// The first response is treated as lost. The same bytes still complete from
	// the previous tunnel key, and that key still cannot send anything else.
	lost := postMeshJSON(server, originalPeer, "/v1/identity/network-rotation", completion)
	if lost.Code != http.StatusOK || node.disconnected {
		t.Fatalf("exact completion retry status=%d disconnected=%v body=%s", lost.Code, node.disconnected, lost.Body.Bytes())
	}
	node.disconnected = false
	fromNew := postMeshJSON(server, newPeer, "/v1/identity/network-rotation", completion)
	if fromNew.Code != http.StatusOK || node.disconnected {
		t.Fatalf("exact completion retry from the replacement key status=%d disconnected=%v body=%s", fromNew.Code, node.disconnected, fromNew.Body.Bytes())
	}
	other := meshReplayEvidence(t, b, device, 6)
	denied := recordMeshEvidence(server, originalPeer, other)
	if denied.Code != http.StatusForbidden || !node.disconnected {
		t.Fatalf("superseded peer resend status=%d disconnected=%v", denied.Code, node.disconnected)
	}
	node.disconnected = false
	replayed := recordMeshEvidence(server, newPeer, oldEvidence)
	if replayed.Code != http.StatusOK {
		t.Fatalf("historical evidence on the new tunnel status=%d body=%s", replayed.Code, replayed.Body.Bytes())
	}

	reopened, err := NewPostgresRepository(ctx, b.db, RepositoryConfig{DeploymentID: b.repo.deploymentID, Now: b.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.NetworkPeerBinding(ctx, originalPeer); err == nil {
		t.Fatal("restart let the superseded network identity rejoin")
	}
	if _, err := reopened.NetworkPeerBinding(ctx, newPeer); err != nil {
		t.Fatal(err)
	}
	if _, err := b.db.Exec(`UPDATE device_network_bindings SET network_public_key=decode($1,'hex') WHERE device_id=$2`, originalPeer, device.id); err == nil {
		t.Fatal("network binding accepted the superseded key without a rotation")
	}
	raw, _ := hex.DecodeString(hex.EncodeToString(originalKey.Public().(ed25519.PublicKey)))
	if _, err := b.db.Exec(`UPDATE device_enrollments SET signing_key_id=$1, public_key=$2 WHERE device_id=$3`, originalKeyID, raw, device.id); err == nil {
		t.Fatal("signing key was rolled back without a rotation")
	}

	reuse := newEnrollmentKeys(t)
	reuse.signing = originalKey
	token := b.issue(t, "device:reuse-signing")
	reuseStart := b.challenge(t, token, reuse)
	status, reuseBody, err := enrollmentPost(b.server.Client(), b.server.URL+"/v1/enrollment", admissionForChallenge(t, b.clock, reuseStart, reuse), map[string]string{"Authorization": "Bearer " + token.Token})
	if err != nil || status == http.StatusCreated {
		t.Fatalf("superseded signing key admission status=%d err=%v body=%s", status, err, reuseBody)
	}
	var reused int
	if err := b.db.QueryRow(`SELECT count(*) FROM device_enrollments WHERE device_id=$1`, token.DeviceID).Scan(&reused); err != nil || reused != 0 {
		t.Fatalf("superseded signing key enrolled again: %d %v", reused, err)
	}

	if _, _, err := b.repo.RevokeDevice(ctx, revocationRequest(device.id, "incident:rotation"), "https://id.example.test", "admin:test"); err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.NetworkPeerBinding(ctx, newPeer); err == nil {
		t.Fatal("revoked network identity can rejoin")
	}
	revokedSend := recordMeshEvidence(server, newPeer, meshReplayEvidence(t, b, device, 6))
	if revokedSend.Code != http.StatusForbidden {
		t.Fatalf("revoked peer resend status=%d", revokedSend.Code)
	}
	history, err = b.repo.DeviceLifecycleHistory(ctx, device.id)
	if err != nil || len(history.NetworkKeys) != 2 || networkEndReason(history.NetworkKeys, originalPeer) != "superseded" || networkEndReason(history.NetworkKeys, newPeer) != "revoked" {
		t.Fatalf("network history = %+v err=%v", history.NetworkKeys, err)
	}
	if err := history.Validate(); err != nil {
		t.Fatalf("rotated and revoked history violates the contract: %v", err)
	}
	if keyEndReason(history.Keys, device.keyID) != "revoked" {
		t.Fatalf("current signing key was not ended on revocation: %+v", history.Keys)
	}
}

func keyEndReason(keys []DeviceKeyHistoryV1, id string) string {
	for _, key := range keys {
		if key.SigningKeyID == id {
			return key.EndReason
		}
	}
	return "missing"
}

func networkEndReason(keys []DeviceNetworkKeyHistoryV1, public string) string {
	for _, key := range keys {
		if key.NetworkPublicKey == public {
			return key.EndReason
		}
	}
	return "missing"
}

func enrollmentSequence(t *testing.T, b *enrollmentTestBed, device string) uint64 {
	t.Helper()
	var mark uint64
	if err := b.db.QueryRow(`SELECT last_sequence FROM device_enrollments WHERE device_id=$1`, device).Scan(&mark); err != nil {
		t.Fatal(err)
	}
	return mark
}

func newRotationSigningKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func signingRotationRequest(t *testing.T, b *enrollmentTestBed, device meshTestDevice, sequence uint64, next ed25519.PrivateKey) contracts.SigningRotationV1 {
	t.Helper()
	issued := b.clock.Now()
	public := next.Public().(ed25519.PublicKey)
	id, err := contracts.SigningKeyIDV1(public)
	if err != nil {
		t.Fatal(err)
	}
	request := contracts.SigningRotationV1{
		SchemaVersion: contracts.SigningRotationV1Version, DeploymentID: b.repo.deploymentID, DeviceID: device.id,
		SigningKeyID: device.keyID, Sequence: sequence, IssuedAt: issued.Format(time.RFC3339), ExpiresAt: issued.Add(10 * time.Minute).Format(time.RFC3339),
		NewPublicKey: hex.EncodeToString(public), NewSigningKeyID: id, NetworkPublicKey: device.peer,
	}
	message, err := request.SigningBytes()
	if err != nil {
		t.Fatal(err)
	}
	request.Signature = hex.EncodeToString(ed25519.Sign(device.signing, message))
	return request
}

func networkStartRequest(t *testing.T, b *enrollmentTestBed, device meshTestDevice, sequence uint64, newPeer string) contracts.NetworkRotationStartV1 {
	t.Helper()
	issued := b.clock.Now()
	request := contracts.NetworkRotationStartV1{
		SchemaVersion: contracts.NetworkRotationStartV1Version, DeploymentID: b.repo.deploymentID, DeviceID: device.id,
		SigningKeyID: device.keyID, Sequence: sequence, IssuedAt: issued.Format(time.RFC3339), ExpiresAt: issued.Add(10 * time.Minute).Format(time.RFC3339),
		NetworkPublicKey: device.peer, NewNetworkPublicKey: newPeer,
	}
	message, err := request.SigningBytes()
	if err != nil {
		t.Fatal(err)
	}
	request.Signature = hex.EncodeToString(ed25519.Sign(device.signing, message))
	return request
}

func networkCompletionRequest(t *testing.T, b *enrollmentTestBed, device meshTestDevice, challenge contracts.NetworkRotationChallengeV1, proof string) contracts.NetworkRotationV1 {
	t.Helper()
	issued := b.clock.Now()
	request := contracts.NetworkRotationV1{
		SchemaVersion: contracts.NetworkRotationV1Version, DeploymentID: b.repo.deploymentID, DeviceID: device.id,
		SigningKeyID: device.keyID, Sequence: challenge.Sequence, IssuedAt: issued.Format(time.RFC3339), ExpiresAt: issued.Add(10 * time.Minute).Format(time.RFC3339),
		ChallengeID: challenge.ChallengeID, NetworkPublicKey: challenge.NetworkPublicKey, NetworkProof: proof,
	}
	message, err := request.SigningBytes()
	if err != nil {
		t.Fatal(err)
	}
	request.Signature = hex.EncodeToString(ed25519.Sign(device.signing, message))
	return request
}

func requireRotationReceipt(t *testing.T, w *httptest.ResponseRecorder, status int) contracts.IdentityRotationReceiptV1 {
	t.Helper()
	if w.Code != status {
		t.Fatalf("rotation status=%d want=%d body=%s", w.Code, status, w.Body.Bytes())
	}
	var receipt contracts.IdentityRotationReceiptV1
	if err := json.Unmarshal(w.Body.Bytes(), &receipt); err != nil {
		t.Fatal(err)
	}
	if err := receipt.VerifySignature(meshTestAckKey.Public().(ed25519.PublicKey)); err != nil || receipt.Status != "accepted" {
		t.Fatalf("receipt: %v %+v", err, receipt)
	}
	return receipt
}
