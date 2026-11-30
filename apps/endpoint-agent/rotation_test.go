package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/networking/mesh"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"golang.org/x/crypto/nacl/box"
)

var rotationTestNow = time.Date(2026, 10, 24, 12, 0, 0, 0, time.UTC)

type storedProof struct {
	proof    [32]byte
	sequence uint64
	network  string
}

type rotationFixture struct {
	mu         sync.Mutex
	server     *httptest.Server
	controller ed25519.PrivateKey
	public     ed25519.PublicKey
	signing    ed25519.PublicKey
	signingID  string
	network    string
	last       uint64
	rejectNext bool
	receipts   map[string][]byte
	challenges map[string][]byte
	proofs     map[string]storedProof
	calls      map[string]int
}

func newRotationFixture(t *testing.T, id *identity, receipt contracts.EnrollmentAcceptedV1) *rotationFixture {
	t.Helper()
	_, controller, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &rotationFixture{
		controller: controller, public: controller.Public().(ed25519.PublicKey),
		signing: id.signing.Public().(ed25519.PublicKey), signingID: receipt.SigningKeyID, network: receipt.NetworkPublicKey, last: 1,
		receipts: map[string][]byte{}, challenges: map[string][]byte{}, proofs: map[string]storedProof{}, calls: map[string]int{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/identity/signing-rotation", f.signingRotation)
	mux.HandleFunc("/v1/identity/network-rotation/challenges", f.networkChallenge)
	mux.HandleFunc("/v1/identity/network-rotation", f.networkRotation)
	f.server = httptest.NewServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

func (f *rotationFixture) url() string { return f.server.URL }

func (f *rotationFixture) callsFor(path string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[path]
}

func (f *rotationFixture) signingRotation(w http.ResponseWriter, r *http.Request) {
	f.serve(w, r, "/v1/identity/signing-rotation", func(raw []byte) (int, any, error) {
		var request contracts.SigningRotationV1
		if json.Unmarshal(raw, &request) != nil || request.VerifySignature(f.signing) != nil || request.SigningKeyID != f.signingID || request.NetworkPublicKey != f.network || request.Sequence <= f.last {
			return http.StatusForbidden, f.rejection(contracts.IdentityRotationKindSigning, request.DeviceID, request.Sequence, fixtureDigest(raw), contracts.EnvelopeRejectionKeyMismatch, f.signingID, f.network), nil
		}
		if f.rejectNext {
			f.rejectNext = false
			return http.StatusForbidden, f.rejection(contracts.IdentityRotationKindSigning, request.DeviceID, request.Sequence, fixtureDigest(raw), contracts.EnvelopeRejectionRevokedKey, request.SigningKeyID, request.NetworkPublicKey), nil
		}
		next, err := hex.DecodeString(request.NewPublicKey)
		if err != nil || len(next) != ed25519.PublicKeySize {
			return http.StatusBadRequest, nil, errors.New("bad key")
		}
		f.signing = ed25519.PublicKey(next)
		f.signingID = request.NewSigningKeyID
		f.last = request.Sequence
		return http.StatusCreated, f.acceptance(contracts.IdentityRotationKindSigning, request.DeviceID, request.Sequence, fixtureDigest(raw), request.NewSigningKeyID, request.SigningKeyID, request.NetworkPublicKey, request.NetworkPublicKey), nil
	})
}

func (f *rotationFixture) networkChallenge(w http.ResponseWriter, r *http.Request) {
	f.serve(w, r, "/v1/identity/network-rotation/challenges", func(raw []byte) (int, any, error) {
		var request contracts.NetworkRotationStartV1
		if json.Unmarshal(raw, &request) != nil || request.VerifySignature(f.signing) != nil || request.SigningKeyID != f.signingID || request.NetworkPublicKey != f.network {
			return http.StatusForbidden, "revoked_key", errors.New("unsigned")
		}
		var proof [32]byte
		if _, err := rand.Read(proof[:]); err != nil {
			return http.StatusServiceUnavailable, nil, err
		}
		var public [32]byte
		decoded, err := hex.DecodeString(request.NewNetworkPublicKey)
		if err != nil || copy(public[:], decoded) != 32 {
			return http.StatusBadRequest, nil, errors.New("bad network key")
		}
		sealed, err := box.SealAnonymous(nil, proof[:], &public, rand.Reader)
		if err != nil {
			return http.StatusServiceUnavailable, nil, err
		}
		var id [32]byte
		if _, err := rand.Read(id[:]); err != nil {
			return http.StatusServiceUnavailable, nil, err
		}
		challenge := contracts.NetworkRotationChallengeV1{
			SchemaVersion: contracts.NetworkRotationChallengeV1Version, DeploymentID: request.DeploymentID, DeviceID: request.DeviceID,
			SigningKeyID: request.SigningKeyID, Sequence: request.Sequence, ChallengeID: hex.EncodeToString(id[:]),
			NetworkPublicKey: request.NewNetworkPublicKey, PreviousNetworkPublicKey: request.NetworkPublicKey,
			NetworkChallenge: base64.StdEncoding.EncodeToString(sealed), ExpiresAt: request.ExpiresAt,
		}
		signed, err := challenge.Sign(f.controller)
		if err != nil {
			return http.StatusServiceUnavailable, nil, err
		}
		f.proofs[challenge.ChallengeID] = storedProof{proof: proof, sequence: request.Sequence, network: request.NewNetworkPublicKey}
		return http.StatusCreated, signed, nil
	})
}

func (f *rotationFixture) networkRotation(w http.ResponseWriter, r *http.Request) {
	f.serve(w, r, "/v1/identity/network-rotation", func(raw []byte) (int, any, error) {
		var request contracts.NetworkRotationV1
		if json.Unmarshal(raw, &request) != nil || request.VerifySignature(f.signing) != nil || request.SigningKeyID != f.signingID || request.Sequence <= f.last {
			return http.StatusForbidden, f.rejection(contracts.IdentityRotationKindNetwork, request.DeviceID, request.Sequence, fixtureDigest(raw), contracts.EnvelopeRejectionKeyMismatch, f.signingID, request.NetworkPublicKey), nil
		}
		proof, _ := hex.DecodeString(request.NetworkProof)
		sum := sha256.Sum256(proof)
		stored, found := f.proofs[request.ChallengeID]
		if !found || stored.sequence != request.Sequence || stored.network != request.NetworkPublicKey || sha256.Sum256(stored.proof[:]) != sum || hex.EncodeToString(stored.proof[:]) != request.NetworkProof {
			return http.StatusForbidden, f.rejection(contracts.IdentityRotationKindNetwork, request.DeviceID, request.Sequence, fixtureDigest(raw), contracts.EnvelopeRejectionKeyMismatch, request.SigningKeyID, request.NetworkPublicKey), nil
		}
		previous := f.network
		f.network = request.NetworkPublicKey
		f.last = request.Sequence
		return http.StatusCreated, f.acceptance(contracts.IdentityRotationKindNetwork, request.DeviceID, request.Sequence, fixtureDigest(raw), request.SigningKeyID, request.SigningKeyID, request.NetworkPublicKey, previous), nil
	})
}

func (f *rotationFixture) serve(w http.ResponseWriter, r *http.Request, path string, handle func([]byte) (int, any, error)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls[path]++
	var raw json.RawMessage
	if json.NewDecoder(r.Body).Decode(&raw) != nil {
		http.Error(w, "invalid_payload", http.StatusBadRequest)
		return
	}
	digest := fixtureDigest(raw)
	if stored, ok := f.receipts[digest]; ok {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(stored)
		return
	}
	if stored, ok := f.challenges[digest]; ok {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(stored)
		return
	}
	status, body, err := handle(raw)
	if err != nil && body == nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	encoded, err := json.Marshal(body)
	if err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	if status >= 200 && status < 300 {
		if path == "/v1/identity/network-rotation/challenges" {
			f.challenges[digest] = encoded
		} else {
			f.receipts[digest] = encoded
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(encoded)
}

func (f *rotationFixture) acceptance(kind, device string, sequence uint64, digest, signing, previous, network, previousNetwork string) contracts.IdentityRotationReceiptV1 {
	receipt := contracts.IdentityRotationReceiptV1{
		SchemaVersion: contracts.IdentityRotationReceiptV1Version, Status: "accepted", DeploymentID: "deployment:test", DeviceID: device,
		Kind: kind, RequestSHA256: digest, Sequence: sequence, SigningKeyID: signing, PreviousSigningKeyID: previous,
		NetworkPublicKey: network, PreviousNetworkPublicKey: previousNetwork, LastSequence: &sequence, RotatedAt: rotationTestNow.Format(time.RFC3339),
	}
	signed, err := receipt.Sign(f.controller)
	if err != nil {
		panic(err)
	}
	return signed
}

func (f *rotationFixture) rejection(kind, device string, sequence uint64, digest, reason, signing, network string) contracts.IdentityRotationReceiptV1 {
	receipt := contracts.IdentityRotationReceiptV1{
		SchemaVersion: contracts.IdentityRotationReceiptV1Version, Status: "rejected", DeploymentID: "deployment:test", DeviceID: device,
		Kind: kind, RequestSHA256: digest, Sequence: sequence, SigningKeyID: signing, PreviousSigningKeyID: signing,
		NetworkPublicKey: network, PreviousNetworkPublicKey: network, RejectionReason: &reason,
	}
	signed, err := receipt.Sign(f.controller)
	if err != nil {
		panic(err)
	}
	return signed
}

func fixtureDigest(raw []byte) string {
	var probe struct {
		SchemaVersion string `json:"schema_version"`
	}
	if json.Unmarshal(raw, &probe) != nil {
		return ""
	}
	switch probe.SchemaVersion {
	case contracts.SigningRotationV1Version:
		var request contracts.SigningRotationV1
		if json.Unmarshal(raw, &request) != nil {
			return ""
		}
		message, err := request.SigningBytes()
		if err != nil {
			return ""
		}
		digest, err := contracts.EnvelopeRequestSHA256V1(message, request.Signature)
		if err != nil {
			return ""
		}
		return digest
	case contracts.NetworkRotationStartV1Version:
		var request contracts.NetworkRotationStartV1
		if json.Unmarshal(raw, &request) != nil {
			return ""
		}
		message, err := request.SigningBytes()
		if err != nil {
			return ""
		}
		digest, err := contracts.EnvelopeRequestSHA256V1(message, request.Signature)
		if err != nil {
			return ""
		}
		return digest
	case contracts.NetworkRotationV1Version:
		var request contracts.NetworkRotationV1
		if json.Unmarshal(raw, &request) != nil {
			return ""
		}
		message, err := request.SigningBytes()
		if err != nil {
			return ""
		}
		digest, err := contracts.EnvelopeRequestSHA256V1(message, request.Signature)
		if err != nil {
			return ""
		}
		return digest
	default:
		return ""
	}
}

func TestRotationKeepsIdentitiesIndependent(t *testing.T) {
	store, _, id, receipt := admittedStore(t)
	defer store.close()
	oldPublic := append(ed25519.PublicKey(nil), id.signing.Public().(ed25519.PublicKey)...)
	oldNetwork := receipt.NetworkPublicKey
	envelope, err := store.signEvidence(testPayload(receipt.DeviceID), rotationTestNow)
	if err != nil || envelope.Sequence != 2 {
		t.Fatal(err)
	}
	fixture := newRotationFixture(t, id, receipt)
	admitted, err := store.rotateSigningIdentity(rotationTestNow, fixture.public, fixture.url())
	if err != nil {
		t.Fatal(err)
	}
	if admitted.SigningKeyID == receipt.SigningKeyID || admitted.NetworkPublicKey != oldNetwork {
		t.Fatalf("signing rotation changed the wrong key: %+v", admitted)
	}
	if err := envelope.VerifySignature(oldPublic); err != nil {
		t.Fatal(err)
	}
	signingID := admitted.SigningKeyID
	admitted, err = store.rotateNetworkIdentity(rotationTestNow, fixture.public, fixture.url())
	if err != nil {
		t.Fatal(err)
	}
	if admitted.SigningKeyID != signingID || admitted.NetworkPublicKey == oldNetwork {
		t.Fatalf("network rotation changed the wrong key: %+v", admitted)
	}
	current, admittedNow, err := store.admitted()
	if err != nil {
		t.Fatal(err)
	}
	next, err := store.signEvidence(testPayload(receipt.DeviceID), rotationTestNow)
	if err != nil || next.Sequence != 5 || next.VerifySignature(current.signing.Public().(ed25519.PublicKey)) != nil || next.SigningKeyID != admittedNow.SigningKeyID {
		t.Fatalf("evidence after rotation: seq=%d err=%v", next.Sequence, err)
	}
}

func TestRotationRejectionDoesNotRewindSequence(t *testing.T) {
	store, _, id, receipt := admittedStore(t)
	defer store.close()
	before, err := store.read(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	fixture := newRotationFixture(t, id, receipt)
	fixture.rejectNext = true
	_, err = store.rotateSigningIdentity(rotationTestNow, fixture.public, fixture.url())
	var denied *rotationDenied
	if !errors.As(err, &denied) || denied.Reason != contracts.EnvelopeRejectionRevokedKey {
		t.Fatalf("rejection = %v", err)
	}
	after, err := store.read(keyFile)
	if err != nil || string(before) != string(after) {
		t.Fatal("rejected rotation replaced the identity")
	}
	if _, err := store.read(rotationJournalFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("rejected rotation left a journal")
	}
	envelope, err := store.signEvidence(testPayload(receipt.DeviceID), rotationTestNow)
	if err != nil || envelope.Sequence != 3 {
		t.Fatalf("sequence after rejected rotation: %v %+v", err, envelope.Sequence)
	}
}

func TestRotationCrashDoesNotLoseIdentityOrReuseSequence(t *testing.T) {
	for _, stage := range []string{"signing-sequence-reserved", "signing-response", "signing-accepted", "network-response"} {
		t.Run(stage, func(t *testing.T) {
			store, path, id, receipt := admittedStore(t)
			oldPublic := hex.EncodeToString(id.signing.Public().(ed25519.PublicKey))
			oldNetwork := receipt.NetworkPublicKey
			fixture := newRotationFixture(t, id, receipt)
			store.close()
			command := rotationProcess(path, kindForStage(stage), stage, hex.EncodeToString(fixture.public), fixture.url())
			var stderr bytes.Buffer
			command.Stderr = &stderr
			err := command.Run()
			if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 3 {
				t.Fatalf("crash exit=%v stderr=%s", err, stderr.String())
			}
			reopened, err := openIdentityStore(path, false)
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.close()
			if stage == "signing-sequence-reserved" {
				if _, err := reopened.signEvidence(testPayload(receipt.DeviceID), rotationTestNow); err == nil {
					t.Fatal("evidence reserved a sequence while rotation was open")
				}
				mark := mustReserved(t, reopened, receipt)
				if mark != 2 {
					t.Fatalf("interrupted reservation mark=%d", mark)
				}
			}
			if stage == "signing-accepted" {
				admitted, err := reopened.rotateSigningIdentity(rotationTestNow, fixture.public, fixture.url())
				if err != nil || admitted.SigningKeyID == receipt.SigningKeyID || admitted.NetworkPublicKey != oldNetwork {
					t.Fatalf("accepted crash did not install the signing key: %v %+v", err, admitted)
				}
				if fixture.callsFor("/v1/identity/signing-rotation") != 1 {
					t.Fatal("installing an accepted rotation contacted the controller again")
				}
				if mustReserved(t, reopened, admitted) != 2 {
					t.Fatal("accepted install reserved another sequence")
				}
				envelope, err := reopened.signEvidence(testPayload(receipt.DeviceID), rotationTestNow)
				if err != nil || envelope.Sequence != 3 {
					t.Fatalf("sequence after accepted install: %v %d", err, envelope.Sequence)
				}
				return
			}
			kind := kindForStage(stage)
			var admitted contracts.EnrollmentAcceptedV1
			if kind == contracts.IdentityRotationKindNetwork {
				admitted, err = reopened.rotateNetworkIdentity(rotationTestNow, fixture.public, fixture.url())
			} else {
				admitted, err = reopened.rotateSigningIdentity(rotationTestNow, fixture.public, fixture.url())
			}
			if err != nil {
				t.Fatal(err)
			}
			if stage == "signing-sequence-reserved" || stage == "signing-response" {
				if admitted.NetworkPublicKey != oldNetwork || admitted.SigningKeyID == receipt.SigningKeyID {
					t.Fatalf("resumed signing rotation: %+v", admitted)
				}
				if mustReserved(t, reopened, admitted) != 2 {
					t.Fatal("resume reserved a second sequence")
				}
			}
			if stage == "network-response" {
				if admitted.SigningKeyID != receipt.SigningKeyID || admitted.NetworkPublicKey == oldNetwork || oldPublic == "" {
					t.Fatalf("resumed network rotation: %+v", admitted)
				}
				if fixture.callsFor("/v1/identity/network-rotation") != 2 {
					t.Fatalf("lost response was not retried: %d", fixture.callsFor("/v1/identity/network-rotation"))
				}
			}
			envelope, err := reopened.signEvidence(testPayload(receipt.DeviceID), rotationTestNow)
			if err != nil || envelope.Sequence != 3 {
				t.Fatalf("evidence reused or skipped the wrong mark: %v %d", err, envelope.Sequence)
			}
		})
	}
}

func TestMeshSessionTriesReplacementKeyAfterSignedCompletion(t *testing.T) {
	store, _, id, receipt := admittedStore(t)
	defer store.close()
	keys, err := store.meshNetworkKeys(id)
	if err != nil || len(keys) != 1 || !bytes.Equal(keys[0], id.network.Bytes()) {
		t.Fatalf("stored key: %v %d", err, len(keys))
	}
	seed := bytes.Repeat([]byte{9}, 32)
	if err := store.writeJournal(rotationJournal{
		SchemaVersion: rotationJournalVersion, Kind: contracts.IdentityRotationKindNetwork, Phase: rotationCompleteSigned,
		DeploymentID: receipt.DeploymentID, DeviceID: receipt.DeviceID, Sequence: 2, NewNetworkSeed: hex.EncodeToString(seed),
	}); err != nil {
		t.Fatal(err)
	}
	keys, err = store.meshNetworkKeys(id)
	if err != nil || len(keys) != 2 || !bytes.Equal(keys[0], seed) || !bytes.Equal(keys[1], id.network.Bytes()) {
		t.Fatalf("replacement key was not first: %v", err)
	}
}

func TestRestartFinishesStoredCompletionOnReplacementKey(t *testing.T) {
	store, _, id, receipt := admittedStore(t)
	defer store.close()
	replacement, completion, controller := pendingNetworkCompletion(t, store, id, receipt)
	var request contracts.NetworkRotationV1
	if json.Unmarshal(completion, &request) != nil {
		t.Fatal("stored completion")
	}
	body := acceptedNetworkReceipt(t, controller, receipt, request)
	var seen [][]byte
	installed, err := store.finishNetworkRotationOnKeys(context.Background(), id, controller.Public().(ed25519.PublicKey), [][]byte{replacement.Bytes(), id.network.Bytes()}, func(_ context.Context, key, posted []byte) (int, []byte, error) {
		if !bytes.Equal(posted, completion) {
			t.Fatal("completion bytes changed")
		}
		seen = append(seen, append([]byte(nil), key...))
		if !bytes.Equal(key, replacement.Bytes()) {
			return http.StatusForbidden, []byte("unauthorized_peer"), nil
		}
		return http.StatusOK, body, nil
	})
	if err != nil || !installed || len(seen) != 1 {
		t.Fatalf("installed=%v err=%v sessions=%d", installed, err, len(seen))
	}
	assertInstalledNetworkRotation(t, store, id, replacement)
	installed, err = store.finishNetworkRotationOnKeys(context.Background(), id, controller.Public().(ed25519.PublicKey), [][]byte{replacement.Bytes()}, func(context.Context, []byte, []byte) (int, []byte, error) {
		t.Fatal("finished rotation was sent again")
		return 0, nil, nil
	})
	if err != nil || installed {
		t.Fatalf("second finish installed=%v err=%v", installed, err)
	}
}

func TestRestartUsesStoredKeyOnlyForTheSameCompletion(t *testing.T) {
	store, _, id, receipt := admittedStore(t)
	defer store.close()
	replacement, completion, controller := pendingNetworkCompletion(t, store, id, receipt)
	var request contracts.NetworkRotationV1
	if json.Unmarshal(completion, &request) != nil {
		t.Fatal("stored completion")
	}
	body := acceptedNetworkReceipt(t, controller, receipt, request)
	var seen [][]byte
	installed, err := store.finishNetworkRotationOnKeys(context.Background(), id, controller.Public().(ed25519.PublicKey), [][]byte{replacement.Bytes(), append([]byte(nil), id.network.Bytes()...)}, func(_ context.Context, key, posted []byte) (int, []byte, error) {
		if !bytes.Equal(posted, completion) {
			t.Fatal("completion bytes changed")
		}
		seen = append(seen, append([]byte(nil), key...))
		if bytes.Equal(key, replacement.Bytes()) {
			return 0, nil, errors.New("replacement session was not admitted")
		}
		return http.StatusOK, body, nil
	})
	if err != nil || !installed || len(seen) != 2 || !bytes.Equal(seen[0], replacement.Bytes()) || !bytes.Equal(seen[1], id.network.Bytes()) {
		t.Fatalf("installed=%v err=%v sessions=%d", installed, err, len(seen))
	}
	assertInstalledNetworkRotation(t, store, id, replacement)
}

func TestRestartLeavesJournalWhenCompletionIsRejected(t *testing.T) {
	store, path, id, receipt := admittedStore(t)
	defer store.close()
	before, err := os.ReadFile(filepath.Join(path, keyFile))
	if err != nil {
		t.Fatal(err)
	}
	replacement, completion, controller := pendingNetworkCompletion(t, store, id, receipt)
	installed, err := store.finishNetworkRotationOnKeys(context.Background(), id, controller.Public().(ed25519.PublicKey), [][]byte{replacement.Bytes(), id.network.Bytes()}, func(context.Context, []byte, []byte) (int, []byte, error) {
		return http.StatusForbidden, []byte("unauthorized_peer"), nil
	})
	if err == nil || installed {
		t.Fatal("denied completion was installed")
	}
	if _, statErr := os.Stat(filepath.Join(path, rotationJournalFile)); statErr != nil {
		t.Fatal(statErr)
	}
	got, err := os.ReadFile(filepath.Join(path, keyFile))
	if err != nil || !bytes.Equal(got, before) {
		t.Fatal("denied completion changed identity.keys")
	}
	var mismatched contracts.NetworkRotationV1
	if json.Unmarshal(completion, &mismatched) != nil {
		t.Fatal("stored completion")
	}
	mismatched.Sequence++
	bad := acceptedNetworkReceipt(t, controller, receipt, mismatched)
	installed, err = store.finishNetworkRotationOnKeys(context.Background(), id, controller.Public().(ed25519.PublicKey), [][]byte{replacement.Bytes()}, func(context.Context, []byte, []byte) (int, []byte, error) {
		return http.StatusOK, bad, nil
	})
	if err == nil || installed {
		t.Fatal("mismatched receipt was installed")
	}
	if _, statErr := os.Stat(filepath.Join(path, rotationJournalFile)); statErr != nil {
		t.Fatal(statErr)
	}
}

func TestMeshSessionPostsStoredCompletionBeforeOtherRequests(t *testing.T) {
	store, _, id, receipt := admittedStore(t)
	defer store.close()
	replacement, completion, controller := pendingNetworkCompletion(t, store, id, receipt)
	var request contracts.NetworkRotationV1
	if json.Unmarshal(completion, &request) != nil {
		t.Fatal("stored completion")
	}
	body := acceptedNetworkReceipt(t, controller, receipt, request)
	posts := 0
	sender := &meshEvidenceSender{
		store: store, id: id, controllerKey: controller.Public().(ed25519.PublicKey), preflight: false,
		keys:   [][]byte{replacement.Bytes(), append([]byte(nil), id.network.Bytes()...)},
		config: mesh.ClientConfig{NetworkPrivateKey: append([]byte(nil), replacement.Bytes()...)},
		client: staticMeshClient{client: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			posts++
			if r.URL.Path != "/v1/identity/network-rotation" {
				t.Fatalf("path %s", r.URL.Path)
			}
			posted, err := io.ReadAll(r.Body)
			if err != nil || !bytes.Equal(posted, completion) {
				t.Fatal("mesh session did not send the stored completion")
			}
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(body)), Header: make(http.Header)}, nil
		})}},
	}
	if err := sender.finishPendingNetworkRotation(context.Background()); err != nil {
		t.Fatal(err)
	}
	if posts != 1 || len(sender.keys) != 1 || !bytes.Equal(sender.keys[0], replacement.Bytes()) {
		t.Fatalf("posts=%d keys=%d", posts, len(sender.keys))
	}
	assertInstalledNetworkRotation(t, store, id, replacement)
}

func pendingNetworkCompletion(t *testing.T, store *identityStore, id *identity, receipt contracts.EnrollmentAcceptedV1) (*ecdh.PrivateKey, []byte, ed25519.PrivateKey) {
	t.Helper()
	store.mu.Lock()
	reserved, err := store.reserveSequenceLocked(receipt, false)
	store.mu.Unlock()
	if err != nil || reserved != 2 {
		t.Fatalf("reserve: %v %d", err, reserved)
	}
	replacement, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issued, expires := rotationWindow(rotationTestNow)
	request := contracts.NetworkRotationV1{
		SchemaVersion: contracts.NetworkRotationV1Version, DeploymentID: receipt.DeploymentID, DeviceID: receipt.DeviceID,
		SigningKeyID: receipt.SigningKeyID, Sequence: reserved, IssuedAt: issued, ExpiresAt: expires,
		ChallengeID:      hex.EncodeToString(bytes.Repeat([]byte{0x11}, 32)),
		NetworkPublicKey: hex.EncodeToString(replacement.PublicKey().Bytes()),
		NetworkProof:     hex.EncodeToString(bytes.Repeat([]byte{0x22}, 32)),
	}
	message, err := request.SigningBytes()
	if err != nil {
		t.Fatal(err)
	}
	request.Signature = hex.EncodeToString(ed25519.Sign(id.signing, message))
	raw, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.writeJournal(rotationJournal{
		SchemaVersion: rotationJournalVersion, Kind: contracts.IdentityRotationKindNetwork, Phase: rotationCompleteSigned,
		DeploymentID: receipt.DeploymentID, DeviceID: receipt.DeviceID, Sequence: reserved,
		NewNetworkSeed: hex.EncodeToString(replacement.Bytes()), Completion: raw,
	}); err != nil {
		t.Fatal(err)
	}
	_, controller, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return replacement, raw, controller
}

func acceptedNetworkReceipt(t *testing.T, controller ed25519.PrivateKey, receipt contracts.EnrollmentAcceptedV1, request contracts.NetworkRotationV1) []byte {
	t.Helper()
	raw, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := contracts.IdentityRotationReceiptV1{
		SchemaVersion: contracts.IdentityRotationReceiptV1Version, Status: "accepted", DeploymentID: receipt.DeploymentID, DeviceID: receipt.DeviceID,
		Kind: contracts.IdentityRotationKindNetwork, RequestSHA256: fixtureDigest(raw), Sequence: request.Sequence,
		SigningKeyID: request.SigningKeyID, PreviousSigningKeyID: request.SigningKeyID,
		NetworkPublicKey: request.NetworkPublicKey, PreviousNetworkPublicKey: receipt.NetworkPublicKey,
		LastSequence: &request.Sequence, RotatedAt: rotationTestNow.Format(time.RFC3339),
	}.Sign(controller)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func assertInstalledNetworkRotation(t *testing.T, store *identityStore, id *identity, replacement *ecdh.PrivateKey) {
	t.Helper()
	if _, err := store.readJournal(); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("journal remained: %v", err)
	}
	loaded, err := store.load(false)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(loaded.signing.Public().(ed25519.PublicKey), id.signing.Public().(ed25519.PublicKey)) || !bytes.Equal(loaded.network.PublicKey().Bytes(), replacement.PublicKey().Bytes()) {
		t.Fatal("installed identity was not the stored rotation")
	}
}

type staticMeshClient struct{ client *http.Client }

func (s staticMeshClient) HTTPClient() *http.Client { return s.client }
func (staticMeshClient) Close() error               { return nil }

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestInterruptedPurgeDoesNotReinstallRotationJournal(t *testing.T) {
	store, path, id, receipt := admittedStore(t)
	before, err := os.ReadFile(filepath.Join(path, keyFile))
	if err != nil {
		t.Fatal(err)
	}
	original := append(ed25519.PublicKey(nil), id.signing.Public().(ed25519.PublicKey)...)
	if err := store.writeJournal(rotationJournal{
		SchemaVersion: rotationJournalVersion, Kind: contracts.IdentityRotationKindSigning, Phase: rotationAccepted,
		DeploymentID: receipt.DeploymentID, DeviceID: receipt.DeviceID, Sequence: 2,
		AdmitSigningSeed: hex.EncodeToString(bytes.Repeat([]byte{9}, 32)),
		AdmitNetworkSeed: hex.EncodeToString(bytes.Repeat([]byte{8}, 32)),
	}); err != nil {
		t.Fatal(err)
	}
	store.close()
	previous := removeEndpointFile
	t.Cleanup(func() { removeEndpointFile = previous })
	removeEndpointFile = func(name string) error {
		if filepath.Base(name) == keyFile {
			return errors.New("interrupted")
		}
		return os.Remove(name)
	}
	if err := purgeLocalState(serviceConfig{StateDir: path, EvidenceDir: t.TempDir()}); err == nil {
		t.Fatal("interrupted purge reported success")
	}
	if _, err := os.Stat(filepath.Join(path, rotationJournalFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("accepted journal remained: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(path, keyFile))
	if err != nil || !bytes.Equal(got, before) {
		t.Fatalf("purge changed identity.keys: %v", err)
	}
	reopened, err := openIdentityStore(path, false)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.close()
	loaded, err := reopened.load(false)
	if err != nil || !bytes.Equal(loaded.signing.Public().(ed25519.PublicKey), original) {
		t.Fatalf("load reinstalled the purged journal: %v", err)
	}
}

func kindForStage(stage string) string {
	if len(stage) >= 7 && stage[:7] == "network" {
		return contracts.IdentityRotationKindNetwork
	}
	return contracts.IdentityRotationKindSigning
}

func mustReserved(t *testing.T, store *identityStore, receipt contracts.EnrollmentAcceptedV1) uint64 {
	t.Helper()
	state, err := store.currentSequence(receipt)
	if err != nil {
		t.Fatal(err)
	}
	return state.LastReserved
}

func rotationProcess(path, kind, stage, key, url string) *exec.Cmd {
	command := exec.Command(os.Args[0], "-test.run=^TestRotationProcess$")
	command.Env = append(os.Environ(),
		"DEVICE_AUDIT_TEST_ROTATION_DIR="+path,
		"DEVICE_AUDIT_TEST_ROTATION_KIND="+kind,
		"DEVICE_AUDIT_TEST_ROTATION_STAGE="+stage,
		"DEVICE_AUDIT_TEST_ROTATION_KEY="+key,
		"DEVICE_AUDIT_TEST_ROTATION_URL="+url,
	)
	return command
}

func TestRotationProcess(t *testing.T) {
	dir := os.Getenv("DEVICE_AUDIT_TEST_ROTATION_DIR")
	if dir == "" {
		return
	}
	if stage := os.Getenv("DEVICE_AUDIT_TEST_ROTATION_STAGE"); stage != "" {
		rotationStage = func(current string) {
			if current == stage {
				os.Exit(3)
			}
		}
	}
	store, err := openIdentityStore(dir, false)
	if err != nil {
		fmt.Fprintln(os.Stderr, "open")
		os.Exit(4)
	}
	raw, err := hex.DecodeString(os.Getenv("DEVICE_AUDIT_TEST_ROTATION_KEY"))
	if err != nil {
		os.Exit(4)
	}
	url := os.Getenv("DEVICE_AUDIT_TEST_ROTATION_URL")
	if os.Getenv("DEVICE_AUDIT_TEST_ROTATION_KIND") == contracts.IdentityRotationKindNetwork {
		_, err = store.rotateNetworkIdentity(rotationTestNow, ed25519.PublicKey(raw), url)
	} else {
		_, err = store.rotateSigningIdentity(rotationTestNow, ed25519.PublicKey(raw), url)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		os.Exit(4)
	}
}
