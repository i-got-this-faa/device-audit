package main

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// rotationCommandConfig writes a service config that has delivery settings. The
// mesh key and key files only need to be well formed: the checks under test
// run before any session opens.
func rotationCommandConfig(t *testing.T, stateDir string, delivery bool) (string, serviceConfig) {
	t.Helper()
	cfg := testServiceConfig(t, stateDir)
	if delivery {
		network, err := ecdh.X25519().GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		cfg.Delivery = &deliveryConfig{
			MeshServerKey:        hex.EncodeToString(network.PublicKey().Bytes()),
			DERPRegionFile:       filepath.Join(dir, "region.json"),
			ControllerAckKeyFile: filepath.Join(dir, "ack.pub"),
		}
	}
	path := filepath.Join(t.TempDir(), "service.json")
	writeJSON(t, path, cfg)
	return path, cfg
}

func TestRotateIdentityRejectsUnknownKindAndMissingDelivery(t *testing.T) {
	store, stateDir, _, _ := admittedStore(t)
	store.close()
	path, _ := rotationCommandConfig(t, stateDir, false)
	if err := runRotateIdentity(t.Context(), path, "controller", time.Now(), io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "signing or network") {
		t.Fatalf("unknown kind error = %v", err)
	}
	if err := runRotateIdentity(t.Context(), path, rotateNetwork, time.Now(), io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "delivery settings") {
		t.Fatalf("missing delivery error = %v", err)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "rotation.journal")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a refused command wrote a rotation journal: %v", err)
	}
}

// Evidence signed by the current key cannot be delivered after the controller
// supersedes it, so a signing rotation refuses while any is queued. It must
// refuse before it reserves a sequence or writes a journal.
func TestRotateIdentitySigningRefusesQueuedEvidence(t *testing.T) {
	store, stateDir, i, receipt := admittedStore(t)
	path, cfg := rotationCommandConfig(t, stateDir, true)
	spool, err := openEvidenceSpool(cfg.EvidenceDir, cfg.MaxEvidenceBytes, cfg.MaxEvidenceRecords, i.signing.Public().(ed25519.PublicKey), receipt)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := store.signEvidence(testPayload(receipt.DeviceID), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := spool.append(envelope); err != nil {
		t.Fatal(err)
	}
	spool.close()
	store.close()
	if err := runRotateIdentity(t.Context(), path, rotateSigning, time.Now(), io.Discard, io.Discard); !errors.Is(err, errRotationQueuedEvidence) {
		t.Fatalf("queued evidence error = %v", err)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "rotation.journal")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a refused command wrote a rotation journal: %v", err)
	}
}

func TestRotateIdentityFailsWhileTheServiceHoldsTheIdentity(t *testing.T) {
	store, stateDir, _, _ := admittedStore(t)
	defer store.close()
	path, _ := rotationCommandConfig(t, stateDir, true)
	if err := runRotateIdentity(t.Context(), path, rotateNetwork, time.Now(), io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "in use") {
		t.Fatalf("in-use error = %v", err)
	}
}

func TestRotateRequestValidation(t *testing.T) {
	store, stateDir, _, _ := admittedStore(t)
	store.close()
	cfg := testServiceConfig(t, stateDir)
	cfg.RotateIdentity = &rotateRequest{Kind: rotateSigning, FromKey: "ed25519:abc"}
	if err := cfg.validate(); err == nil || !strings.Contains(err.Error(), "delivery") {
		t.Fatalf("request without delivery = %v", err)
	}
	for _, bad := range []rotateRequest{{Kind: "controller", FromKey: "x"}, {Kind: rotateNetwork}} {
		path, withDelivery := rotationCommandConfig(t, stateDir, true)
		_ = path
		withDelivery.RotateIdentity = &bad
		if err := withDelivery.validate(); err == nil {
			t.Fatalf("request %+v was accepted", bad)
		}
	}
	_, withDelivery := rotationCommandConfig(t, stateDir, true)
	withDelivery.RotateIdentity = &rotateRequest{Kind: rotateNetwork, FromKey: "abc"}
	if err := withDelivery.validate(); err != nil {
		t.Fatalf("valid request refused: %v", err)
	}
}

// A request that names a key the device no longer holds does nothing: it is
// how an applied request stays harmless when it is left in the config.
func TestConfiguredRotationIsIdempotentOnTheKeyItNames(t *testing.T) {
	store, stateDir, _, receipt := admittedStore(t)
	defer store.close()
	_, cfg := rotationCommandConfig(t, stateDir, true)
	var logged []string
	logf := func(format string, args ...any) { logged = append(logged, fmt.Sprintf(format, args...)) }
	for kind, from := range map[string]string{rotateSigning: "ed25519:not-the-current-key", rotateNetwork: "00"} {
		cfg.RotateIdentity = &rotateRequest{Kind: kind, FromKey: from}
		got, err := applyConfiguredRotation(t.Context(), cfg, store, logf)
		if err != nil || got.SigningKeyID != receipt.SigningKeyID || got.NetworkPublicKey != receipt.NetworkPublicKey {
			t.Fatalf("%s request for another key: %v %+v", kind, err, got)
		}
	}
	if len(logged) != 2 || !strings.Contains(logged[0], "already applied") {
		t.Fatalf("log = %q", logged)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "rotation.journal")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a no-op request wrote a journal: %v", err)
	}
}

func TestConfiguredSigningRotationRefusesQueuedEvidence(t *testing.T) {
	store, stateDir, i, receipt := admittedStore(t)
	defer store.close()
	_, cfg := rotationCommandConfig(t, stateDir, true)
	spool, err := openEvidenceSpool(cfg.EvidenceDir, cfg.MaxEvidenceBytes, cfg.MaxEvidenceRecords, i.signing.Public().(ed25519.PublicKey), receipt)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := store.signEvidence(testPayload(receipt.DeviceID), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := spool.append(envelope); err != nil {
		t.Fatal(err)
	}
	spool.close()
	cfg.RotateIdentity = &rotateRequest{Kind: rotateSigning, FromKey: receipt.SigningKeyID}
	if _, err := applyConfiguredRotation(t.Context(), cfg, store, func(string, ...any) {}); !errors.Is(err, errRotationQueuedEvidence) {
		t.Fatalf("queued evidence error = %v", err)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "rotation.journal")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a refused request wrote a journal: %v", err)
	}
}
