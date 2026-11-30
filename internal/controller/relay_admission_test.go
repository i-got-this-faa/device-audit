package controller

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/networking/relay"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// SEC13 #312: relay admission follows the device lifecycle.

func testControllerNetworkKey(t *testing.T) string {
	t.Helper()
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(private.PublicKey().Bytes())
}

// newTestAdmission binds a relay admission file the way an operator's bootstrap
// leaves it: holding only the controller's key.
func newTestAdmission(t *testing.T, repository *PostgresRepository) (*RelayAdmission, string, string) {
	t.Helper()
	controllerKey := testControllerNetworkKey(t)
	path := filepath.Join(t.TempDir(), "relay-admission.json")
	initial := `{"version":"` + RelayAdmissionVersion + `","network_public_keys":["` + controllerKey + `"]}` + "\n"
	if err := os.WriteFile(path, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}
	admission, err := NewRelayAdmission(repository, path, controllerKey)
	if err != nil {
		t.Fatal(err)
	}
	return admission, path, controllerKey
}

// admitted reads the file through the relay's own loader, so a file the relay
// would refuse fails here too.
func admitted(t *testing.T, path string) map[string]bool {
	t.Helper()
	keys, err := relay.LoadAdmission(path)
	if err != nil {
		t.Fatalf("the relay cannot load the admission file: %v", err)
	}
	out := map[string]bool{}
	for k := range keys {
		raw := k.Raw32()
		out[hex.EncodeToString(raw[:])] = true
	}
	return out
}

func TestRelayAdmissionFollowsEnrollmentRevocationAndRetirement(t *testing.T) {
	b := newEnrollmentTestBed(t)
	ctx := context.Background()
	admission, path, controllerKey := newTestAdmission(t, b.repo)
	one := enrollMeshTestDevice(t, b, "device:admit-one")
	two := enrollMeshTestDevice(t, b, "device:admit-two")
	three := enrollMeshTestDevice(t, b, "device:admit-three")

	// The failing reproducer: before this change the file stayed as the operator
	// left it, so an enrolled device was not admitted and a revoked one stayed.
	if got := admitted(t, path); len(got) != 1 || !got[controllerKey] {
		t.Fatalf("the file before the first publication: %v", got)
	}
	if changed, err := admission.Sync(ctx); err != nil || !changed {
		t.Fatalf("first sync: changed=%v err=%v", changed, err)
	}
	// Enrollment added the keys without a manual edit; the controller's key stays.
	got := admitted(t, path)
	for _, key := range []string{controllerKey, one.peer, two.peer, three.peer} {
		if !got[key] {
			t.Fatalf("%s is not admitted after enrollment: %v", key, got)
		}
	}
	if changed, err := admission.Sync(ctx); err != nil || changed {
		t.Fatalf("an unchanged set must not rewrite the file: changed=%v err=%v", changed, err)
	}

	// Revocation removes the key.
	if _, created, err := b.repo.RevokeDevice(ctx, contracts.DeviceRevocationRequestV1{SchemaVersion: contracts.DeviceRevocationRequestV1Version, DeviceID: one.id, ReasonReference: "compromised:1"}, "https://id.example.test", "admin"); err != nil || !created {
		t.Fatal(err)
	}
	if _, err := admission.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if got := admitted(t, path); got[one.peer] || !got[two.peer] || !got[three.peer] || !got[controllerKey] {
		t.Fatalf("after revoking one: %v", got)
	}
	// Retirement removes it, and removal keeps it removed.
	if _, _, err := b.repo.RetireDevice(ctx, DeviceLifecycleRequestV1{SchemaVersion: DeviceLifecycleRequestVersion, DeviceID: two.id, ReasonReference: "decommission:2"}, "https://id.example.test", "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := admission.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if got := admitted(t, path); got[two.peer] || !got[three.peer] {
		t.Fatalf("after retiring two: %v", got)
	}
	if _, _, err := b.repo.RemoveDevice(ctx, DeviceLifecycleRequestV1{SchemaVersion: DeviceLifecycleRequestVersion, DeviceID: one.id, ReasonReference: "decommission:1"}, "https://id.example.test", "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := admission.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if got := admitted(t, path); got[one.peer] || got[two.peer] || len(got) != 2 {
		t.Fatalf("after removing one: %v", got)
	}
	// The file keeps the mode the operator gave it, and no temporary file stays.
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("mode: %v %v", info, err)
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".relay-admission-*")); len(left) != 0 {
		t.Fatalf("temporary files left behind: %v", left)
	}
}

func TestRelayAdmissionRunPublishesAfterACommitWithoutWaitingForTheTick(t *testing.T) {
	b := newEnrollmentTestBed(t)
	admission, path, _ := newTestAdmission(t, b.repo)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { admission.Run(ctx, time.Hour); close(done) }()
	defer func() { cancel(); <-done }()
	device := enrollMeshTestDevice(t, b, "device:admit-async") // commit notifies the publisher
	waitFor := func(want bool) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if admitted(t, path)[device.peer] == want {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("the admission file never reached admitted=%v for the device", want)
	}
	waitFor(true)
	if _, _, err := b.repo.RevokeDevice(context.Background(), contracts.DeviceRevocationRequestV1{SchemaVersion: contracts.DeviceRevocationRequestV1Version, DeviceID: device.id, ReasonReference: "compromised:async"}, "https://id.example.test", "admin"); err != nil {
		t.Fatal(err)
	}
	waitFor(false)
}

func TestRelayAdmissionNeverServesAPartialFile(t *testing.T) {
	b := newEnrollmentTestBed(t)
	ctx := context.Background()
	admission, path, _ := newTestAdmission(t, b.repo)
	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Add(1)
	go func() { // a relay reading on every admission while the controller republishes
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			if _, err := relay.LoadAdmission(path); err != nil {
				t.Errorf("a reader saw an unusable admission file: %v", err)
				return
			}
		}
	}()
	for i := range 12 {
		enrollMeshTestDevice(t, b, "device:partial-"+string(rune('a'+i)))
		if _, err := admission.Sync(ctx); err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	wg.Wait()
}

func TestRelayAdmissionFailureKeepsThePreviousFileAndIsVisible(t *testing.T) {
	b := newEnrollmentTestBed(t)
	ctx := context.Background()
	admission, path, _ := newTestAdmission(t, b.repo)
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	admission.now = func() time.Time { return now }
	admission.interval = 30 * time.Second
	if err := admission.Probe(ctx); err == nil {
		t.Fatal("the dependency was healthy before the first publication")
	}
	device := enrollMeshTestDevice(t, b, "device:fail-closed")
	if _, err := admission.Sync(ctx); err != nil || admission.Probe(ctx) != nil {
		t.Fatalf("healthy publication: %v", err)
	}
	before, _ := os.ReadFile(path)

	// Revoke while the file cannot be replaced: a directory now occupies the
	// path's place in the rename, as a stand-in for an unwritable target.
	if _, _, err := b.repo.RevokeDevice(ctx, contracts.DeviceRevocationRequestV1{SchemaVersion: contracts.DeviceRevocationRequestV1Version, DeviceID: device.id, ReasonReference: "compromised:blocked"}, "https://id.example.test", "admin"); err != nil {
		t.Fatal(err)
	}
	blocked := admission.path
	admission.path = filepath.Join(filepath.Dir(path), "blocked")
	if err := os.MkdirAll(filepath.Join(admission.path, "child"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := admission.Sync(ctx); err == nil {
		t.Fatal("publishing over an unusable target succeeded")
	}
	if err := admission.Probe(ctx); err == nil || !strings.Contains(err.Error(), "publish") {
		t.Fatalf("the dependency must fail after a failed publication: %v", err)
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".relay-admission-*")); len(left) != 0 {
		t.Fatalf("a failed publication left a temporary file: %v", left)
	}
	// The real file is untouched: complete, parseable, and still the old set.
	after, _ := os.ReadFile(blocked)
	if string(after) != string(before) || !admitted(t, blocked)[device.peer] {
		t.Fatal("a failed publication changed the previous file")
	}
	// A missing directory is refused as unwritable.
	admission.path = filepath.Join(t.TempDir(), "gone", "relay-admission.json")
	if _, err := admission.Sync(ctx); err == nil || !strings.Contains(err.Error(), "not writable") {
		t.Fatalf("missing directory: %v", err)
	}
	// Recovery clears it.
	admission.path = blocked
	if _, err := admission.Sync(ctx); err != nil || admission.Probe(ctx) != nil || admitted(t, blocked)[device.peer] {
		t.Fatalf("recovery: %v", err)
	}
	// And a publisher that stops refreshing is reported after three intervals.
	now = now.Add(91 * time.Second)
	if err := admission.Probe(ctx); err == nil || !strings.Contains(err.Error(), "not been refreshed") {
		t.Fatalf("stale publisher: %v", err)
	}
}

func TestRelayAdmissionKeysAreCanonicalAndRefuseABadControllerKey(t *testing.T) {
	b := newEnrollmentTestBed(t)
	for _, bad := range []string{"", "nodekey:abc", strings.Repeat("00", 32), strings.Repeat("zz", 32)} {
		if _, err := NewRelayAdmission(b.repo, filepath.Join(t.TempDir(), "a.json"), bad); err == nil {
			t.Fatalf("controller key %q accepted", bad)
		}
	}
	if _, err := NewRelayAdmission(b.repo, "relative.json", testControllerNetworkKey(t)); err == nil {
		t.Fatal("relative path accepted")
	}
	if _, err := NewRelayAdmission(b.repo, filepath.Join(t.TempDir(), "missing", "a.json"), testControllerNetworkKey(t)); err == nil {
		t.Fatal("missing directory accepted")
	}
	admission, _, controllerKey := newTestAdmission(t, b.repo)
	keys, err := admission.Keys(context.Background())
	if err != nil || !slices.Equal(keys, []string{controllerKey}) {
		t.Fatalf("keys=%v err=%v", keys, err)
	}
	if !slices.IsSorted(keys) {
		t.Fatal("keys must be sorted so an unchanged set never rewrites the file")
	}
}
