package revocationjournal

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func testKey(t *testing.T) ([]byte, []byte) {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := DeriveKey(private)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func open(t *testing.T, dir string, key []byte, deployment string) *Journal {
	t.Helper()
	j, err := Open(Options{Dir: dir, Key: key, DeploymentID: deployment, Now: func() time.Time { return time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC) }})
	if err != nil {
		t.Fatal(err)
	}
	return j
}

func revoked(device string) Entry {
	return Entry{Kind: KindDeviceRevoked, DeviceID: device, ReasonReference: "ticket:1", EnrollmentSHA256: strings.Repeat("ab", 32), ActorIssuer: "https://issuer", ActorSubject: "admin"}
}

func TestAppendReadAndReopenKeepTheChain(t *testing.T) {
	dir := t.TempDir()
	key, keyPEM := testKey(t)
	j := open(t, dir, key, "deployment:a")
	for _, device := range []string{"device:1", "device:2"} {
		if _, err := j.Append(revoked(device)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := j.Append(Entry{Kind: KindCheckpoint}); err != nil {
		t.Fatal(err)
	}
	head := j.Head()
	if head.Seq != 3 {
		t.Fatalf("head %+v", head)
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	// A restart re-verifies and continues the chain rather than starting a new one.
	j = open(t, dir, key, "deployment:a")
	if j.Head() != head {
		t.Fatalf("reopened head %+v, want %+v", j.Head(), head)
	}
	if _, err := j.Append(revoked("device:3")); err != nil {
		t.Fatal(err)
	}
	j.Close()
	derived, err := DeriveKeyFromPEM(keyPEM)
	if err != nil || !bytes.Equal(derived, key) {
		t.Fatalf("PEM key derivation: %v", err)
	}
	contents, err := Read(filepath.Join(dir, FileName), key)
	if err != nil {
		t.Fatal(err)
	}
	if len(contents.Entries) != 4 || contents.DeploymentID != "deployment:a" || contents.Entries[3].DeviceID != "device:3" || contents.Head.Seq != 4 {
		t.Fatalf("contents %+v", contents)
	}
	if !contents.Covers(head) || contents.Covers(Head{Seq: 3, MAC: strings.Repeat("0", 64)}) || contents.Covers(Head{Seq: 9, MAC: head.MAC}) || contents.Covers(Head{}) {
		t.Fatal("Covers accepted a head the journal does not hold or refused one it holds")
	}
}

func TestReadRefusesTamperedTruncatedReorderedAndForeignJournals(t *testing.T) {
	key, _ := testKey(t)
	otherKey, _ := testKey(t)
	build := func(deployment string, key []byte) []byte {
		dir := t.TempDir()
		j := open(t, dir, key, deployment)
		for _, device := range []string{"device:1", "device:2", "device:3"} {
			if _, err := j.Append(revoked(device)); err != nil {
				t.Fatal(err)
			}
		}
		j.Close()
		data, err := os.ReadFile(filepath.Join(dir, FileName))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	good := build("deployment:a", key)
	lines := bytes.SplitAfter(good, []byte("\n"))
	cases := []struct {
		name string
		data []byte
		key  []byte
		want string
	}{
		{"edited device id", bytes.Replace(good, []byte("device:2"), []byte("device:9"), 1), key, "fails authentication"},
		{"wrong key", good, otherKey, "fails authentication"},
		{"torn last line", good[:len(good)-7], key, "incomplete"},
		{"deleted middle line", bytes.Join([][]byte{lines[0], lines[2]}, nil), key, "sequence"},
		{"reordered lines", bytes.Join([][]byte{lines[1], lines[0], lines[2]}, nil), key, "sequence"},
		{"repeated line", bytes.Join([][]byte{lines[0], lines[0]}, nil), key, "sequence"},
		{"another journal spliced in", bytes.Join([][]byte{lines[0], build("deployment:a", key)}, nil), key, "sequence"},
		{"another deployment spliced in", bytes.Join([][]byte{lines[0], bytes.SplitAfter(build("deployment:b", key), []byte("\n"))[1]}, nil), key, "chain"},
		{"not json", []byte("garbage\n"), key, "not a journal record"},
		{"unknown field", []byte(`{"entry":{},"mac":"x","extra":1}` + "\n"), key, "not a journal record"},
		{"empty", nil, key, "empty"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), FileName)
			if err := os.WriteFile(path, test.data, 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := Read(path, test.key)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Read = %v, want error containing %q", err, test.want)
			}
		})
	}
	// A cut at a line boundary leaves a valid, shorter journal. That is why a
	// backup records the head it saw: Covers is the check, not Read.
	short := filepath.Join(t.TempDir(), FileName)
	if err := os.WriteFile(short, bytes.Join(lines[:2], nil), 0o600); err != nil {
		t.Fatal(err)
	}
	contents, err := Read(short, key)
	if err != nil || len(contents.Entries) != 2 {
		t.Fatalf("a boundary cut must still verify: %v", err)
	}
	full := filepath.Join(t.TempDir(), FileName)
	os.WriteFile(full, good, 0o600)
	whole, _ := Read(full, key)
	if contents.Covers(whole.Head) {
		t.Fatal("a shortened journal claims to hold the full head")
	}
}

func TestOpenRefusesAForeignDeploymentAndHealsATornTail(t *testing.T) {
	dir := t.TempDir()
	key, _ := testKey(t)
	j := open(t, dir, key, "deployment:a")
	if _, err := j.Append(revoked("device:1")); err != nil {
		t.Fatal(err)
	}
	j.Close()
	if _, err := Open(Options{Dir: dir, Key: key, DeploymentID: "deployment:b"}); err == nil || !strings.Contains(err.Error(), "belongs to deployment") {
		t.Fatalf("foreign deployment: %v", err)
	}
	other, _ := testKey(t)
	if _, err := Open(Options{Dir: dir, Key: other, DeploymentID: "deployment:a"}); err == nil {
		t.Fatal("a journal opened under the wrong key")
	}
	path := filepath.Join(dir, FileName)
	file, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	file.WriteString(`{"entry":{"version":"half`)
	file.Close()
	j = open(t, dir, key, "deployment:a")
	defer j.Close()
	if j.Head().Seq != 1 {
		t.Fatalf("head after healing %+v", j.Head())
	}
	if _, err := j.Append(revoked("device:2")); err != nil {
		t.Fatal(err)
	}
	if contents, err := Read(path, key); err != nil || len(contents.Entries) != 2 {
		t.Fatalf("journal after healing: %v", err)
	}
	// One controller at a time.
	if _, err := Open(Options{Dir: dir, Key: key, DeploymentID: "deployment:a"}); err == nil || !strings.Contains(err.Error(), "in use") {
		t.Fatalf("second writer: %v", err)
	}
}

func TestAppendValidatesAndSerializesConcurrentWriters(t *testing.T) {
	dir := t.TempDir()
	key, _ := testKey(t)
	j := open(t, dir, key, "deployment:a")
	defer j.Close()
	for _, bad := range []Entry{{Kind: "nope"}, {Kind: KindDeviceRevoked, DeviceID: "d", ActorIssuer: "i", ActorSubject: "s"},
		{Kind: KindConsoleRoleSet, Issuer: "i", Subject: "s"}, {Kind: KindDeviceRetired}} {
		if _, err := j.Append(bad); err == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
	if j.Head().Seq != 0 {
		t.Fatal("a refused entry advanced the head")
	}
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := j.Append(revoked("device:x")); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	contents, err := Read(filepath.Join(dir, FileName), key)
	if err != nil || len(contents.Entries) != 20 {
		t.Fatalf("concurrent appends: %v", err)
	}
	if err := j.Healthy(); err != nil {
		t.Fatal(err)
	}
}

func TestAWriteFailurePoisonsTheJournalUntilRestart(t *testing.T) {
	dir := t.TempDir()
	key, _ := testKey(t)
	j := open(t, dir, key, "deployment:a")
	defer j.Close()
	if _, err := j.Append(revoked("device:1")); err != nil {
		t.Fatal(err)
	}
	j.file.Close() // simulate a disk that stopped accepting writes
	if _, err := j.Append(revoked("device:2")); err == nil {
		t.Fatal("append to a dead file succeeded")
	}
	if _, err := j.Append(Entry{Kind: KindCheckpoint}); err == nil || j.Healthy() == nil {
		t.Fatal("a failed journal accepted a later entry")
	}
}

func TestDeriveKeyIsDomainSeparatedAndRejectsBadKeys(t *testing.T) {
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	a, _ := DeriveKey(private)
	b, _ := DeriveKey(private)
	if !bytes.Equal(a, b) || bytes.Equal(a, private.Seed()) || len(a) != 32 {
		t.Fatal("derived key is not stable, or equals the seed")
	}
	if _, err := DeriveKey(nil); err == nil {
		t.Fatal("empty key accepted")
	}
	if _, err := DeriveKeyFromPEM([]byte("ack")); err == nil {
		t.Fatal("non-PEM accepted")
	}
}
