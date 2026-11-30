package backup

import (
	"bytes"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func testKeys(t *testing.T, passphrase string) keySet {
	t.Helper()
	kdf, err := newKDF()
	if err != nil {
		t.Fatal(err)
	}
	keys, err := deriveKeys([]byte(passphrase), kdf)
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

func sealBytes(t *testing.T, keys keySet, label string, plain []byte) []byte {
	t.Helper()
	aead, err := keys.aead()
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	writer, err := newSealWriter(&out, aead, label)
	if err != nil {
		t.Fatal(err)
	}
	// Write in odd pieces so chunking does not depend on caller boundaries.
	for rest := plain; len(rest) > 0; {
		n := min(len(rest), 9973)
		if _, err := writer.Write(rest[:n]); err != nil {
			t.Fatal(err)
		}
		rest = rest[n:]
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestSealRoundTripAtChunkBoundaries(t *testing.T) {
	keys := testKeys(t, "correct horse battery staple")
	aead, _ := keys.aead()
	for _, size := range []int{0, 1, sealChunkSize - 1, sealChunkSize, sealChunkSize + 1, 3*sealChunkSize + 17} {
		plain := make([]byte, size)
		_, _ = rand.Read(plain)
		sealed := sealBytes(t, keys, "database", plain)
		var out bytes.Buffer
		n, err := openSealed(bytes.NewReader(sealed), aead, "database", &out)
		if err != nil || n != int64(size) || !bytes.Equal(out.Bytes(), plain) {
			t.Fatalf("size %d: n=%d err=%v equal=%v", size, n, err, bytes.Equal(out.Bytes(), plain))
		}
	}
}

func TestSealRejectsTamperTruncationAndSubstitution(t *testing.T) {
	keys := testKeys(t, "correct horse battery staple")
	aead, _ := keys.aead()
	plain := make([]byte, 3*sealChunkSize+5)
	_, _ = rand.Read(plain)
	sealed := sealBytes(t, keys, "secrets", plain)
	chunk := sealChunkSize + aead.Overhead()
	header := len(sealMagic) + noncePrefix

	flipped := bytes.Clone(sealed)
	flipped[header+10] ^= 1
	dropLast := sealed[:header+3*chunk]                                                  // a whole final chunk removed
	dropMiddle := append(bytes.Clone(sealed[:header+chunk]), sealed[header+2*chunk:]...) // a chunk removed from the middle
	swapped := bytes.Clone(sealed)
	copy(swapped[header:header+chunk], sealed[header+chunk:header+2*chunk])
	copy(swapped[header+chunk:header+2*chunk], sealed[header:header+chunk])
	extended := append(bytes.Clone(sealed), sealed[header:header+chunk]...)
	for name, data := range map[string][]byte{"flipped bit": flipped, "dropped final chunk": dropLast, "dropped middle chunk": dropMiddle, "reordered chunks": swapped, "appended chunk": extended, "cut short": sealed[:len(sealed)-1], "empty": nil} {
		if _, err := openSealed(bytes.NewReader(data), aead, "secrets", &bytes.Buffer{}); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if _, err := openSealed(bytes.NewReader(sealed), aead, "config", &bytes.Buffer{}); !errors.Is(err, errSealAuth) {
		t.Fatalf("a component sealed as secrets opened as config: %v", err)
	}
	other := testKeys(t, "a different passphrase entirely")
	otherAEAD, _ := other.aead()
	if _, err := openSealed(bytes.NewReader(sealed), otherAEAD, "secrets", &bytes.Buffer{}); err == nil {
		t.Fatal("wrong key accepted")
	}
}

func TestPassphraseFileRules(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string, mode os.FileMode) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	if _, err := readPassphrase(""); err == nil {
		t.Fatal("no passphrase accepted")
	}
	if _, err := readPassphrase(write("short", "short\n", 0o600)); err == nil {
		t.Fatal("short passphrase accepted")
	}
	got, err := readPassphrase(write("good", "a long enough passphrase\n", 0o600))
	if err != nil || string(got) != "a long enough passphrase" {
		t.Fatalf("good passphrase: %q %v", got, err)
	}
	if runtime.GOOS != "windows" {
		if _, err := readPassphrase(write("open", "a long enough passphrase\n", 0o644)); err == nil {
			t.Fatal("world-readable passphrase file accepted")
		}
	}
}

func TestKDFRefusesChangedParameters(t *testing.T) {
	kdf, _ := newKDF()
	kdf.N = 2
	if _, err := deriveKeys([]byte("a long enough passphrase"), kdf); err == nil {
		t.Fatal("manifest-chosen scrypt cost accepted")
	}
}
