package controller

import (
	"strings"
	"testing"
	"time"
)

func TestInstallCodes(t *testing.T) {
	var codes installCodes
	now := time.Date(2026, 12, 29, 9, 0, 0, 0, time.UTC)
	code, expires := codes.issue("key", now)
	if len(code) != 11 || code[5] != '-' || !expires.Equal(now.Add(installCodeLifetime)) {
		t.Fatalf("code %q expires %s", code, expires)
	}
	typo := strings.NewReplacer("0", "o", "1", "l", "-", "").Replace(strings.ToLower(code))
	for _, typed := range []string{code, typo} {
		if key, ok := codes.lookup(typed, expires.Add(-time.Second)); key != "key" || !ok {
			t.Errorf("%q: key %q found %t", typed, key, ok)
		}
	}
	if key, ok := codes.lookup(code, expires); key != "" || ok {
		t.Errorf("expired code: key %q found %t", key, ok)
	}
	// Wrong codes must not stop a real one from working.
	for range 1000 {
		if _, ok := codes.lookup("wrong", now); ok {
			t.Fatal("a wrong code was accepted")
		}
	}
	if _, ok := codes.lookup(code, now); !ok {
		t.Error("wrong codes blocked a real one")
	}
	codes.issue("later", expires)
	if len(codes.codes) != 1 {
		t.Errorf("%d codes kept, want the live one", len(codes.codes))
	}
}
