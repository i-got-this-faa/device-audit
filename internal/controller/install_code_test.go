package controller

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestInstallCodes(t *testing.T) {
	var codes installCodes
	now := time.Date(2026, 12, 29, 9, 0, 0, 0, time.UTC)
	code, expires := codes.issue("key", now)
	if len(code) != 9 || code[4] != '-' || !expires.Equal(now.Add(installCodeLifetime)) {
		t.Fatalf("code %q expires %s", code, expires)
	}
	typo := strings.NewReplacer("0", "o", "1", "l", "-", "").Replace(strings.ToLower(code))
	for _, typed := range []string{code, typo} {
		if key, status := codes.lookup(typed, expires.Add(-time.Second)); key != "key" || status != http.StatusOK {
			t.Errorf("%q: key %q status %d", typed, key, status)
		}
	}
	if key, status := codes.lookup(code, expires); key != "" || status != http.StatusNotFound {
		t.Errorf("expired code: key %q status %d", key, status)
	}
	codes.issue("later", expires)
	if len(codes.codes) != 1 {
		t.Errorf("%d codes kept, want the live one", len(codes.codes))
	}
}

func TestInstallCodeGuessLimit(t *testing.T) {
	var codes installCodes
	now := time.Date(2026, 12, 29, 9, 0, 0, 0, time.UTC)
	code, _ := codes.issue("key", now)
	for range maxInstallCodeMisses {
		if _, status := codes.lookup("wrong", now); status != http.StatusNotFound {
			t.Fatalf("wrong code: status %d", status)
		}
	}
	if key, status := codes.lookup(code, now.Add(59*time.Second)); key != "" || status != http.StatusTooManyRequests {
		t.Errorf("after too many guesses: key %q status %d", key, status)
	}
	if key, _ := codes.lookup(code, now.Add(time.Minute)); key != "key" {
		t.Error("the next minute still refuses a valid code")
	}
}
