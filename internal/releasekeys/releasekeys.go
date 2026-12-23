// Package releasekeys holds the public keys that may sign an agent release.
package releasekeys

import (
	"crypto/ed25519"
	"encoding/hex"
	"strings"
)

// trusted lists Ed25519 public keys in hex, separated by commas. To replace a
// key, ship a release that lists both keys, then sign with the new one. A test
// build can set its own key:
//
//	go build -ldflags "-X github.com/i-got-this-faa/device-audit/internal/releasekeys.trusted=<hex>"
var trusted = ""

// Trusted returns the keys. Without any, no agent release can be verified, so
// agents never update themselves.
func Trusted() []ed25519.PublicKey {
	var keys []ed25519.PublicKey
	for _, value := range strings.Split(trusted, ",") {
		if raw, err := hex.DecodeString(value); err == nil && len(raw) == ed25519.PublicKeySize {
			keys = append(keys, raw)
		}
	}
	return keys
}
