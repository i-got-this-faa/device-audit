package controller

import (
	"crypto/rand"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

const (
	installCodeLifetime = 15 * time.Minute
	// installCodeLength gives 50 random bits. Even 100,000 guesses a second for
	// the whole lifetime find a code with a chance below one in ten million.
	// There is no lockout, because any caller could use it to block real codes.
	installCodeLength = 10
	// installCodeAlphabet is Crockford base 32, without I, L, O and U.
	installCodeAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
)

// installCodes maps short codes to installer keys. It stays in memory because
// the controller must never store a key. A restart only ends the live codes.
type installCodes struct {
	mu    sync.Mutex
	codes map[string]installCode
}

type installCode struct {
	key     string
	expires time.Time
}

func (c *installCodes) issue(key string, now time.Time) (string, time.Time) {
	var random [installCodeLength]byte
	_, _ = rand.Read(random[:]) // It never returns an error.
	for i, b := range random {
		random[i] = installCodeAlphabet[b&31]
	}
	code, expires := string(random[:]), now.Add(installCodeLifetime)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.codes == nil {
		c.codes = map[string]installCode{}
	}
	for old, entry := range c.codes {
		if !now.Before(entry.expires) {
			delete(c.codes, old)
		}
	}
	c.codes[code] = installCode{key, expires}
	return code[:installCodeLength/2] + "-" + code[installCodeLength/2:], expires
}

var installCodeTypos = strings.NewReplacer("-", "", "O", "0", "I", "1", "L", "1")

// lookup returns the key for a typed code, or false when no live code matches.
func (c *installCodes) lookup(typed string, now time.Time) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.codes[installCodeTypos.Replace(strings.ToUpper(typed))]
	if !ok || !now.Before(entry.expires) {
		return "", false
	}
	return entry.key, true
}

// installScriptByCode serves the onboarding script to `curl …/i/<code> | sh`.
func (s *EnrollmentService) installScriptByCode(w http.ResponseWriter, r *http.Request) {
	key, ok := s.installCodes.lookup(r.PathValue("code"), s.repository.now())
	if !ok {
		enrollmentError(w, contracts.EnvelopeRejectionBootstrapInvalid, http.StatusNotFound)
		return
	}
	s.writeInstallScript(w, r, key)
}
