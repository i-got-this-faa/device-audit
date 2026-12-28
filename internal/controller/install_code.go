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
	// maxInstallCodeMisses is the number of wrong codes accepted per minute
	// from all callers together. A code has 40 random bits, so a guesser gets
	// at most 4,500 tries at one in a trillion.
	maxInstallCodeMisses = 300
	// installCodeAlphabet is Crockford base 32, without I, L, O and U.
	installCodeAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
)

// installCodes maps short codes to installer keys. It stays in memory because
// the controller must never store a key. A restart only ends the live codes.
type installCodes struct {
	mu     sync.Mutex
	codes  map[string]installCode
	minute time.Time
	misses int
}

type installCode struct {
	key     string
	expires time.Time
}

func (c *installCodes) issue(key string, now time.Time) (string, time.Time) {
	var random [8]byte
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
	return code[:4] + "-" + code[4:], expires
}

var installCodeTypos = strings.NewReplacer("-", "", "O", "0", "I", "1", "L", "1")

// lookup returns the key for a typed code. After too many wrong codes in one
// minute it refuses every code until the next, so guessing cannot continue.
func (c *installCodes) lookup(typed string, now time.Time) (key string, status int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if minute := now.Truncate(time.Minute); !minute.Equal(c.minute) {
		c.minute, c.misses = minute, 0
	}
	if c.misses >= maxInstallCodeMisses {
		return "", http.StatusTooManyRequests
	}
	entry, ok := c.codes[installCodeTypos.Replace(strings.ToUpper(typed))]
	if !ok || !now.Before(entry.expires) {
		c.misses++
		return "", http.StatusNotFound
	}
	return entry.key, http.StatusOK
}

// installScriptByCode serves the onboarding script to `curl …/i/<code> | sh`.
func (s *EnrollmentService) installScriptByCode(w http.ResponseWriter, r *http.Request) {
	key, status := s.installCodes.lookup(r.PathValue("code"), s.repository.now())
	if status != http.StatusOK {
		if status == http.StatusTooManyRequests {
			w.Header().Set("Retry-After", "60")
		}
		enrollmentError(w, contracts.EnvelopeRejectionBootstrapInvalid, status)
		return
	}
	s.writeInstallScript(w, r, key)
}
