// Package version reports which release a Device Audit binary came from.
package version

import (
	"regexp"
	"runtime/debug"
	"strconv"
)

// stamped is set by release and image builds:
//
//	go build -ldflags "-X github.com/i-got-this-faa/device-audit/internal/version.stamped=v1.2.3"
var stamped string

var (
	valid = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}$`)
	// release matches a tag, or git describe output for a commit after one.
	release = regexp.MustCompile(`^v(\d{1,6})\.(\d{1,6})\.(\d{1,6})(?:-(\d{1,6})-g[0-9a-f]+)?(?:-dirty)?$`)
)

// Current is this binary's version, or "dev" for a build without one.
func Current() string {
	if Valid(stamped) {
		return stamped
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "(devel)" && Valid(info.Main.Version) {
		return info.Main.Version
	}
	return "dev"
}

// Valid reports whether v is safe to store and show as a version.
func Valid(v string) bool { return valid.MatchString(v) }

// Older reports whether a is an earlier release than b. Versions that are not
// release tags or commits counted from one have no order, so it returns false.
func Older(a, b string) bool {
	x, y := release.FindStringSubmatch(a), release.FindStringSubmatch(b)
	if x == nil || y == nil {
		return false
	}
	for i := 1; i <= 4; i++ {
		// An absent commit count is the tag itself: Atoi returns 0.
		m, _ := strconv.Atoi(x[i])
		n, _ := strconv.Atoi(y[i])
		if m != n {
			return m < n
		}
	}
	return false
}
