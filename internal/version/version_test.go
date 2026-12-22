package version

import "testing"

func TestOlderOrdersReleasesAndCommitsAfterThem(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"v1.0.3", "v1.1.0", true},
		{"v1.9.0", "v1.10.0", true},
		{"v1.1.0", "v1.0.3", false},
		{"v1.1.0", "v1.1.0", false},
		// git describe names a commit after v1.1.0; semantic versioning would order it before.
		{"v1.1.0", "v1.1.0-12-g3b79e89", true},
		{"v1.1.0-12-g3b79e89", "v1.1.0", false},
		{"v1.1.0-9-gabcdef0", "v1.1.0-12-g3b79e89-dirty", true},
		// A development build cannot be ordered, so it is never called outdated.
		{"dev", "v1.1.0", false},
		{"3b79e89a5895", "v1.1.0", false},
		{"v1.0.3", "dev", false},
	} {
		if got := Older(c.a, c.b); got != c.want {
			t.Errorf("Older(%q, %q)=%v want %v", c.a, c.b, got, c.want)
		}
	}
}

func TestValidRefusesTextThatIsNotAVersion(t *testing.T) {
	for _, v := range []string{"", "-x", "v1 2", "v1\n", "<b>", string(make([]byte, 65))} {
		if Valid(v) {
			t.Errorf("accepted %q", v)
		}
	}
	if !Valid(Current()) {
		t.Errorf("Current()=%q is not valid", Current())
	}
}
