// Package docs holds checks on the repository's documentation. It has no
// production code.
package docs

// DOC07 #146: the requirement-to-evidence table and the README limits section
// are documentation, so these tests fail when they drift or lose a link.

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var (
	rqRow       = regexp.MustCompile(`^\| (RQ-\d+) \|`)
	issueLink   = regexp.MustCompile(`\]\(https://github\.com/i-got-this-faa/device-audit/issues/\d+\)`)
	relativeMD  = regexp.MustCompile(`\]\(([^)#:]+\.md)(?:#[^)]*)?\)`)
	anyRelative = regexp.MustCompile(`\]\(([^)#:]+)(?:#[^)]*)?\)`)
)

const traceHeading = "## Requirement-to-evidence traceability, DOC07 #146"

func read(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestEveryRequirementLinksTaskAndEvidence(t *testing.T) {
	text := read(t, "requirements.md")
	start := strings.Index(text, traceHeading)
	if start < 0 {
		t.Fatal("requirements.md has no traceability section")
	}
	before, section := text[:start], text[start:]
	if end := strings.Index(section[len(traceHeading):], "\n## "); end >= 0 {
		section = section[:len(traceHeading)+end]
	}
	want := map[string]bool{}
	for _, line := range strings.Split(before, "\n") {
		if m := rqRow.FindStringSubmatch(line); m != nil {
			want[m[1]] = true
		}
	}
	if len(want) != 11 {
		t.Fatalf("expected the 11 requirement identifiers RQ-01 to RQ-11, found %d", len(want))
	}
	got := map[string]bool{}
	for _, line := range strings.Split(section, "\n") {
		m := rqRow.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		got[m[1]] = true
		cells := strings.Split(line, "|")
		if len(cells) != 6 {
			t.Fatalf("%s: row needs requirement, tasks, evidence and not-shown cells: %s", m[1], line)
		}
		if !issueLink.MatchString(cells[2]) {
			t.Errorf("%s: no task issue link", m[1])
		}
		if !relativeMD.MatchString(cells[3]) {
			t.Errorf("%s: no evidence record link", m[1])
		}
		if strings.TrimSpace(cells[4]) == "" {
			t.Errorf("%s: the limits cell is empty", m[1])
		}
	}
	for rq := range want {
		if !got[rq] {
			t.Errorf("%s has no traceability row", rq)
		}
	}
	for rq := range got {
		if !want[rq] {
			t.Errorf("%s has a traceability row but no requirement definition", rq)
		}
	}
	for _, m := range anyRelative.FindAllStringSubmatch(section, -1) {
		if _, err := os.Stat(filepath.Join(".", filepath.FromSlash(m[1]))); err != nil {
			t.Errorf("traceability link %q does not exist", m[1])
		}
	}
}

func TestReadmeStatesLimitsAndMakesNoUnsupportedClaim(t *testing.T) {
	readme := read(t, "../README.md")
	start := strings.Index(readme, "## Status and limits")
	if start < 0 {
		t.Fatal("README.md has no Status and limits section")
	}
	section := readme[start:]
	if end := strings.Index(section[3:], "\n## "); end >= 0 {
		section = section[:3+end]
	}
	lower := strings.ToLower(section)
	for _, topic := range []string{"fixtures", "platforms", "unsupported", "model", "privacy", "chain", "patent", "legal coverage"} {
		if !strings.Contains(lower, topic) {
			t.Errorf("the README limits section does not cover %q", topic)
		}
	}
	for _, target := range []string{"docs/requirements.md#requirement-to-evidence-traceability-doc07-146", "docs/operations/api-reference.md", "docs/source/patent-map.md"} {
		if !strings.Contains(section, "("+target) {
			t.Errorf("the README limits section does not link %s", target)
		}
	}
	// Whole-file scan: phrases that would assert something this repository
	// has not shown. Negations such as "no privacy guarantee is claimed" pass.
	for _, claim := range []string{"implements the patent", "patent-compliant", "patent compliant", "is legally compliant", "provides legal coverage", "production-ready", "production ready", "guarantees privacy", "privacy is guaranteed"} {
		if strings.Contains(strings.ToLower(readme), claim) {
			t.Errorf("README.md asserts %q", claim)
		}
	}
	for _, m := range anyRelative.FindAllStringSubmatch(section, -1) {
		if _, err := os.Stat(filepath.Join("..", filepath.FromSlash(m[1]))); err != nil {
			t.Errorf("README link %q does not exist", m[1])
		}
	}
}
