package docs

// FIX06SR #148: the operator guides must still name things that exist. These
// checks cannot show a procedure is right; they show that no guide refers to a
// make target, script, route or test that the repository no longer has, which
// is how a guide goes stale after a fix.

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func operationsGuides(t *testing.T) map[string]string {
	t.Helper()
	guides := map[string]string{}
	files, err := filepath.Glob("operations/*.md")
	if err != nil || len(files) == 0 {
		t.Fatalf("no operations guides found: %v", err)
	}
	for _, file := range files {
		guides[file] = read(t, file)
	}
	return guides
}

func TestOperationsGuidesNameExistingMakeTargets(t *testing.T) {
	makefile := read(t, "../Makefile")
	targets := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^([A-Za-z0-9_.-]+):`).FindAllStringSubmatch(makefile, -1) {
		targets[m[1]] = true
	}
	for _, m := range regexp.MustCompile(`(?m)^\.PHONY:(.*)$`).FindAllStringSubmatch(makefile, -1) {
		for _, name := range strings.Fields(m[1]) {
			targets[name] = true
		}
	}
	use := regexp.MustCompile("`make ([a-z0-9-]+)")
	for file, text := range operationsGuides(t) {
		for _, m := range use.FindAllStringSubmatch(text, -1) {
			if !targets[m[1]] {
				t.Errorf("%s names `make %s`, which is not a Makefile target", file, m[1])
			}
		}
	}
}

func TestOperationsGuidesNameExistingScriptsAndRoutes(t *testing.T) {
	scripts := regexp.MustCompile("`((?:tools|infra|packaging)/[A-Za-z0-9_./-]+\\.(?:sh|ps1|py|md|yml|json))`")
	reference := read(t, "operations/api-reference.md")
	routes := regexp.MustCompile("`((?:/console/api|/admin|/auth|/v1)/[A-Za-z0-9_{}/.-]*)`")
	for file, text := range operationsGuides(t) {
		for _, m := range scripts.FindAllStringSubmatch(text, -1) {
			if _, err := os.Stat(filepath.Join("..", m[1])); err != nil {
				t.Errorf("%s names %s, which does not exist", file, m[1])
			}
		}
		if filepath.Base(file) == "api-reference.md" {
			continue
		}
		for _, m := range routes.FindAllStringSubmatch(text, -1) {
			path := strings.TrimRight(m[1], "/")
			if !strings.Contains(reference, "`"+path+"`") && !strings.Contains(reference, "`"+path+"/") {
				t.Errorf("%s names route %s, which the API reference does not document", file, path)
			}
		}
	}
}

func TestOperationsGuidesNameExistingTests(t *testing.T) {
	var sources strings.Builder
	err := filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == ".git" || d.Name() == "node_modules") {
			return filepath.SkipDir
		}
		if strings.HasSuffix(path, "_test.go") {
			sources.WriteString(read(t, path))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	all := sources.String()
	names := regexp.MustCompile("`(Test[A-Za-z0-9_]+)`")
	for file, text := range operationsGuides(t) {
		for _, m := range names.FindAllStringSubmatch(text, -1) {
			if !strings.Contains(all, "func "+m[1]+"(") {
				t.Errorf("%s names test %s, which does not exist", file, m[1])
			}
		}
	}
}
