package backup

import (
	"archive/tar"
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestArchiveRoundTripPreservesContentAndModes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits are not preserved on Windows")
	}
	source := filepath.Join(t.TempDir(), "src")
	writeTree(t, source, map[string]string{"a.key": "key a", "mesh/state.json": "{}", "mesh/deep/x": "x"})
	if err := os.Mkdir(filepath.Join(source, "empty"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(source, "a.key"), 0o640); err != nil {
		t.Fatal(err)
	}
	var archive bytes.Buffer
	entries, err := archiveDir(source, &archive)
	if err != nil {
		t.Fatal(err)
	}
	scanned, err := scanTar(bytes.NewReader(archive.Bytes()))
	if err != nil || len(diffEntries(entries, scanned)) != 0 {
		t.Fatalf("scan differs: %v %v", err, diffEntries(entries, scanned))
	}
	dest := filepath.Join(t.TempDir(), "dest")
	if err := extractTar(bytes.NewReader(archive.Bytes()), dest, 0o700); err != nil {
		t.Fatal(err)
	}
	if problems := diffEntries(entries, mustScan(dest)); len(problems) != 0 {
		t.Fatalf("restored tree differs: %v", problems)
	}
	if runtime.GOOS != "windows" {
		info, _ := os.Stat(filepath.Join(dest, "a.key"))
		if info.Mode().Perm() != 0o640 {
			t.Fatalf("mode not preserved: %v", info.Mode())
		}
	}
}

func TestArchiveRefusesSymlinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	source := t.TempDir()
	writeTree(t, source, map[string]string{"a": "a"})
	if err := os.Symlink("/etc/passwd", filepath.Join(source, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := archiveDir(source, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("symlink archived: %v", err)
	}
}

func TestExtractRefusesEscapesAndSpecialEntries(t *testing.T) {
	for name, header := range map[string]tar.Header{
		"parent escape":    {Typeflag: tar.TypeReg, Name: "../evil", Size: 1, Mode: 0o600},
		"absolute":         {Typeflag: tar.TypeReg, Name: "/tmp/evil", Size: 1, Mode: 0o600},
		"nested escape":    {Typeflag: tar.TypeReg, Name: "a/../../evil", Size: 1, Mode: 0o600},
		"symlink":          {Typeflag: tar.TypeSymlink, Name: "link", Linkname: "/etc/passwd"},
		"hard link":        {Typeflag: tar.TypeLink, Name: "link", Linkname: "a"},
		"device":           {Typeflag: tar.TypeChar, Name: "dev"},
		"backslash parent": {Typeflag: tar.TypeReg, Name: `..\evil`, Size: 1, Mode: 0o600},
	} {
		var archive bytes.Buffer
		writer := tar.NewWriter(&archive)
		h := header
		if err := writer.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if h.Size > 0 {
			_, _ = writer.Write([]byte("x"))
		}
		_ = writer.Close()
		parent := t.TempDir()
		if err := extractTar(bytes.NewReader(archive.Bytes()), filepath.Join(parent, "dest"), 0o700); err == nil {
			t.Errorf("%s accepted", name)
		}
		if _, err := os.Stat(filepath.Join(parent, "evil")); err == nil {
			t.Errorf("%s wrote outside the destination", name)
		}
	}
}

func TestDiffEntriesNamesEveryKindOfDifference(t *testing.T) {
	want := []FileEntry{{Path: "a", Type: "file", Mode: 0o600, Size: 1, SHA256: "x"}, {Path: "b", Type: "file", Mode: 0o600, Size: 1, SHA256: "y"}, {Path: "c", Type: "file", Mode: 0o600, Size: 1, SHA256: "z"}}
	got := []FileEntry{{Path: "a", Type: "file", Mode: 0o644, Size: 1, SHA256: "x"}, {Path: "b", Type: "file", Mode: 0o600, Size: 1, SHA256: "changed"}, {Path: "extra", Type: "file"}}
	problems := strings.Join(diffEntries(want, got), "; ")
	for _, expected := range []string{"mode of a", "content differs: b", "missing c", "unexpected extra"} {
		if !strings.Contains(problems, expected) {
			t.Errorf("missing %q in %q", expected, problems)
		}
	}
}
