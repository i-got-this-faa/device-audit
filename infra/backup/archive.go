package backup

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// FileEntry records one file or directory of a file component.
type FileEntry struct {
	Path   string `json:"path"`
	Type   string `json:"type"` // "file" or "dir"
	Mode   uint32 `json:"mode"`
	Size   int64  `json:"size,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
}

const maxFileBytes = 1 << 30

// archiveDir streams the directory as a tar. Only regular files and
// directories are accepted; a symlink, socket or device is an explicit error
// because restoring it could not be verified.
func archiveDir(root string, out io.Writer) ([]FileEntry, error) {
	info, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", root)
	}
	writer := tar.NewWriter(out)
	var entries []FileEntry
	err = filepath.WalkDir(root, func(current string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if current == root {
			return nil
		}
		rel, err := filepath.Rel(root, current)
		if err != nil {
			return err
		}
		name := filepath.ToSlash(rel)
		fileInfo, err := d.Info()
		if err != nil {
			return err
		}
		mode := uint32(fileInfo.Mode().Perm())
		switch {
		case fileInfo.IsDir():
			entries = append(entries, FileEntry{Path: name, Type: "dir", Mode: mode})
			return writer.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: name + "/", Mode: int64(mode)})
		case fileInfo.Mode().IsRegular():
			if fileInfo.Size() > maxFileBytes {
				return fmt.Errorf("%s is larger than the %d byte limit", current, int64(maxFileBytes))
			}
			file, err := os.Open(current)
			if err != nil {
				return err
			}
			defer file.Close()
			if err := writer.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: int64(mode), Size: fileInfo.Size()}); err != nil {
				return err
			}
			digest := sha256.New()
			copied, err := io.Copy(io.MultiWriter(writer, digest), io.LimitReader(file, fileInfo.Size()))
			if err != nil {
				return err
			}
			if copied != fileInfo.Size() {
				return fmt.Errorf("%s changed size while it was archived", current)
			}
			entries = append(entries, FileEntry{Path: name, Type: "file", Mode: mode, Size: copied, SHA256: hex.EncodeToString(digest.Sum(nil))})
			return nil
		default:
			return fmt.Errorf("%s is a %s: only regular files and directories can be backed up", current, fileTypeName(fileInfo.Mode()))
		}
	})
	if err != nil {
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	return entries, nil
}

func fileTypeName(mode fs.FileMode) string {
	switch {
	case mode&fs.ModeSymlink != 0:
		return "symbolic link"
	case mode&fs.ModeSocket != 0:
		return "socket"
	case mode&fs.ModeDevice != 0:
		return "device"
	case mode&fs.ModeNamedPipe != 0:
		return "named pipe"
	}
	return "special file"
}

// scanDir lists a directory in the same form archiveDir records it.
func scanDir(root string) ([]FileEntry, error) {
	var entries []FileEntry
	err := filepath.WalkDir(root, func(current string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if current == root {
			return nil
		}
		rel, err := filepath.Rel(root, current)
		if err != nil {
			return err
		}
		fileInfo, err := d.Info()
		if err != nil {
			return err
		}
		entry := FileEntry{Path: filepath.ToSlash(rel), Mode: uint32(fileInfo.Mode().Perm())}
		switch {
		case fileInfo.IsDir():
			entry.Type = "dir"
		case fileInfo.Mode().IsRegular():
			entry.Type = "file"
			entry.Size = fileInfo.Size()
			file, err := os.Open(current)
			if err != nil {
				return err
			}
			defer file.Close()
			digest := sha256.New()
			if _, err := io.Copy(digest, file); err != nil {
				return err
			}
			entry.SHA256 = hex.EncodeToString(digest.Sum(nil))
		default:
			return fmt.Errorf("%s is a %s", current, fileTypeName(fileInfo.Mode()))
		}
		entries = append(entries, entry)
		return nil
	})
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	return entries, err
}

// diffEntries describes every way two listings differ. An empty result means
// they are identical, including modes.
func diffEntries(want, got []FileEntry) []string {
	index := make(map[string]FileEntry, len(got))
	for _, entry := range got {
		index[entry.Path] = entry
	}
	var problems []string
	seen := make(map[string]bool, len(want))
	for _, entry := range want {
		seen[entry.Path] = true
		actual, ok := index[entry.Path]
		switch {
		case !ok:
			problems = append(problems, "missing "+entry.Path)
		case actual.Type != entry.Type:
			problems = append(problems, fmt.Sprintf("%s is a %s, expected a %s", entry.Path, actual.Type, entry.Type))
		case actual.SHA256 != entry.SHA256 || actual.Size != entry.Size:
			problems = append(problems, "content differs: "+entry.Path)
		case actual.Mode != entry.Mode:
			problems = append(problems, fmt.Sprintf("mode of %s is %04o, expected %04o", entry.Path, actual.Mode, entry.Mode))
		}
	}
	for _, entry := range got {
		if !seen[entry.Path] {
			problems = append(problems, "unexpected "+entry.Path)
		}
	}
	return problems
}

// extractTar writes the tar into dest, which must not exist yet. It refuses
// any name that could escape dest and any entry that is not a regular file or
// directory. rootMode is applied to dest itself.
func extractTar(in io.Reader, dest string, rootMode os.FileMode) error {
	if err := os.Mkdir(dest, 0o700); err != nil {
		return err
	}
	reader := tar.NewReader(in)
	var directories []struct {
		path string
		mode os.FileMode
	}
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read archive: %w", err)
		}
		name := strings.TrimSuffix(header.Name, "/")
		if name == "" || path.IsAbs(name) || path.Clean(name) != name || name == ".." || strings.HasPrefix(name, "../") || strings.Contains(name, `\`) {
			return fmt.Errorf("archive entry %q is not a clean relative path", header.Name)
		}
		target := filepath.Join(dest, filepath.FromSlash(name))
		mode := os.FileMode(header.Mode).Perm()
		switch header.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o700); err != nil {
				return err
			}
			directories = append(directories, struct {
				path string
				mode os.FileMode
			}{target, mode})
		case tar.TypeReg:
			if header.Size < 0 || header.Size > maxFileBytes {
				return fmt.Errorf("archive entry %q has an unreasonable size", header.Name)
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
				return err
			}
			file, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
			if err != nil {
				return err
			}
			copied, copyErr := io.Copy(file, io.LimitReader(reader, header.Size))
			closeErr := file.Close()
			if copyErr != nil || closeErr != nil || copied != header.Size {
				return fmt.Errorf("write %s: %v %v", name, copyErr, closeErr)
			}
			if err := os.Chmod(target, mode); err != nil {
				return err
			}
		default:
			return fmt.Errorf("archive entry %q has unsupported type %q", header.Name, string(header.Typeflag))
		}
	}
	// Directory modes are applied last, deepest first, so a restrictive mode
	// cannot block the files created inside it.
	sort.Slice(directories, func(i, j int) bool { return len(directories[i].path) > len(directories[j].path) })
	for _, directory := range directories {
		if err := os.Chmod(directory.path, directory.mode); err != nil {
			return err
		}
	}
	return os.Chmod(dest, rootMode)
}
