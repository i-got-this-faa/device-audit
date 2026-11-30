package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The x/sys job-object wrappers take uintptr buffers. Passing
// uintptr(unsafe.Pointer(&v)) to them directly lets v sit on a goroutine stack
// that can move while the call resolves its lazy proc, which crashes the
// runtime ("invalid pointer found on stack"). job_object_windows.go wraps them
// with //go:uintptrescapes; every other file must go through those wrappers.
func TestJobObjectCallsUseEscapingWrappers(t *testing.T) {
	files, err := filepath.Glob("*_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("no windows sources found")
	}
	for _, f := range files {
		if f == "job_object_windows.go" {
			continue
		}
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, banned := range []string{"windows.SetInformationJobObject(", "windows.QueryInformationJobObject("} {
			if strings.Contains(string(data), banned) {
				t.Errorf("%s calls %s directly; use setJobObject/queryJobObject from job_object_windows.go", f, banned)
			}
		}
	}
	wrapper, err := os.ReadFile("job_object_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(wrapper), "//go:uintptrescapes") < 2 {
		t.Error("job_object_windows.go must mark both wrappers //go:uintptrescapes")
	}
}
