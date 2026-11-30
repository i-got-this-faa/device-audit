package main

import "golang.org/x/sys/windows"

// The golang.org/x/sys job-object wrappers take the buffer as a uintptr. A
// buffer that is a local variable lives on the goroutine stack, which the
// runtime can move while the call is in flight (stack growth or shrinking in the
// lazy DLL lookup), leaving the call with a stale address and crashing with
// "invalid pointer found on stack". The uintptrescapes directive makes the
// compiler move any variable passed as uintptr(unsafe.Pointer(&v)) to the heap
// and keep it alive for the call, as syscall.Syscall does. Every call to the
// job-object wrappers goes through these two functions; a test enforces that.

//go:uintptrescapes
func setJobObject(job windows.Handle, class uint32, info uintptr, size uint32) error {
	_, err := windows.SetInformationJobObject(job, class, info, size)
	return err
}

//go:uintptrescapes
func queryJobObject(job windows.Handle, class int32, info uintptr, size uint32) error {
	return windows.QueryInformationJobObject(job, class, info, size, nil)
}
