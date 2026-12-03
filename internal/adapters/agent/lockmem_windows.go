package agent

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// lockMemory keeps b's pages in RAM (VirtualLock), so they are never written
// to the page file. Windows limits locked pages to the process's minimum
// working set, which is far more than the agent's few keys need.
func lockMemory(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	return windows.VirtualLock(uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
}
