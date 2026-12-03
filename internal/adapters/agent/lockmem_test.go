//go:build windows || linux || darwin

package agent

import (
	"os"
	"testing"
)

// One page locks without privilege on these platforms; FreeBSD can refuse
// unprivileged mlock by policy, so it is left out.
func TestLockMemoryLocksAPage(t *testing.T) {
	t.Parallel()

	if err := lockMemory(make([]byte, os.Getpagesize())); err != nil {
		t.Fatalf("lockMemory: %v", err)
	}
}
