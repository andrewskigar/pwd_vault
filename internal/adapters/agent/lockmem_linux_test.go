package agent

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"testing"
)

// lockedKiB is the process's locked memory, VmLck in /proc/self/status.
func lockedKiB(t *testing.T) int {
	t.Helper()
	f, err := os.Open("/proc/self/status")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "VmLck:"); ok {
			n, err := strconv.Atoi(strings.TrimSuffix(strings.TrimSpace(v), " kB"))
			if err != nil {
				t.Fatalf("parse VmLck %q: %v", v, err)
			}
			return n
		}
	}
	t.Fatal("no VmLck line in /proc/self/status")
	return 0
}

// The kernel's own count shows the pages really are locked.
func TestLockMemoryShowsInTheKernelsLockedCount(t *testing.T) {
	t.Parallel()

	before := lockedKiB(t)
	if err := lockMemory(make([]byte, 2*os.Getpagesize())); err != nil {
		t.Fatalf("lockMemory: %v", err)
	}
	if after := lockedKiB(t); after <= before {
		t.Fatalf("VmLck = %d kB after locking, want more than %d kB", after, before)
	}
}
