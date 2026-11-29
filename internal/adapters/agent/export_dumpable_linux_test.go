package agent

import (
	"testing"

	"golang.org/x/sys/unix"
)

// MakeDumpable undoes, for the rest of the test binary, the PR_SET_DUMPABLE
// that an earlier in-process Serve set. A test whose process is the client
// of a separately started agent needs it: Linux hides /proc/<pid>/exe of an
// undumpable process from other processes, so the agent could not tell it
// runs save_pwd's executable, which a real client always can.
func MakeDumpable(t testing.TB) {
	t.Helper()
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 1, 0, 0, 0); err != nil {
		t.Fatalf("PR_SET_DUMPABLE: %v", err)
	}
}
