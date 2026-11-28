//go:build linux || darwin || freebsd

package agent_test

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"testing"

	"golang.org/x/sys/unix"
)

// helperHardenEnv marks a re-executed test binary that runs only
// TestServeTurnsCrashDumpsOff, in a process of its own: the other tests run
// Serve inside the test process, which hardens it for good, so the result
// would not show Serve's part.
const helperHardenEnv = "SAVE_PWD_AGENT_TEST_HARDEN"

// newTestAgent is an agent on a socket of the test's own.
func newTestAgent(t *testing.T) testAgent {
	env, _, _ := runtimeDirEnv(t)
	serve := serveEnv(env)
	return testAgent{
		serve:  serve,
		start:  func() { serveInBackground(t, env, serve) },
		client: ownClient(t, env),
	}
}

// coreLimit is the RLIMIT_CORE part of crashDumpState, soft/hard.
func coreLimit() string {
	var lim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &lim); err != nil {
		return "core=" + err.Error()
	}
	return fmt.Sprintf("core=%d/%d", lim.Cur, lim.Max)
}

func TestServeTurnsCrashDumpsOff(t *testing.T) {
	if _, inProbe := os.LookupEnv(helperHardenEnv); !inProbe {
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(exe, "-test.run=^TestServeTurnsCrashDumpsOff$", "-test.v")
		cmd.Env = append(os.Environ(), helperHardenEnv+"=1")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("probe: %v\n%s", err, out)
		}
		if bytes.Contains(out, []byte("--- SKIP")) {
			t.Skipf("the probe skipped:\n%s", out)
		}
		return
	}

	// Raise the soft core limit to the hard one, so the probe starts as able
	// to dump as the system allows.
	var lim unix.Rlimit
	if unix.Getrlimit(unix.RLIMIT_CORE, &lim) == nil && lim.Cur < lim.Max {
		lim.Cur = lim.Max
		_ = unix.Setrlimit(unix.RLIMIT_CORE, &lim)
	}
	before := crashDumpState()

	newTestAgent(t).start()

	if after := crashDumpState(); after != hardenedState {
		t.Fatalf("crash-dump state while serving = %q, want %q", after, hardenedState)
	}
	if before == hardenedState {
		t.Skipf("the probe started with crash dumps already off (%s), so the test cannot tell Serve's part", before)
	}
}
