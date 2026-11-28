//go:build linux || darwin || freebsd

package agent_test

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"save_pwd/internal/adapters/agent"
)

// helperHardenEnv makes a re-executed test binary a probe instead of the
// tests: it runs the production Serve with the variable as XDG_RUNTIME_DIR
// and prints its crash-dump state before Serve and once the agent answers.
// A process of its own keeps the result clean: the other tests run Serve
// inside the test process, which hardens it for good.
const helperHardenEnv = "SAVE_PWD_AGENT_TEST_HARDEN"

// testAgent is an agent on a socket of the test's own.
type testAgent struct {
	serve  func(context.Context) error
	start  func()
	client *agent.Client
}

func newTestAgent(t *testing.T) testAgent {
	env, _, _ := runtimeDirEnv(t)
	return testAgent{
		serve:  serveEnv(env),
		start:  func() { serveInBackground(t, env, serveEnv(env)) },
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

// runHardenProbe raises its soft core limit to the hard one, so it starts as
// able to dump as the system allows, then serves and reports.
func runHardenProbe(runtime string) int {
	var lim unix.Rlimit
	if unix.Getrlimit(unix.RLIMIT_CORE, &lim) == nil && lim.Cur < lim.Max {
		lim.Cur = lim.Max
		_ = unix.Setrlimit(unix.RLIMIT_CORE, &lim)
	}
	before := crashDumpState()
	env := agent.Env{
		Executable: os.Executable,
		LookupEnv: func(key string) (string, bool) {
			if key == "XDG_RUNTIME_DIR" {
				return runtime, true
			}
			return "", false
		},
		ConfigDir: func() (string, error) { return "", errors.New("the probe has no config directory") },
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- agent.Serve(ctx, env) }()
	// Get never starts an agent, so SystemClient's detached start stays idle.
	c := agent.SystemClient(env)
	for deadline := time.Now().Add(waitLimit); ; time.Sleep(10 * time.Millisecond) {
		select {
		case err := <-done:
			fmt.Printf("serve %v\n", err)
			return helperFailed
		default:
		}
		key, err := c.Get(ctx, vaultA)
		key.Wipe()
		if !errors.Is(err, agent.ErrNotRunning) {
			break
		}
		if time.Now().After(deadline) {
			fmt.Println("serve never listened")
			return helperFailed
		}
	}
	fmt.Printf("before %s\nafter %s\n", before, crashDumpState())
	cancel()
	if err := <-done; err != nil {
		fmt.Printf("serve %v\n", err)
		return helperFailed
	}
	return 0
}

func TestServeTurnsCrashDumpsOff(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe)
	cmd.Env = append(os.Environ(), helperHardenEnv+"="+shortTempDir(t))
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("probe: %v\n%s", err, out)
	}
	report := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		if name, state, ok := strings.Cut(sc.Text(), " "); ok {
			report[name] = state
		}
	}
	if report["after"] != hardenedState {
		t.Fatalf("crash-dump state while serving = %q, want %q (probe printed %q)", report["after"], hardenedState, out)
	}
	if report["before"] == hardenedState {
		t.Skipf("the probe started with crash dumps already off (%s), so the test cannot tell Serve's part", report["before"])
	}
}
