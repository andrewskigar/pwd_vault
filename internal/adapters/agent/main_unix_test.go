//go:build linux || darwin || freebsd

package agent_test

import (
	"context"
	"os"
	"strconv"
	"testing"

	"golang.org/x/sys/unix"

	"save_pwd/internal/adapters/agent"
)

// helperPIDEnv marks a re-executed test binary as a detached agent: it
// writes its pid to the file the variable names and runs the production
// agent instead of the tests. The detached start passes the environment on,
// so the test sets it, and XDG_RUNTIME_DIR, before Put.
const helperPIDEnv = "SAVE_PWD_AGENT_TEST_PIDFILE"

// Exit codes of a helper agent whose start was not the production one.
const (
	helperBadArgs    = 3
	helperBadStreams = 4
	helperNoSession  = 5
	helperBadDir     = 6
	helperFailed     = 7
)

func TestMain(m *testing.M) {
	if pidFile, ok := os.LookupEnv(helperPIDEnv); ok {
		os.Exit(runHelperAgent(pidFile))
	}
	if runtime, ok := os.LookupEnv(helperHardenEnv); ok {
		os.Exit(runHardenProbe(runtime))
	}
	os.Exit(m.Run())
}

// runHelperAgent checks that it was started as `exe agent`, with every
// standard stream on /dev/null, as the leader of a new session, in /; then
// it runs the production agent.
func runHelperAgent(pidFile string) int {
	if len(os.Args) != 2 || os.Args[1] != "agent" {
		return helperBadArgs
	}
	if !streamsOnDevNull() {
		return helperBadStreams
	}
	if sid, err := unix.Getsid(0); err != nil || sid != os.Getpid() {
		return helperNoSession
	}
	if wd, err := os.Getwd(); err != nil || wd != "/" {
		return helperBadDir
	}
	if err := os.WriteFile(pidFile, []byte(strconv.Itoa(os.Getpid())), 0o600); err != nil {
		return helperFailed
	}
	env := agent.Env{Executable: os.Executable, LookupEnv: os.LookupEnv, ConfigDir: os.UserConfigDir}
	if err := agent.Serve(context.Background(), env); err != nil {
		return helperFailed
	}
	return 0
}

func streamsOnDevNull() bool {
	null, err := os.Stat(os.DevNull)
	if err != nil {
		return false
	}
	for _, f := range []*os.File{os.Stdin, os.Stdout, os.Stderr} {
		info, err := f.Stat()
		if err != nil || !os.SameFile(info, null) {
			return false
		}
	}
	return true
}
