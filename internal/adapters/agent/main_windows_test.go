package agent_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"save_pwd/internal/adapters/agent"
)

// helperPipeEnv marks a re-executed test binary as a detached agent: it
// serves the pipe named by the variable instead of running the tests. The
// detached start passes the environment on, so the test sets it before Put.
const helperPipeEnv = "SAVE_PWD_AGENT_TEST_PIPE"

// Exit codes of a helper agent whose start was not the production one.
const (
	helperBadArgs = 3
	helperBadDir  = 4
	helperFailed  = 5
)

func TestMain(m *testing.M) {
	if name, ok := os.LookupEnv(helperPipeEnv); ok {
		os.Exit(runHelperAgent(name))
	}
	os.Exit(m.Run())
}

// runHelperAgent checks that it was started as `exe agent` in the
// executable's directory, then runs the production agent on name.
func runHelperAgent(name string) int {
	if len(os.Args) != 2 || os.Args[1] != "agent" {
		return helperBadArgs
	}
	exe, err := os.Executable()
	if err != nil {
		return helperBadDir
	}
	wd, err := os.Getwd()
	if err != nil || !sameDir(wd, filepath.Dir(exe)) {
		return helperBadDir
	}
	if err := agent.ServePipe(context.Background(), name, ""); err != nil {
		return helperFailed
	}
	return 0
}

func sameDir(a, b string) bool {
	ia, errA := os.Stat(a)
	ib, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(ia, ib)
}
