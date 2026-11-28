package agent_test

import (
	"context"
	"testing"

	"golang.org/x/sys/windows"

	"save_pwd/internal/adapters/agent"
)

// testAgent is an agent on a pipe of the test's own.
type testAgent struct {
	serve  func(context.Context) error
	start  func()
	client *agent.Client
}

func newTestAgent(t *testing.T) testAgent {
	name := testPipeName()
	return testAgent{
		serve:  func(ctx context.Context) error { return agent.ServePipe(ctx, name, "") },
		start:  func() { startServe(t, name, "") },
		client: agent.PipeClient(t, name, "", noStart(t)),
	}
}

// errorMode is the process's error mode. x/sys has no GetErrorMode, so it
// sets a mode and puts the previous one back.
func errorMode() uint32 {
	mode := windows.SetErrorMode(0)
	windows.SetErrorMode(mode)
	return mode
}

// GOTRACEBACK=wer makes the Go runtime clear SEM_NOGPFAULTERRORBOX at start,
// so that a crash reaches Windows Error Reporting, which can write a dump.
// The test clears the flag the same way and checks that Serve sets it again.
func TestServeTurnsWindowsErrorReportingOff(t *testing.T) {
	previous := errorMode()
	t.Cleanup(func() { windows.SetErrorMode(previous) })
	windows.SetErrorMode(previous &^ windows.SEM_NOGPFAULTERRORBOX)

	startServe(t, testPipeName(), "")

	if errorMode()&windows.SEM_NOGPFAULTERRORBOX == 0 {
		t.Fatal("SEM_NOGPFAULTERRORBOX is clear while the agent serves, want it set")
	}
}
