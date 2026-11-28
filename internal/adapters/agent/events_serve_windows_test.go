package agent_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"save_pwd/internal/adapters/agent"
)

func TestSessionLockStopsTheAgent(t *testing.T) {
	name := testPipeName()
	sp := startServe(t, name, "")
	c := agent.PipeClient(t, name, "", noStart(t))
	ctx := context.Background()
	// Put is answered by Serve itself, so its session watch is running.
	if err := c.Put(ctx, vaultA, newKey(t, 0x77), time.Minute, time.Hour); err != nil {
		t.Fatalf("Put: %v", err)
	}

	if err := agent.PostSessionLock(); err != nil {
		t.Fatalf("post the session lock: %v", err)
	}
	if err := sp.wait(); err != nil {
		t.Fatalf("ServePipe after the session lock = %v, want nil", err)
	}
	if got, err := c.Get(ctx, vaultA); !errors.Is(err, agent.ErrNotRunning) {
		t.Fatalf("Get after the session lock = (%d bytes, %v), want ErrNotRunning", len(got.Bytes()), err)
	}
}
