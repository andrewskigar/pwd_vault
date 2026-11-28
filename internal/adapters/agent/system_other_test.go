//go:build !windows && !linux && !darwin && !freebsd

package agent_test

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"save_pwd/internal/adapters/agent"
)

func TestSystemAgentIsUnsupportedHere(t *testing.T) {
	env := agent.Env{Executable: os.Executable, LookupEnv: os.LookupEnv, ConfigDir: os.UserConfigDir}
	c := agent.SystemClient(env)
	ctx := context.Background()

	if err := c.Put(ctx, vaultA, newKey(t, 0x11), time.Minute, time.Hour); !errors.Is(err, agent.ErrUnsupported) {
		t.Fatalf("Put = %v, want ErrUnsupported", err)
	}
	if _, err := c.Get(ctx, vaultA); !errors.Is(err, agent.ErrUnsupported) {
		t.Fatalf("Get = %v, want ErrUnsupported", err)
	}
	if err := c.Forget(ctx, vaultA); err != nil {
		t.Fatalf("Forget = %v, want nil", err)
	}
	if err := c.Lock(ctx); err != nil {
		t.Fatalf("Lock = %v, want nil", err)
	}
	if err := agent.Serve(ctx, env); !errors.Is(err, agent.ErrUnsupported) {
		t.Fatalf("Serve = %v, want ErrUnsupported", err)
	}
}
