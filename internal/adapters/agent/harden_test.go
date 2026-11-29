//go:build windows || linux || darwin || freebsd

package agent_test

import (
	"bytes"
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"save_pwd/internal/adapters/agent"
)

// testAgent is an agent on an endpoint of the test's own (newTestAgent of
// each OS).
type testAgent struct {
	serve  func(context.Context) error
	start  func()
	client *agent.Client
}

func TestServeHardensBeforeItListens(t *testing.T) {
	ta := newTestAgent(t)
	var calls atomic.Int32
	// seenByHardening is what a client met while the hardening ran.
	seenByHardening := make(chan error, 1)
	agent.SetHardening(t, func() error {
		if calls.Add(1) == 1 {
			_, err := ta.client.Get(context.Background(), vaultA)
			seenByHardening <- err
		}
		return nil
	})

	ta.start()
	if err := ta.client.Put(context.Background(), vaultA, newKey(t, 0x77), time.Minute, time.Hour); err != nil {
		t.Fatalf("Put: %v", err)
	}
	assertGetsKey(t, ta.client, vaultA, bytes.Repeat([]byte{0x77}, 32))

	if n := calls.Load(); n != 1 {
		t.Fatalf("Serve ran the hardening %d times, want once", n)
	}
	if err := <-seenByHardening; !errors.Is(err, agent.ErrNotRunning) {
		t.Fatalf("a client during the hardening got %v, want ErrNotRunning: the agent listened before it was hardened", err)
	}
}

func TestServeFailsClosedWhenHardeningFails(t *testing.T) {
	ta := newTestAgent(t)
	errHarden := errors.New("this test refuses to harden")
	agent.SetHardening(t, func() error { return errHarden })
	ctx, cancel := context.WithTimeout(context.Background(), waitLimit)
	defer cancel()

	if err := ta.serve(ctx); !errors.Is(err, errHarden) {
		t.Fatalf("Serve = %v, want the hardening's error", err)
	}
	if ctx.Err() != nil {
		t.Fatal("Serve ran until its deadline instead of failing")
	}
	if _, err := ta.client.Get(context.Background(), vaultA); !errors.Is(err, agent.ErrNotRunning) {
		t.Fatalf("Get after the failed Serve = %v, want ErrNotRunning", err)
	}
}

func assertGetsKey(t *testing.T, c *agent.Client, path string, want []byte) {
	t.Helper()
	got, err := c.Get(context.Background(), path)
	if err != nil {
		t.Fatalf("Get(%q): %v, want the key", path, err)
	}
	defer got.Wipe()
	if !bytes.Equal(got.Bytes(), want) {
		t.Fatalf("Get(%q) returned a different key", path)
	}
}
