package agent_test

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"save_pwd/internal/adapters/agent"
)

const (
	vaultA = `C:\Users\me\vault.db`
	vaultB = `C:\Users\me\work.db`
	// anchor holds a long-lived key so the server keeps running when a test
	// removes every other key.
	anchor = `C:\anchor.db`
)

func TestRoundTrip(t *testing.T) {
	h := newHarness(t)
	h.put(anchor, newKey(t, 0xA0), 8*time.Hour, 24*time.Hour)
	key := newKey(t, 0x11)

	h.put(vaultA, key, 15*time.Minute, 8*time.Hour)

	got, err := h.client.Get(context.Background(), vaultA)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	h.assertKey(vaultA, key)
	if &got.Bytes()[0] == &key.Bytes()[0] {
		t.Fatal("Get returned the caller's buffer, want a new one")
	}
	got.Wipe()
	h.assertKey(vaultA, key) // wiping the returned copy leaves the agent's key
	if key.Bytes()[0] != 0x11 {
		t.Fatal("Put changed the caller's key")
	}

	h.assertNoKey(vaultB)

	replacement := newKey(t, 0x22)
	h.put(vaultA, replacement, 15*time.Minute, 8*time.Hour)
	h.assertKey(vaultA, replacement)

	if err := h.client.Forget(context.Background(), vaultA); err != nil {
		t.Fatalf("Forget: %v", err)
	}
	h.assertNoKey(vaultA)
	h.assertKey(anchor, newKey(t, 0xA0))
}

func TestForgetWithoutKeySucceeds(t *testing.T) {
	h := newHarness(t)
	h.put(anchor, newKey(t, 0xA0), 8*time.Hour, 24*time.Hour)

	if err := h.client.Forget(context.Background(), vaultB); err != nil {
		t.Fatalf("Forget of a vault with no key: %v", err)
	}
	h.assertServing()
}

func TestIdleDeadline(t *testing.T) {
	const idle = 15 * time.Minute

	t.Run("get exactly at the idle deadline has no key", func(t *testing.T) {
		h := newHarness(t)
		h.put(anchor, newKey(t, 0xA0), 8*time.Hour, 24*time.Hour)
		h.put(vaultA, newKey(t, 0x11), idle, 8*time.Hour)

		h.clock.Set(t0.Add(idle))
		h.assertNoKey(vaultA)
	})

	t.Run("get just before the deadline succeeds and restarts the idle timer", func(t *testing.T) {
		h := newHarness(t)
		h.put(anchor, newKey(t, 0xA0), 8*time.Hour, 24*time.Hour)
		key := newKey(t, 0x11)
		h.put(vaultA, key, idle, 8*time.Hour)

		lastUse := t0.Add(idle - time.Nanosecond)
		h.clock.Set(lastUse)
		h.assertKey(vaultA, key)

		// Past the original deadline, but just inside the restarted one.
		h.clock.Set(lastUse.Add(idle - time.Nanosecond))
		h.assertKey(vaultA, key)

		lastUse = lastUse.Add(idle - time.Nanosecond)
		h.clock.Set(lastUse.Add(idle))
		h.assertNoKey(vaultA)
	})
}

func TestMaxDeadlineHoldsUnderRepeatedGets(t *testing.T) {
	h := newHarness(t)
	h.put(anchor, newKey(t, 0xA0), 8*time.Hour, 24*time.Hour)
	key := newKey(t, 0x11)
	h.put(vaultA, key, time.Hour, 2*time.Hour)

	for _, at := range []time.Duration{50 * time.Minute, 100 * time.Minute, 2*time.Hour - time.Nanosecond} {
		h.clock.Set(t0.Add(at))
		h.assertKey(vaultA, key)
	}
	// The idle deadline is now almost 3h, but the 2h maximum wins.
	h.clock.Set(t0.Add(2 * time.Hour))
	h.assertNoKey(vaultA)
}

func TestTickSweepsWithoutRequest(t *testing.T) {
	h := newHarness(t)
	h.put(vaultA, newKey(t, 0x11), 15*time.Minute, 8*time.Hour)

	h.clock.Set(t0.Add(15*time.Minute - time.Nanosecond))
	h.sendTick()
	h.assertServing()

	// The only key expires; the sweep alone empties the keyring and stops the
	// server, with no request involved.
	h.clock.Set(t0.Add(15 * time.Minute))
	h.sendTick()
	if err := h.waitServe(); err != nil {
		t.Fatalf("Serve = %v, want nil", err)
	}
}

func TestServeStops(t *testing.T) {
	tests := []struct {
		name string
		// singleKey leaves only vaultA in the keyring before stop runs.
		singleKey bool
		stop      func(t *testing.T, h *harness)
	}{
		{
			name:      "last key expires on a get",
			singleKey: true,
			stop: func(t *testing.T, h *harness) {
				h.clock.Set(t0.Add(15 * time.Minute))
				h.assertNoKey(vaultA)
			},
		},
		{
			name:      "last key is forgotten",
			singleKey: true,
			stop: func(t *testing.T, h *harness) {
				if err := h.client.Forget(context.Background(), vaultA); err != nil {
					t.Fatalf("Forget: %v", err)
				}
			},
		},
		{
			name: "lock",
			stop: func(t *testing.T, h *harness) {
				if err := h.client.Lock(context.Background()); err != nil {
					t.Fatalf("Lock: %v", err)
				}
			},
		},
		{
			name: "wipe event",
			stop: func(t *testing.T, h *harness) { h.wipe <- struct{}{} },
		},
		{
			name: "ctx cancelled",
			stop: func(t *testing.T, h *harness) { h.cancel() },
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t)
			h.put(vaultA, newKey(t, 0x11), 15*time.Minute, 8*time.Hour)
			h.put(vaultB, newKey(t, 0x22), 8*time.Hour, 8*time.Hour)
			if tt.singleKey {
				if err := h.client.Forget(context.Background(), vaultB); err != nil {
					t.Fatalf("Forget(%q): %v", vaultB, err)
				}
			}

			tt.stop(t, h)

			if err := h.waitServe(); err != nil {
				t.Fatalf("Serve = %v, want nil", err)
			}
			// Nothing listens any more, so a get finds no agent.
			if _, err := h.client.Get(context.Background(), vaultB); !errors.Is(err, agent.ErrNotRunning) {
				t.Fatalf("Get after stop = %v, want ErrNotRunning", err)
			}
		})
	}
}

func TestLockWithNoKeysStops(t *testing.T) {
	h := newHarness(t)
	if err := h.client.Lock(context.Background()); err != nil {
		t.Fatalf("Lock: %v", err)
	}
	if err := h.waitServe(); err != nil {
		t.Fatalf("Serve = %v, want nil", err)
	}
}

func TestStartGrace(t *testing.T) {
	t.Run("stops at the first tick at start plus 10s with no put", func(t *testing.T) {
		h := newHarness(t)
		// An answered request proves Serve has read its start time from the
		// clock; a get is not a put, so the grace still runs.
		h.assertNoKey(vaultA)
		h.clock.Set(t0.Add(10*time.Second - time.Nanosecond))
		h.sendTick()
		h.assertServing()

		h.clock.Set(t0.Add(10 * time.Second))
		h.sendTick()
		if err := h.waitServe(); err != nil {
			t.Fatalf("Serve = %v, want nil", err)
		}
	})

	t.Run("keeps serving after a put", func(t *testing.T) {
		h := newHarness(t)
		key := newKey(t, 0x11)
		h.put(vaultA, key, 15*time.Minute, 8*time.Hour)
		h.clock.Set(t0.Add(time.Minute))
		h.sendTick()
		h.assertServing()
		h.assertKey(vaultA, key)
	})
}

// failingListener accepts nothing and fails with err.
type failingListener struct{ err error }

func (l failingListener) Accept() (net.Conn, error) { return nil, l.err }
func (l failingListener) Close() error              { return nil }
func (l failingListener) Addr() net.Addr            { return pipeAddr{} }

func TestServeReturnsListenerError(t *testing.T) {
	errAccept := errors.New("accept failed")
	s := agent.NewServer(agent.ServerConfig{
		Listener:  failingListener{err: errAccept},
		CheckPeer: func(net.Conn) error { return nil },
		Now:       func() time.Time { return t0 },
		Tick:      make(chan time.Time),
	})
	ctx, cancel := context.WithTimeout(context.Background(), waitLimit)
	defer cancel()

	if err := s.Serve(ctx); !errors.Is(err, errAccept) {
		t.Fatalf("Serve = %v, want the listener's error", err)
	}
}

func TestGetFromAnotherExecutableIsAnsweredWithNoKey(t *testing.T) {
	h := newHarness(t)
	h.put(anchor, newKey(t, 0xA0), 8*time.Hour, 24*time.Hour)
	key := newKey(t, 0x11)
	h.put(vaultA, key, 15*time.Minute, 8*time.Hour)

	h.readerFails.Store(true)
	h.clock.Set(t0.Add(10 * time.Minute))
	h.assertNoKey(vaultA)

	// The refused get neither dropped the key nor restarted its idle timer.
	h.readerFails.Store(false)
	h.clock.Set(t0.Add(15*time.Minute - time.Nanosecond))
	h.assertKey(vaultA, key)
}

func TestOnlyGetIsPinnedToTheExecutable(t *testing.T) {
	h := newHarness(t)
	h.readerFails.Store(true)
	key := newKey(t, 0x11)

	// put, forget and lock cannot leak a key, so any same-user process may
	// send them: lock must work from another save_pwd build too.
	h.put(vaultA, key, 15*time.Minute, 8*time.Hour)
	h.put(vaultB, newKey(t, 0x22), 15*time.Minute, 8*time.Hour)
	if err := h.client.Forget(context.Background(), vaultB); err != nil {
		t.Fatalf("Forget: %v", err)
	}
	h.readerFails.Store(false)
	h.assertKey(vaultA, key)
	h.assertNoKey(vaultB)

	h.readerFails.Store(true)
	if err := h.client.Lock(context.Background()); err != nil {
		t.Fatalf("Lock: %v", err)
	}
	if err := h.waitServe(); err != nil {
		t.Fatalf("Serve after lock = %v", err)
	}
}
