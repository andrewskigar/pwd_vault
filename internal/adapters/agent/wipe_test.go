package agent_test

import (
	"testing"
	"time"

	"save_pwd/internal/adapters/agent"
)

func assertZero(t *testing.T, what string, buf []byte) {
	t.Helper()
	if len(buf) != 32 {
		t.Fatalf("%s: held buffer has %d bytes, want 32", what, len(buf))
	}
	for _, b := range buf {
		if b != 0 {
			t.Fatalf("%s: key buffer not zeroed", what)
		}
	}
}

func assertNotZero(t *testing.T, what string, buf []byte) {
	t.Helper()
	for _, b := range buf {
		if b != 0 {
			return
		}
	}
	t.Fatalf("%s: a key still held was zeroed", what)
}

// heldKey returns the keyring's buffer for path, failing when there is none.
func heldKey(t *testing.T, h *harness, path string) []byte {
	t.Helper()
	buf, ok := agent.HeldKeys(h.server)[path]
	if !ok {
		t.Fatalf("keyring holds no key for %q", path)
	}
	return buf
}

func TestKeyBuffersAreZeroedWhenDropped(t *testing.T) {
	t.Run("expiry on a tick", func(t *testing.T) {
		h := newHarness(t)
		h.put(vaultA, newKey(t, 0x11), 15*time.Minute, 8*time.Hour)
		h.put(vaultB, newKey(t, 0x22), 8*time.Hour, 8*time.Hour)
		a, b := heldKey(t, h, vaultA), heldKey(t, h, vaultB)

		h.clock.Set(t0.Add(15 * time.Minute))
		h.sendTick()

		assertZero(t, "expired key", a)
		assertNotZero(t, "unexpired key", b)
	})

	t.Run("expiry on a get", func(t *testing.T) {
		h := newHarness(t)
		h.put(vaultA, newKey(t, 0x11), 15*time.Minute, 8*time.Hour)
		h.put(vaultB, newKey(t, 0x22), 8*time.Hour, 8*time.Hour)
		a := heldKey(t, h, vaultA)

		h.clock.Set(t0.Add(15 * time.Minute))
		h.assertNoKey(vaultA)

		assertZero(t, "expired key", a)
	})

	t.Run("forget", func(t *testing.T) {
		h := newHarness(t)
		h.put(vaultA, newKey(t, 0x11), 15*time.Minute, 8*time.Hour)
		h.put(vaultB, newKey(t, 0x22), 8*time.Hour, 8*time.Hour)
		a := heldKey(t, h, vaultA)

		if err := h.client.Forget(t.Context(), vaultA); err != nil {
			t.Fatalf("Forget: %v", err)
		}

		assertZero(t, "forgotten key", a)
	})

	t.Run("replace", func(t *testing.T) {
		h := newHarness(t)
		h.put(vaultA, newKey(t, 0x11), 15*time.Minute, 8*time.Hour)
		old := heldKey(t, h, vaultA)

		h.put(vaultA, newKey(t, 0x22), 15*time.Minute, 8*time.Hour)

		assertZero(t, "replaced key", old)
		assertNotZero(t, "replacement", heldKey(t, h, vaultA))
	})

	stops := []struct {
		name string
		stop func(t *testing.T, h *harness)
	}{
		{name: "lock", stop: func(t *testing.T, h *harness) {
			if err := h.client.Lock(t.Context()); err != nil {
				t.Fatalf("Lock: %v", err)
			}
		}},
		{name: "wipe event", stop: func(t *testing.T, h *harness) { h.wipe <- struct{}{} }},
		{name: "ctx cancelled", stop: func(t *testing.T, h *harness) { h.cancel() }},
	}
	for _, tt := range stops {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t)
			h.put(vaultA, newKey(t, 0x11), 15*time.Minute, 8*time.Hour)
			h.put(vaultB, newKey(t, 0x22), 8*time.Hour, 8*time.Hour)
			a, b := heldKey(t, h, vaultA), heldKey(t, h, vaultB)

			tt.stop(t, h)
			if err := h.waitServe(); err != nil {
				t.Fatalf("Serve = %v, want nil", err)
			}

			assertZero(t, vaultA, a)
			assertZero(t, vaultB, b)
		})
	}
}

// Held keys live in pages the server locks in RAM: the first key locks one,
// and a page holds many keys, so the next does not lock another.
func TestHeldKeysLiveInLockedMemory(t *testing.T) {
	h := newHarness(t)
	if got := h.lockedPages.Load(); got != 0 {
		t.Fatalf("locked %d pages before any key, want 0", got)
	}

	h.put(vaultA, newKey(t, 0x11), 15*time.Minute, 8*time.Hour)
	h.put(vaultB, newKey(t, 0x22), 15*time.Minute, 8*time.Hour)

	if got := h.lockedPages.Load(); got != 1 {
		t.Fatalf("locked %d pages for two keys, want 1", got)
	}
}
