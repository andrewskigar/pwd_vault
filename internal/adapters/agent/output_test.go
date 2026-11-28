package agent_test

import (
	"bytes"
	"context"
	"io"
	"log"
	"os"
	"testing"
	"time"
)

// captureOutput runs fn with os.Stdout, os.Stderr and the standard logger
// redirected, and returns everything written to them.
func captureOutput(t *testing.T, fn func()) []byte {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	stdout, stderr, logOut := os.Stdout, os.Stderr, log.Writer()
	os.Stdout, os.Stderr = w, w
	log.SetOutput(w)
	collected := make(chan []byte)
	go func() {
		b, _ := io.ReadAll(r)
		collected <- b
	}()

	fn()

	os.Stdout, os.Stderr = stdout, stderr
	log.SetOutput(logOut)
	if err := w.Close(); err != nil {
		t.Fatalf("close the capture pipe: %v", err)
	}
	return <-collected
}

func TestPackageWritesNoOutputAndNoKeyInErrors(t *testing.T) {
	key := newKey(t, 0xC5)
	keyBytes := bytes.Clone(key.Bytes())
	var errs []error

	out := captureOutput(t, func() {
		h := newHarness(t, withReadTimeout(100*time.Millisecond))
		ctx := context.Background()
		h.put(anchor, newKey(t, 0xA0), 8*time.Hour, 24*time.Hour)
		h.put(vaultA, key, 15*time.Minute, 8*time.Hour)
		got, err := h.client.Get(ctx, vaultA)
		errs = append(errs, err)
		got.Wipe()

		// A malformed put carrying the key, a refused peer on both sides,
		// a garbled answer, expiry and lock: every path that could report a key.
		exchangeRaw(t, h, frame(putBody(vaultB, keyBytes, 0, time.Hour)))
		h.serverPeerFails.Store(true)
		errs = append(errs, h.client.Put(ctx, vaultB, key, 15*time.Minute, 8*time.Hour))
		h.serverPeerFails.Store(false)
		h.clientPeerFails.Store(true)
		errs = append(errs, h.client.Put(ctx, vaultB, key, 15*time.Minute, 8*time.Hour))
		h.clientPeerFails.Store(false)
		h.clock.Set(t0.Add(15 * time.Minute))
		_, err = h.client.Get(ctx, vaultA)
		errs = append(errs, err)
		h.put(vaultA, key, 15*time.Minute, 8*time.Hour)
		errs = append(errs, h.client.Lock(ctx))
		errs = append(errs, h.waitServe())
	})

	if len(out) != 0 {
		t.Fatalf("the agent wrote %d bytes of output, want none: %q", len(out), out)
	}
	for _, err := range errs {
		if err != nil && bytes.Contains([]byte(err.Error()), keyBytes) {
			t.Fatalf("an error message holds the key: %q", err)
		}
	}
}
