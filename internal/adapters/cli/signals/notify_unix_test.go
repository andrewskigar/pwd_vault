//go:build unix

package signals_test

import (
	"context"
	"errors"
	"os"
	"syscall"
	"testing"
	"time"

	"nook/internal/adapters/cli/signals"
)

func TestNotifyTerminationCancelsOnSIGTERM(t *testing.T) {
	ctx, stop := signals.NotifyTermination(t.Context())
	defer stop()

	// Exactly one signal: NotifyTermination releases its handler after the
	// first, so a second one would kill the test binary.
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatalf("kill: %v", err)
	}

	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("ctx was not cancelled within 5s of SIGTERM")
	}
	if se, ok := errors.AsType[signals.Received](context.Cause(ctx)); !ok || se.Signal != syscall.SIGTERM {
		t.Fatalf("cause = %v, want Received{SIGTERM}", context.Cause(ctx))
	}
}
