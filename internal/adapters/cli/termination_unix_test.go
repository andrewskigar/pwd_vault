//go:build unix

package cli_test

import (
	"context"
	"errors"
	"os"
	"syscall"
	"testing"
	"time"

	"save_pwd/internal/adapters/cli"
)

func TestNotifyTerminationCancelsOnSIGTERM(t *testing.T) {
	ctx, stop := cli.NotifyTermination(context.Background())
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
	var se cli.SignalError
	if !errors.As(context.Cause(ctx), &se) || se.Signal != syscall.SIGTERM {
		t.Fatalf("cause = %v, want SignalError{SIGTERM}", context.Cause(ctx))
	}
}
