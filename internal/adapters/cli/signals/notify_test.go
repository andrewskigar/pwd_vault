package signals_test

import (
	"context"
	"errors"
	"os"
	"runtime"
	"slices"
	"syscall"
	"testing"

	"nook/internal/adapters/cli/signals"
)

func TestReceivedNamesTheSignal(t *testing.T) {
	err := signals.Received{Signal: syscall.SIGTERM}

	if got, want := err.Error(), "received "+syscall.SIGTERM.String(); got != want {
		t.Fatalf("Error() = %q, want %q", got, want)
	}
}

func TestNotifyTerminationStopCancelsWithoutASignalCause(t *testing.T) {
	ctx, stop := signals.NotifyTermination(t.Context())

	stop()

	select {
	case <-ctx.Done():
	default:
		t.Fatal("ctx is not done after stop")
	}
	if _, ok := errors.AsType[signals.Received](context.Cause(ctx)); ok {
		t.Fatalf("cause = %v, want no Received", context.Cause(ctx))
	}
	stop() // a second stop is harmless
}

func TestNotifyTerminationEndsWithItsParent(t *testing.T) {
	parent, cancel := context.WithCancel(t.Context())
	ctx, stop := signals.NotifyTermination(parent)
	defer stop()

	cancel()

	<-ctx.Done()
	if !errors.Is(context.Cause(ctx), context.Canceled) {
		t.Fatalf("cause = %v, want context.Canceled", context.Cause(ctx))
	}
}

func TestExitCodeOfACancelledContextNamesTheSignal(t *testing.T) {
	for _, tt := range []struct {
		name  string
		cause error
		want  int
	}{
		{name: "SIGTERM", cause: signals.Received{Signal: syscall.SIGTERM}, want: 143},
		{name: "SIGINT", cause: signals.Received{Signal: os.Interrupt}, want: 130},
		{name: "plain cancel", cause: nil, want: 130},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancelCause(t.Context())
			cancel(tt.cause)

			if got := signals.ExitCodeOf(ctx); got != tt.want {
				t.Fatalf("ExitCodeOf = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestTerminationListsTheStoppingSignals(t *testing.T) {
	got := signals.Termination()

	want := []os.Signal{os.Interrupt, syscall.SIGTERM}
	if runtime.GOOS != "windows" {
		// Windows never delivers SIGHUP; console close arrives as SIGTERM.
		want = append(want, syscall.SIGHUP)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("Termination() = %v, want %v", got, want)
	}
	got[0] = syscall.SIGKILL
	if again := signals.Termination(); !slices.Equal(again, want) {
		t.Fatalf("after mutating a result, Termination() = %v, want %v", again, want)
	}
}
