package cli_test

import (
	"context"
	"errors"
	"os"
	"runtime"
	"slices"
	"syscall"
	"testing"

	"save_pwd/internal/adapters/cli"
)

func TestTerminationCauseSetsTheExitCode(t *testing.T) {
	causes := []struct {
		name  string
		cause error
		want  int
	}{
		{name: "SIGTERM", cause: cli.SignalError{Signal: syscall.SIGTERM}, want: 143},
		{name: "SIGHUP", cause: cli.SignalError{Signal: syscall.SIGHUP}, want: 129},
		{name: "SIGINT", cause: cli.SignalError{Signal: os.Interrupt}, want: 130},
		{name: "plain cancel", cause: nil, want: 130},
	}
	commands := []struct {
		name string
		args []string
	}{
		{name: "get", args: []string{"get", "github"}},
		{name: "update", args: []string{"update", "github", "--username", "bob"}},
	}
	for _, c := range causes {
		for _, cmd := range commands {
			t.Run(c.name+"/"+cmd.name, func(t *testing.T) {
				path := vaultWithGithub(t)
				before := readFile(t, path)
				h := newVaultHarness(t).withStdin(masterPassword + "\n")
				ctx, cancel := context.WithCancelCause(context.Background())
				cancel(c.cause)

				args := append([]string{"--password-stdin", "--vault", path}, cmd.args...)
				code := cli.Execute(ctx, args, h.deps)

				if code != c.want {
					t.Fatalf("exit = %d, want %d (stderr %q)", code, c.want, h.stderr.String())
				}
				if got := h.stderr.String(); got != interruptedLine {
					t.Fatalf("stderr = %q, want exactly %q", got, interruptedLine)
				}
				if h.stdout.Len() != 0 {
					t.Fatalf("stdout = %q, want empty", h.stdout.String())
				}
				assertUnchanged(t, path, before)
			})
		}
	}
}

func TestSignalErrorNamesTheSignal(t *testing.T) {
	err := cli.SignalError{Signal: syscall.SIGTERM}

	if got, want := err.Error(), "received "+syscall.SIGTERM.String(); got != want {
		t.Fatalf("Error() = %q, want %q", got, want)
	}
}

func TestNotifyTerminationStopCancelsWithoutASignalCause(t *testing.T) {
	ctx, stop := cli.NotifyTermination(context.Background())

	stop()

	select {
	case <-ctx.Done():
	default:
		t.Fatal("ctx is not done after stop")
	}
	var se cli.SignalError
	if errors.As(context.Cause(ctx), &se) {
		t.Fatalf("cause = %v, want no SignalError", context.Cause(ctx))
	}
	stop() // a second stop is harmless
}

func TestNotifyTerminationEndsWithItsParent(t *testing.T) {
	parent, cancel := context.WithCancel(context.Background())
	ctx, stop := cli.NotifyTermination(parent)
	defer stop()

	cancel()

	<-ctx.Done()
	if !errors.Is(context.Cause(ctx), context.Canceled) {
		t.Fatalf("cause = %v, want context.Canceled", context.Cause(ctx))
	}
}

func TestTerminationSignals(t *testing.T) {
	got := cli.TerminationSignals()

	want := []os.Signal{os.Interrupt, syscall.SIGTERM}
	if runtime.GOOS != "windows" {
		// Windows never delivers SIGHUP; console close arrives as SIGTERM.
		want = append(want, syscall.SIGHUP)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("TerminationSignals() = %v, want %v", got, want)
	}
	got[0] = syscall.SIGKILL
	if again := cli.TerminationSignals(); !slices.Equal(again, want) {
		t.Fatalf("after mutating a result, TerminationSignals() = %v, want %v", again, want)
	}
}
