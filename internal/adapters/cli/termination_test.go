package cli_test

import (
	"context"
	"os"
	"syscall"
	"testing"

	"nook/internal/adapters/cli"
	"nook/internal/adapters/cli/signals"
)

func TestTerminationCauseSetsTheExitCode(t *testing.T) {
	causes := []struct {
		name  string
		cause error
		want  int
	}{
		{name: "SIGTERM", cause: signals.Received{Signal: syscall.SIGTERM}, want: 143},
		{name: "SIGHUP", cause: signals.Received{Signal: syscall.SIGHUP}, want: 129},
		{name: "SIGINT", cause: signals.Received{Signal: os.Interrupt}, want: 130},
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
				ctx, cancel := context.WithCancelCause(t.Context())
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
