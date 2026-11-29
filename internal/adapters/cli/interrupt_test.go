package cli_test

import (
	"bytes"
	"context"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"save_pwd/internal/adapters/cli"
)

const interruptedLine = "save_pwd: interrupted\n"

// hookedReader runs hook once, just before its first Read, standing in for
// whatever happens while the user is still deciding what to type.
type hookedReader struct {
	r    io.Reader
	hook func()
	done bool
}

func (h *hookedReader) Read(p []byte) (int, error) {
	if !h.done {
		h.done = true
		h.hook()
	}
	return h.r.Read(p)
}

func assertInterrupted(t *testing.T, h vaultHarness, code int) {
	t.Helper()
	if code != 130 {
		t.Fatalf("exit = %d, want 130 (stderr %q)", code, h.stderr.String())
	}
	if got := h.stderr.String(); !strings.HasSuffix(got, interruptedLine) || strings.Count(got, "save_pwd: ") != 1 {
		t.Fatalf("stderr = %q, want it to end with only %q", got, interruptedLine)
	}
	if strings.Contains(h.stderr.String(), helpHint) {
		t.Fatalf("stderr = %q, an interrupt must not show the usage hint", h.stderr.String())
	}
	if h.stdout.Len() != 0 {
		t.Fatalf("stdout = %q, want empty", h.stdout.String())
	}
}

func TestInterruptAtTheMasterPromptExits130(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		args []string
	}{
		{name: "get", args: []string{"get", "github"}},
		{name: "list", args: []string{"list"}},
		{name: "add", args: []string{"add", "gitlab"}},
		{name: "update", args: []string{"update", "github", "--username", "bob"}},
		{name: "delete", args: []string{"delete", "github", "--yes"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := vaultWithGithub(t)
			before := readFile(t, path)
			h := newVaultHarness(t)
			h.prompter.errs = []error{cli.ErrInterrupted}
			calls := h.countStoreCalls()

			code := h.run(t, append([]string{"--vault", path}, tt.args...)...)

			assertInterrupted(t, h, code)
			if got := h.stderr.String(); got != interruptedLine {
				t.Fatalf("stderr = %q, want exactly %q", got, interruptedLine)
			}
			assertStoreCalls(t, calls, 0, 0)
			assertUnchanged(t, path, before)
		})
	}
}

func TestInterruptAtTheRepeatPromptWipesTheFirstSecret(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		secrets []string
		args    []string
		prompts []string
	}{
		{
			name:    "add",
			secrets: []string{masterPassword, entryPassword},
			args:    []string{"add", "gitlab"},
			prompts: []string{"Master password: ", "Entry password: ", "Repeat entry password: "},
		},
		{
			name:    "update --change-password",
			secrets: []string{masterPassword, entryPassword},
			args:    []string{"update", "github", "--change-password"},
			prompts: []string{"Master password: ", "Entry password: ", "Repeat entry password: "},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := vaultWithGithub(t)
			before := readFile(t, path)
			h := newVaultHarness(t, tt.secrets...)
			h.prompter.errs = []error{nil, nil, cli.ErrInterrupted}

			code := h.run(t, append([]string{"--vault", path}, tt.args...)...)

			assertInterrupted(t, h, code)
			if got := h.stderr.String(); got != interruptedLine {
				t.Fatalf("stderr = %q, want exactly %q", got, interruptedLine)
			}
			assertPrompts(t, h, tt.prompts...)
			for i, b := range h.prompter.replies {
				if !bytes.Equal(b, make([]byte, len(b))) {
					t.Fatalf("secret %d (%q prompt) was not wiped: %q", i, h.prompter.prompts[i], b)
				}
			}
			assertUnchanged(t, path, before)
		})
	}
}

func TestInterruptAtTheInitRepeatPromptWipesTheFirstSecret(t *testing.T) {
	t.Parallel()

	h := newVaultHarness(t, masterPassword)
	h.prompter.errs = []error{nil, cli.ErrInterrupted}
	path := filepath.Join(h.dir, "v.db")

	code := h.run(t, "--vault", path, "init")

	assertInterrupted(t, h, code)
	if b := h.prompter.replies[0]; !bytes.Equal(b, make([]byte, len(b))) {
		t.Fatalf("first master password was not wiped: %q", b)
	}
	assertNoFile(t, path)
}

func TestCancelledContextExits130(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		args []string
	}{
		{name: "get", args: []string{"get", "github"}},
		{name: "list", args: []string{"list"}},
		{name: "update", args: []string{"update", "github", "--username", "bob"}},
		{name: "delete", args: []string{"delete", "github", "--yes"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := vaultWithGithub(t)
			before := readFile(t, path)
			h := newVaultHarness(t, masterPassword)
			ctx, cancel := context.WithCancel(context.Background())
			cancel()

			code := cli.Execute(ctx, append([]string{"--vault", path}, tt.args...), h.deps)

			assertInterrupted(t, h, code)
			if got := h.stderr.String(); got != interruptedLine {
				t.Fatalf("stderr = %q, want exactly %q", got, interruptedLine)
			}
			assertUnchanged(t, path, before)
			assertPromptedSecretsWiped(t, h)
		})
	}
}

func TestDeleteCancelledAfterTheYesAnswerLeavesTheVaultUnchanged(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	before := readFile(t, path)
	h := newVaultHarness(t, masterPassword)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// The first Ctrl+C lands while the user types the answer; cooked mode still
	// delivers the "y" once Enter is pressed.
	h.deps.Streams.In = &hookedReader{r: strings.NewReader("y\n"), hook: cancel}
	calls := h.countStoreCalls()

	code := cli.Execute(ctx, []string{"--vault", path, "delete", "github"}, h.deps)

	assertInterrupted(t, h, code)
	if got, want := h.stderr.String(), confirmQuestion+interruptedLine; got != want {
		t.Fatalf("stderr = %q, want %q", got, want)
	}
	assertStoreCalls(t, calls, 1, 0)
	assertUnchanged(t, path, before)
}
