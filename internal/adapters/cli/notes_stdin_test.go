package cli_test

import (
	"strings"
	"testing"

	"save_pwd/internal/adapters/cli"
)

const notesConflictStderr = "save_pwd: --notes and --notes-stdin are mutually exclusive\n" + helpHint + "\n"

// notesOf reads the named entry back through `get` and returns its Notes value,
// so tests see what was stored without trusting add's or update's output.
func notesOf(t *testing.T, path, name string) string {
	t.Helper()
	get := newVaultHarness(t, masterPassword)
	if code := get.run(t, "--vault", path, "get", "--", name); code != 0 {
		t.Fatalf("get %q exit = %d (stderr %q)", name, code, get.stderr.String())
	}
	for _, line := range strings.Split(get.stdout.String(), "\n") {
		if notes, ok := strings.CutPrefix(line, "Notes:"); ok {
			return strings.TrimLeft(notes, " ")
		}
	}
	t.Fatalf("get stdout %q has no Notes line", get.stdout.String())
	return ""
}

func assertExit(t *testing.T, h vaultHarness, code, want int) {
	t.Helper()
	if code != want {
		t.Fatalf("exit = %d, want %d (stderr %q)", code, want, h.stderr.String())
	}
}

func TestAddNotesStdinReadsTheLineAfterTheEntryPassword(t *testing.T) {
	t.Parallel()

	path := newVault(t)
	h := newVaultHarness(t).withStdin(masterPassword + "\nentry-pw\nPIN 1234\n")

	code := h.run(t, "--password-stdin", "--vault", path, "add", "bank", "--kind", "card", "--notes-stdin")

	assertExit(t, h, code, 0)
	if got, want := h.stdout.String(), "Added \"bank\"\n"; got != want {
		t.Fatalf("stdout = %q, want %q", got, want)
	}
	assertPrompts(t, h)
	get := newVaultHarness(t, masterPassword)
	if code := get.run(t, "--vault", path, "get", "bank"); code != 0 {
		t.Fatalf("get exit = %d (stderr %q)", code, get.stderr.String())
	}
	if !strings.Contains(get.stdout.String(), "\nNotes:    PIN 1234\n") {
		t.Fatalf("get stdout = %q, want a line %q", get.stdout.String(), "Notes:    PIN 1234")
	}
	if got := shownPasswordOf(t, path, "bank"); got != "entry-pw" {
		t.Fatalf("stored password = %q, want %q", got, "entry-pw")
	}
}

func TestAddGenerateNotesStdinReadsTheSecondLine(t *testing.T) {
	t.Parallel()

	path := newVault(t)
	h := newVaultHarness(t).withStdin(masterPassword + "\nrecovery: abcd-efgh\n")

	code := h.run(t, "--password-stdin", "--vault", path, "add", "bank", "--generate", "--notes-stdin")

	assertExit(t, h, code, 0)
	if got := notesOf(t, path, "bank"); got != "recovery: abcd-efgh" {
		t.Fatalf("notes = %q, want %q", got, "recovery: abcd-efgh")
	}
	if pw := shownPasswordOf(t, path, "bank"); len(pw) != 20 {
		t.Fatalf("stored password %q has length %d, want a generated 20", pw, len(pw))
	}
}

func TestAddNotesStdinWithMissingNotesLineStoresEmptyNotes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		stdin string
		args  []string
	}{
		{name: "EOF after entry password", stdin: masterPassword + "\nentry-pw\n", args: []string{"add", "bank", "--notes-stdin"}},
		{name: "empty line", stdin: masterPassword + "\nentry-pw\n\n", args: []string{"add", "bank", "--notes-stdin"}},
		{name: "generate, EOF after master", stdin: masterPassword + "\n", args: []string{"add", "bank", "--generate", "--notes-stdin"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := newVault(t)
			h := newVaultHarness(t).withStdin(tt.stdin)

			code := h.run(t, append([]string{"--password-stdin", "--vault", path}, tt.args...)...)

			assertExit(t, h, code, 0)
			if got := notesOf(t, path, "bank"); got != "" {
				t.Fatalf("notes = %q, want empty", got)
			}
		})
	}
}

func TestUpdateNotesStdinReadsTheSecondLine(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	h := newVaultHarness(t).withStdin(masterPassword + "\nPIN 1234\n")

	code := h.run(t, "--password-stdin", "--vault", path, "update", "github", "--notes-stdin")

	assertExit(t, h, code, 0)
	if got := h.stdout.String(); got != updatedGithub {
		t.Fatalf("stdout = %q, want %q", got, updatedGithub)
	}
	want := githubShown(map[string]string{"Notes": "Notes:    PIN 1234"})
	if got := showGithub(t, path); got != want {
		t.Fatalf("get --show =\n%s\nwant\n%s", got, want)
	}
}

func TestUpdateChangePasswordNotesStdinReadsPasswordThenNotes(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	h := newVaultHarness(t).withStdin(masterPassword + "\nnew-entry-pw\nPIN 1234\n")

	code := h.run(t, "--password-stdin", "--vault", path, "update", "github", "--change-password", "--notes-stdin")

	assertExit(t, h, code, 0)
	want := githubShown(map[string]string{
		"Password": "Password: new-entry-pw",
		"Notes":    "Notes:    PIN 1234",
	})
	if got := showGithub(t, path); got != want {
		t.Fatalf("get --show =\n%s\nwant\n%s", got, want)
	}
}

func TestUpdateNotesStdinWithEmptyOrMissingLineClearsNotes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		stdin string
	}{
		{name: "empty line", stdin: masterPassword + "\n\n"},
		{name: "EOF", stdin: masterPassword + "\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := vaultWithGithub(t)
			h := newVaultHarness(t).withStdin(tt.stdin)

			code := h.run(t, "--password-stdin", "--vault", path, "update", "github", "--notes-stdin")

			assertExit(t, h, code, 0)
			if got := h.stdout.String(); got != updatedGithub {
				t.Fatalf("stdout = %q, want %q (notes-stdin alone is a change)", got, updatedGithub)
			}
			want := githubShown(map[string]string{"Notes": "Notes:    "})
			if got := showGithub(t, path); got != want {
				t.Fatalf("get --show =\n%s\nwant\n%s", got, want)
			}
		})
	}
}

func TestPromptedAddNotesStdinAsksForNotesLastAndWipesThem(t *testing.T) {
	t.Parallel()

	path := newVault(t)
	h := newVaultHarness(t, masterPassword, entryPassword, entryPassword, "PIN 1234")
	calls := h.countStoreCalls()

	code := h.run(t, "--vault", path, "add", "bank", "--notes-stdin")

	assertExit(t, h, code, 0)
	assertPrompts(t, h, "Master password: ", "Entry password: ", "Repeat entry password: ", "Notes: ")
	assertStoreCalls(t, calls, 1, 1)
	assertPromptedSecretsWiped(t, h)
	if got := notesOf(t, path, "bank"); got != "PIN 1234" {
		t.Fatalf("notes = %q, want %q", got, "PIN 1234")
	}
}

func TestPromptedUpdateNotesStdinAsksMasterThenNotesAndWipesThem(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	h := newVaultHarness(t, masterPassword, "PIN 1234")

	code := h.run(t, "--vault", path, "update", "github", "--username", "bob", "--notes-stdin")

	assertExit(t, h, code, 0)
	assertPrompts(t, h, "Master password: ", "Notes: ")
	assertPromptedSecretsWiped(t, h)
	want := githubShown(map[string]string{
		"Username": "Username: bob",
		"Notes":    "Notes:    PIN 1234",
	})
	if got := showGithub(t, path); got != want {
		t.Fatalf("get --show =\n%s\nwant\n%s", got, want)
	}
}

func TestNotesWithNotesStdinIsAUsageErrorBeforeAnyAccess(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		args []string
	}{
		{name: "add --notes foo", args: []string{"add", "bank", "--notes", "foo", "--notes-stdin"}},
		{name: "add --notes empty", args: []string{"add", "bank", "--notes", "", "--notes-stdin"}},
		{name: "update --notes foo", args: []string{"update", "github", "--notes", "foo", "--notes-stdin"}},
		{name: "update --notes empty", args: []string{"update", "github", "--notes", "", "--notes-stdin"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := vaultWithGithub(t)
			before := readFile(t, path)
			h := newVaultHarness(t) // any prompt fails the test
			calls := h.countStoreCalls()

			code := h.run(t, append([]string{"--vault", path}, tt.args...)...)

			assertExit(t, h, code, 2)
			if got := h.stderr.String(); got != notesConflictStderr {
				t.Fatalf("stderr = %q, want %q", got, notesConflictStderr)
			}
			if h.stdout.Len() != 0 {
				t.Fatalf("stdout = %q, want empty", h.stdout.String())
			}
			assertPrompts(t, h)
			assertStoreCalls(t, calls, 0, 0)
			assertUnchanged(t, path, before)
		})
	}
}

func TestNotesStdinFailsBeforeNotesOnWrongMasterOrMissingEntry(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "add wrong master", args: []string{"add", "bank", "--notes-stdin"}, want: unlockLine},
		{name: "update wrong master", args: []string{"update", "github", "--notes-stdin"}, want: unlockLine},
		{name: "update missing entry", args: []string{"update", "nope", "--notes-stdin"}, want: "save_pwd: entry \"nope\" not found\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := vaultWithGithub(t)
			before := readFile(t, path)
			master := "wrong master pw"
			if tt.want != unlockLine {
				master = masterPassword
			}
			h := newVaultHarness(t, master) // a second prompt fails the test

			code := h.run(t, append([]string{"--vault", path}, tt.args...)...)

			assertExit(t, h, code, 1)
			if got := h.stderr.String(); got != tt.want {
				t.Fatalf("stderr = %q, want %q", got, tt.want)
			}
			assertPrompts(t, h, "Master password: ")
			assertUnchanged(t, path, before)
		})
	}
}

func TestNotesStdinWithWrongMasterFromStdinGivesOnlyTheUnlockError(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		args []string
	}{
		{name: "add", args: []string{"add", "bank", "--notes-stdin"}},
		{name: "update", args: []string{"update", "github", "--notes-stdin"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := vaultWithGithub(t)
			before := readFile(t, path)
			h := newVaultHarness(t).withStdin("wrong\nentry-pw\nPIN 1234\n")

			code := h.run(t, append([]string{"--password-stdin", "--vault", path}, tt.args...)...)

			assertExit(t, h, code, 1)
			if got := h.stderr.String(); got != unlockLine {
				t.Fatalf("stderr = %q, want %q", got, unlockLine)
			}
			assertUnchanged(t, path, before)
		})
	}
}

func TestNotesPromptFailuresSaveNothing(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		args    []string
		secrets []string
	}{
		{name: "add", args: []string{"add", "bank", "--notes-stdin"}, secrets: []string{masterPassword, entryPassword, entryPassword}},
		{name: "update", args: []string{"update", "github", "--username", "bob", "--notes-stdin"}, secrets: []string{masterPassword}},
	}
	for _, tt := range tests {
		t.Run(tt.name+" no terminal", func(t *testing.T) {
			path := vaultWithGithub(t)
			before := readFile(t, path)
			h := newVaultHarness(t, tt.secrets...)
			h.prompter.errs = make([]error, len(tt.secrets)+1)
			h.prompter.errs[len(tt.secrets)] = cli.ErrNoTerminal
			calls := h.countStoreCalls()

			code := h.run(t, append([]string{"--vault", path}, tt.args...)...)

			assertExit(t, h, code, 1)
			if got, want := h.stderr.String(), "save_pwd: no terminal available; use --password-stdin\n"; got != want {
				t.Fatalf("stderr = %q, want %q", got, want)
			}
			if got := h.prompter.prompts[len(h.prompter.prompts)-1]; got != "Notes: " {
				t.Fatalf("last prompt = %q, want %q", got, "Notes: ")
			}
			assertStoreCalls(t, calls, 1, 0)
			assertUnchanged(t, path, before)
		})
		t.Run(tt.name+" interrupted", func(t *testing.T) {
			path := vaultWithGithub(t)
			before := readFile(t, path)
			h := newVaultHarness(t, tt.secrets...)
			h.prompter.errs = make([]error, len(tt.secrets)+1)
			h.prompter.errs[len(tt.secrets)] = cli.ErrInterrupted
			calls := h.countStoreCalls()

			code := h.run(t, append([]string{"--vault", path}, tt.args...)...)

			assertInterrupted(t, h, code)
			if got := h.prompter.prompts[len(h.prompter.prompts)-1]; got != "Notes: " {
				t.Fatalf("last prompt = %q, want %q", got, "Notes: ")
			}
			assertStoreCalls(t, calls, 1, 0)
			assertUnchanged(t, path, before)
		})
	}
}

func TestEntryHelpWarnsWhichFlagsAreVisibleInTheProcessList(t *testing.T) {
	t.Parallel()

	tests := []struct {
		command string
		golden  string
		want    []string
	}{
		{
			command: "add", golden: "add_help.golden",
			want: []string{
				"user name or login (visible in the process list)",
				"address of the resource (visible in the process list; put URLs with tokens in notes)",
				"free-form notes (visible in the process list; use --notes-stdin for secrets)",
				"--notes-stdin",
				"read the notes from the next stdin line with --password-stdin, otherwise from a hidden prompt",
			},
		},
		{
			command: "update", golden: "update_help.golden",
			want: []string{
				"new user name; empty clears it (visible in the process list)",
				"new address; empty clears it (visible in the process list; put URLs with tokens in notes)",
				"new notes; empty clears them (visible in the process list; use --notes-stdin for secrets)",
				"--notes-stdin",
				"read the notes from the next stdin line with --password-stdin, otherwise from a hidden prompt",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.command, func(t *testing.T) {
			h := newVaultHarness(t)

			code := h.run(t, tt.command, "--help")

			assertExit(t, h, code, 0)
			help := h.stdout.String()
			for _, w := range tt.want {
				if !strings.Contains(help, w) {
					t.Fatalf("%s --help =\n%s\nwant it to contain %q", tt.command, help, w)
				}
			}
			assertGolden(t, tt.golden, help)
		})
	}
}
