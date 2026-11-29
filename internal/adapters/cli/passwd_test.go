package cli_test

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"save_pwd/internal/adapters/cli"
)

// newMasterPassword is a 12+ character replacement, so no weak warning.
const newMasterPassword = "a fresh master passphrase"

const (
	promptNewMaster       = "New master password: "
	promptRepeatNewMaster = "Repeat new master password: "
)

func passwdChanged(path string) string { return "Master password changed for vault at " + path + "\n" }

// getGithubAs runs `get github --show` unlocking with master.
func getGithubAs(t *testing.T, path, master string) vaultHarness {
	t.Helper()
	h := newVaultHarness(t, master)
	h.run(t, "--vault", path, "get", "github", "--show")
	return h
}

// assertMasterChanged checks the old password no longer opens the vault and
// the new one opens it with the entry unchanged.
func assertMasterChanged(t *testing.T, path, next string) {
	t.Helper()
	if old := getGithubAs(t, path, masterPassword); old.stderr.String() != unlockLine {
		t.Fatalf("get with the old password: stderr = %q, want %q", old.stderr.String(), unlockLine)
	}
	got := getGithubAs(t, path, next)
	if got.stderr.Len() != 0 {
		t.Fatalf("get with the new password: stderr = %q, want empty", got.stderr.String())
	}
	if want := githubShown(nil); got.stdout.String() != want {
		t.Fatalf("get with the new password: stdout = %q, want the unchanged entry %q", got.stdout.String(), want)
	}
}

// assertOldMasterStillWorks checks the vault still opens with the old password.
func assertOldMasterStillWorks(t *testing.T, path string) {
	t.Helper()
	if got := getGithubAs(t, path, masterPassword); got.stdout.String() != githubShown(nil) {
		t.Fatalf("get with the old password: stdout = %q (stderr %q), want the entry", got.stdout.String(), got.stderr.String())
	}
}

func TestPromptedPasswdChangesTheMasterPassword(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	h := newVaultHarness(t, masterPassword, newMasterPassword, newMasterPassword)
	calls := h.countStoreCalls()

	code := h.run(t, "--vault", path, "passwd")

	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr %q)", code, h.stderr.String())
	}
	if got := h.stdout.String(); got != passwdChanged(path) {
		t.Fatalf("stdout = %q, want %q", got, passwdChanged(path))
	}
	if h.stderr.Len() != 0 {
		t.Fatalf("stderr = %q, want empty", h.stderr.String())
	}
	assertPrompts(t, h, "Master password: ", promptNewMaster, promptRepeatNewMaster)
	assertStoreCalls(t, calls, 1, 1)
	assertMasterChanged(t, path, newMasterPassword)
	assertPromptedSecretsWiped(t, h)
}

func TestPasswdWithPasswordStdinReadsCurrentThenNewWithoutConfirmation(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	// A third line would be a confirmation; it must be left unread and unused.
	h := newVaultHarness(t).withStdin(masterPassword + "\n" + newMasterPassword + "\nnot a confirmation\n")

	code := h.run(t, "--password-stdin", "--vault", path, "passwd")

	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr %q)", code, h.stderr.String())
	}
	if got := h.stdout.String(); got != passwdChanged(path) {
		t.Fatalf("stdout = %q, want %q", got, passwdChanged(path))
	}
	if h.stderr.Len() != 0 {
		t.Fatalf("stderr = %q, want empty", h.stderr.String())
	}
	assertPrompts(t, h)
	assertMasterChanged(t, path, newMasterPassword)
}

func TestPasswdRejectsASevenCharacterNewPassword(t *testing.T) {
	t.Parallel()

	for _, src := range initSources {
		t.Run(src.name, func(t *testing.T) {
			path := vaultWithGithub(t)
			before := readFile(t, path)
			h := passwdHarness(t, src.stdin, "abcd123")

			code := h.run(t, passwdArgs(path, src.stdin)...)

			assertFailure(t, h, code, "")
			if got, want := h.stderr.String(), "save_pwd: master password must be at least 8 characters\n"; got != want {
				t.Fatalf("stderr = %q, want %q", got, want)
			}
			assertUnchanged(t, path, before)
			assertOldMasterStillWorks(t, path)
			if !src.stdin {
				assertPromptedSecretsWiped(t, h)
			}
		})
	}
}

// passwdHarness runs passwd from the current master password to next, typed
// at the prompts (twice) or given as stdin line 2.
func passwdHarness(t *testing.T, stdin bool, next string) vaultHarness {
	t.Helper()
	if stdin {
		return newVaultHarness(t).withStdin(masterPassword + "\n" + next + "\n")
	}
	return newVaultHarness(t, masterPassword, next, next)
}

func passwdArgs(path string, stdin bool) []string {
	if stdin {
		return []string{"--password-stdin", "--vault", path, "passwd"}
	}
	return []string{"--vault", path, "passwd"}
}

func TestPasswdWarnsAboutAShortButAcceptedNewPassword(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		next       string
		characters int
	}{
		{name: "8 ASCII characters", next: "abcd1234", characters: 8},
		{name: "11 ASCII characters", next: "abcd1234efg", characters: 11},
		// 8 characters in 10 bytes: the warning counts characters, not bytes.
		{name: "8 multi-byte characters", next: "pässwörd", characters: 8},
	}
	for _, src := range initSources {
		for _, tt := range tests {
			t.Run(src.name+"/"+tt.name, func(t *testing.T) {
				path := vaultWithGithub(t)
				h := passwdHarness(t, src.stdin, tt.next)

				code := h.run(t, passwdArgs(path, src.stdin)...)

				if code != 0 {
					t.Fatalf("exit = %d, want 0 (stderr %q)", code, h.stderr.String())
				}
				if got := h.stdout.String(); got != passwdChanged(path) {
					t.Fatalf("stdout = %q, want %q", got, passwdChanged(path))
				}
				want := fmt.Sprintf("save_pwd: warning: a %d-character master password is weak; use at least 12\n", tt.characters)
				if got := h.stderr.String(); got != want {
					t.Fatalf("stderr = %q, want %q", got, want)
				}
				assertMasterChanged(t, path, tt.next)
			})
		}
	}
}

func TestPasswdWarnsOnlyAfterReportingTheChange(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	h := newVaultHarness(t, masterPassword, "abcd1234", "abcd1234")
	streams := &orderedStreams{}
	h.deps.Streams.Out = taggedWriter{tag: "out", into: streams}
	h.deps.Streams.Err = taggedWriter{tag: "err", into: streams}

	if code := h.run(t, "--vault", path, "passwd"); code != 0 {
		t.Fatalf("exit = %d, want 0 (log %q)", code, streams.log)
	}

	want := []string{
		"out:" + passwdChanged(path),
		"err:save_pwd: warning: a 8-character master password is weak; use at least 12\n",
	}
	if strings.Join(streams.log, "|") != strings.Join(want, "|") {
		t.Fatalf("writes = %q, want %q", streams.log, want)
	}
	assertPromptedSecretsWiped(t, h)
}

func TestPasswdToTheCurrentPasswordIsRefusedBeforeAnyWrite(t *testing.T) {
	t.Parallel()

	for _, src := range initSources {
		t.Run(src.name, func(t *testing.T) {
			path := vaultWithGithub(t)
			before := readFile(t, path)
			h := passwdHarness(t, src.stdin, masterPassword)
			calls := h.countStoreCalls()

			code := h.run(t, passwdArgs(path, src.stdin)...)

			assertFailure(t, h, code, "")
			if got, want := h.stderr.String(), "save_pwd: new master password is the same as the current one\n"; got != want {
				t.Fatalf("stderr = %q, want %q", got, want)
			}
			assertStoreCalls(t, calls, 1, 0)
			assertUnchanged(t, path, before)
			if !src.stdin {
				assertPromptedSecretsWiped(t, h)
			}
		})
	}
}

func TestPasswdWithAWrongCurrentPasswordNeverReadsTheNewOne(t *testing.T) {
	t.Parallel()

	t.Run("prompted", func(t *testing.T) {
		path := vaultWithGithub(t)
		before := readFile(t, path)
		h := newVaultHarness(t, "wrong master pw")
		calls := h.countStoreCalls()

		code := h.run(t, "--vault", path, "passwd")

		if code != 1 {
			t.Fatalf("exit = %d, want 1 (stderr %q)", code, h.stderr.String())
		}
		if got := h.stderr.String(); got != unlockLine {
			t.Fatalf("stderr = %q, want %q", got, unlockLine)
		}
		if h.stdout.Len() != 0 {
			t.Fatalf("stdout = %q, want empty", h.stdout.String())
		}
		assertPrompts(t, h, "Master password: ")
		assertStoreCalls(t, calls, 1, 0)
		assertUnchanged(t, path, before)
		assertPromptedSecretsWiped(t, h)
	})
	t.Run("password-stdin", func(t *testing.T) {
		path := vaultWithGithub(t)
		before := readFile(t, path)
		// No line 2: reading it would add "no password provided on stdin".
		h := newVaultHarness(t).withStdin("wrong\n")

		code := h.run(t, "--password-stdin", "--vault", path, "passwd")

		if code != 1 {
			t.Fatalf("exit = %d, want 1 (stderr %q)", code, h.stderr.String())
		}
		if got := h.stderr.String(); got != unlockLine {
			t.Fatalf("stderr = %q, want %q", got, unlockLine)
		}
		assertUnchanged(t, path, before)
	})
}

func TestPasswdAgainstAMissingVaultFailsBeforeTheNewPassword(t *testing.T) {
	t.Parallel()

	t.Run("prompted", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "missing.db")
		h := newVaultHarness(t, masterPassword)

		code := h.run(t, "--vault", path, "passwd")

		assertFailure(t, h, code, "")
		if got, want := h.stderr.String(), `save_pwd: no vault at `+path+`; run "save_pwd init" first`+"\n"; got != want {
			t.Fatalf("stderr = %q, want %q", got, want)
		}
		assertPrompts(t, h, "Master password: ")
		assertNoFile(t, path)
	})
	t.Run("password-stdin", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "missing.db")
		h := newVaultHarness(t).withStdin(masterPassword + "\n")

		code := h.run(t, "--password-stdin", "--vault", path, "passwd")

		assertFailure(t, h, code, "")
		if got, want := h.stderr.String(), `save_pwd: no vault at `+path+`; run "save_pwd init" first`+"\n"; got != want {
			t.Fatalf("stderr = %q, want %q", got, want)
		}
		assertNoFile(t, path)
	})
}

func TestPasswdWithMismatchedNewPasswordsSavesNothing(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	before := readFile(t, path)
	h := newVaultHarness(t, masterPassword, newMasterPassword, newMasterPassword+"x")

	code := h.run(t, "--vault", path, "passwd")

	assertFailure(t, h, code, "")
	if got, want := h.stderr.String(), "save_pwd: master passwords do not match\n"; got != want {
		t.Fatalf("stderr = %q, want %q", got, want)
	}
	assertUnchanged(t, path, before)
	assertPromptedSecretsWiped(t, h)
}

func TestPasswdWithAMissingOrEmptyStdinLineTwoSavesNothing(t *testing.T) {
	t.Parallel()

	for name, stdin := range map[string]string{
		"missing line 2":           masterPassword + "\n",
		"missing line 2, no final": masterPassword,
		"empty line 2":             masterPassword + "\n\n",
		"CRLF empty line 2":        masterPassword + "\r\n\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			path := vaultWithGithub(t)
			before := readFile(t, path)
			h := newVaultHarness(t).withStdin(stdin)

			code := h.run(t, "--password-stdin", "--vault", path, "passwd")

			assertFailure(t, h, code, "")
			if got, want := h.stderr.String(), "save_pwd: no password provided on stdin\n"; got != want {
				t.Fatalf("stderr = %q, want %q", got, want)
			}
			assertUnchanged(t, path, before)
		})
	}
}

func TestPasswdOfAVaultChangedSinceUnlockSavesNothing(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	h := newVaultHarness(t, masterPassword, newMasterPassword, newMasterPassword)
	var committed []byte
	h.deps.Prompter = &hookedPrompter{inner: h.prompter, before: promptNewMaster, hook: func() {
		committed = commitAsOtherWriter(t, path)
	}}

	code := h.run(t, "--vault", path, "passwd")

	if code != 1 {
		t.Fatalf("exit = %d, want 1 (stderr %q)", code, h.stderr.String())
	}
	if committed == nil {
		t.Fatal("the other writer never ran")
	}
	if got := h.stderr.String(); got != vaultChangedLine {
		t.Fatalf("stderr = %q, want exactly %q", got, vaultChangedLine)
	}
	if h.stdout.Len() != 0 {
		t.Fatalf("stdout = %q, want no success text", h.stdout.String())
	}
	assertUnchanged(t, path, committed)
	assertOldMasterStillWorks(t, path)
	assertPromptedSecretsWiped(t, h)
}

func TestInterruptAtTheNewMasterPromptSavesNothing(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	before := readFile(t, path)
	h := newVaultHarness(t, masterPassword)
	h.prompter.errs = []error{nil, cli.ErrInterrupted}
	calls := h.countStoreCalls()

	code := h.run(t, "--vault", path, "passwd")

	assertInterrupted(t, h, code)
	if got := h.stderr.String(); got != interruptedLine {
		t.Fatalf("stderr = %q, want exactly %q", got, interruptedLine)
	}
	assertPrompts(t, h, "Master password: ", promptNewMaster)
	assertStoreCalls(t, calls, 1, 0)
	assertUnchanged(t, path, before)
	if b := h.prompter.replies[0]; !bytes.Equal(b, make([]byte, len(b))) {
		t.Fatalf("current master password was not wiped: %q", b)
	}
}

// The signal lands while the user types the new password, after the unlock:
// Save sees the cancelled context and writes nothing.
func TestPasswdTerminatedWhileTypingTheNewPasswordSavesNothing(t *testing.T) {
	t.Parallel()

	causes := []struct {
		name  string
		cause error
		want  int
	}{
		{name: "SIGTERM", cause: cli.SignalError{Signal: syscall.SIGTERM}, want: 143},
		{name: "SIGHUP", cause: cli.SignalError{Signal: syscall.SIGHUP}, want: 129},
		{name: "plain cancel", cause: nil, want: 130},
	}
	for _, c := range causes {
		t.Run(c.name, func(t *testing.T) {
			path := vaultWithGithub(t)
			before := readFile(t, path)
			h := newVaultHarness(t, masterPassword, newMasterPassword, newMasterPassword)
			ctx, cancel := context.WithCancelCause(context.Background())
			defer cancel(nil)
			h.deps.Prompter = &hookedPrompter{inner: h.prompter, before: promptNewMaster, hook: func() { cancel(c.cause) }}

			code := cli.Execute(ctx, []string{"--vault", path, "passwd"}, h.deps)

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
			assertOldMasterStillWorks(t, path)
			assertPromptedSecretsWiped(t, h)
		})
	}
}

func TestPasswdOnAnExposedVaultWarnsOnceBeforeTheNewPassword(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	h := newVaultHarness(t, masterPassword, newMasterPassword, newMasterPassword)
	store := h.reportExposure()
	warnedBeforeNew := false
	h.deps.Prompter = &hookedPrompter{inner: h.prompter, before: promptNewMaster, hook: func() {
		warnedBeforeNew = strings.Contains(h.stderr.String(), warningPrefix)
	}}

	code := h.run(t, "--vault", path, "passwd")

	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr %q)", code, h.stderr.String())
	}
	if !warnedBeforeNew {
		t.Fatal("the exposure warning was not on stderr when the new password was asked")
	}
	warnings, rest := warningLines(h.stderr.String())
	assertExposureWarning(t, warnings, path)
	if rest != "" {
		t.Fatalf("stderr without the warning = %q, want empty", rest)
	}
	if got := h.stdout.String(); got != passwdChanged(path) {
		t.Fatalf("stdout = %q, want %q", got, passwdChanged(path))
	}
	if store.saves != 1 {
		t.Fatalf("saves = %d, want 1", store.saves)
	}
}

func TestPasswdTakesNoArguments(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	before := readFile(t, path)
	h := newVaultHarness(t) // any prompt fails the test

	code := h.run(t, "--vault", path, "passwd", "extra-arg")

	if code != 2 {
		t.Fatalf("exit = %d, want 2 (stderr %q)", code, h.stderr.String())
	}
	if !strings.Contains(h.stderr.String(), helpHint) {
		t.Fatalf("stderr = %q, want the usage hint", h.stderr.String())
	}
	assertUnchanged(t, path, before)
}

func TestRootHelpListsPasswd(t *testing.T) {
	t.Parallel()

	h := newVaultHarness(t)

	if code := h.run(t, "--help"); code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr %q)", code, h.stderr.String())
	}

	if want := "passwd      Change the master password and re-encrypt the vault"; !strings.Contains(h.stdout.String(), want) {
		t.Fatalf("help = %q, want a line %q", h.stdout.String(), want)
	}
}

func TestPasswdKeepsTheVaultFileOwnerOnly(t *testing.T) {
	t.Parallel()

	if runtime.GOOS == "windows" {
		t.Skip("POSIX modes; the Windows DACL is covered by the encfile tests")
	}
	path := vaultWithGithub(t)
	h := passwdHarness(t, false, newMasterPassword)

	if code := h.run(t, passwdArgs(path, false)...); code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr %q)", code, h.stderr.String())
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("vault mode = %o, want 600", got)
	}
}
