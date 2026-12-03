package cli_test

import (
	"bytes"
	"errors"
	"testing"
)

const validFieldsList = "password, username, url, notes, kind, name, created, updated, expires, totp"

// vaultWithBareEntry returns a vault holding the githubAdd entry and "bare",
// which has no URL and no expiry and notes spanning two lines.
func vaultWithBareEntry(t *testing.T) string {
	t.Helper()
	path := vaultWithGithub(t)
	h := newVaultHarness(t, masterPassword, entryPassword, entryPassword)
	if code := h.run(t, "--vault", path, "add", "bare", "--notes", "line1\nline2"); code != 0 {
		t.Fatalf("add exit = %d (stderr %q)", code, h.stderr.String())
	}
	return path
}

// unreadableStdin fails the test on any Read, proving stdin was never consumed.
type unreadableStdin struct{ t *testing.T }

func (r unreadableStdin) Read([]byte) (int, error) {
	r.t.Error("stdin was read")
	return 0, errors.New("stdin must not be read")
}

// wipeCheckingWriter records, on its first Write, whether the prompted master
// password had already been zeroed.
type wipeCheckingWriter struct {
	h            *vaultHarness
	writes       int
	wipedAtFirst bool
	buf          bytes.Buffer
}

func (w *wipeCheckingWriter) Write(p []byte) (int, error) {
	if w.writes == 0 {
		mp := w.h.prompter.replies[0]
		w.wipedAtFirst = bytes.Equal(mp, make([]byte, len(mp)))
	}
	w.writes++
	return w.buf.Write(p)
}

func TestGetFieldPrintsOnlyTheBareValue(t *testing.T) {
	t.Parallel()

	tests := []struct {
		field string
		want  string
	}{
		{field: "password", want: entryPassword + "\n"},
		{field: "username", want: "alice\n"},
		{field: "url", want: "https://github.com\n"},
		{field: "notes", want: "2FA on\n"},
		{field: "kind", want: "site\n"},
		{field: "name", want: "github\n"},
		{field: "created", want: "2026-11-20T10:00:00Z\n"},
		{field: "updated", want: "2026-11-20T10:00:00Z\n"},
		{field: "expires", want: "2027-01-31\n"},
	}
	path := vaultWithGithub(t)
	for _, tt := range tests {
		t.Run(tt.field, func(t *testing.T) {
			h := newVaultHarness(t, masterPassword)

			code := h.run(t, "--vault", path, "get", "GITHUB", "--field", tt.field)

			if code != 0 {
				t.Fatalf("exit = %d, want 0 (stderr %q)", code, h.stderr.String())
			}
			if got := h.stdout.String(); got != tt.want {
				t.Fatalf("stdout = %q, want %q", got, tt.want)
			}
			if h.stderr.Len() != 0 {
				t.Fatalf("stderr = %q, want empty", h.stderr.String())
			}
		})
	}
}

func TestGetFieldPrintsEmptyAndMultiLineValuesRaw(t *testing.T) {
	t.Parallel()

	tests := []struct {
		field string
		want  string
	}{
		{field: "url", want: "\n"},
		{field: "expires", want: "\n"},
		{field: "notes", want: "line1\nline2\n"},
	}
	path := vaultWithBareEntry(t)
	for _, tt := range tests {
		t.Run(tt.field, func(t *testing.T) {
			h := newVaultHarness(t, masterPassword)

			code := h.run(t, "--vault", path, "get", "bare", "--field", tt.field)

			if code != 0 {
				t.Fatalf("exit = %d, want 0 (stderr %q)", code, h.stderr.String())
			}
			if got := h.stdout.String(); got != tt.want {
				t.Fatalf("stdout = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestGetFieldPasswordRevealsWithoutShow(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	h := newVaultHarness(t).withStdin(masterPassword + "\n")

	code := h.run(t, "--password-stdin", "--vault", path, "get", "github", "--field", "password")

	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr %q)", code, h.stderr.String())
	}
	if got, want := h.stdout.String(), entryPassword+"\n"; got != want {
		t.Fatalf("stdout = %q, want %q", got, want)
	}
	if h.stderr.Len() != 0 {
		t.Fatalf("stderr = %q, want empty", h.stderr.String())
	}
}

func TestGetFieldUsageErrorsBeforeAnyPromptStdinOrStoreCall(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		args   []string
		stderr string
	}{
		{
			name:   "unknown field",
			args:   []string{"--field", "pass"},
			stderr: `save_pwd: unknown field "pass"; valid fields: ` + validFieldsList + "\n",
		},
		{
			name:   "empty field",
			args:   []string{"--field", ""},
			stderr: `save_pwd: unknown field ""; valid fields: ` + validFieldsList + "\n",
		},
		{
			name:   "show with field",
			args:   []string{"--show", "--field", "username"},
			stderr: "save_pwd: --show and --field are mutually exclusive\n",
		},
	}
	for _, tt := range tests {
		for _, stdin := range []bool{false, true} {
			name := tt.name
			if stdin {
				name += " with password-stdin"
			}
			t.Run(name, func(t *testing.T) {
				path := vaultWithGithub(t)
				before := readFile(t, path)
				h := newVaultHarness(t) // any prompt fails the test
				h.deps.Streams.In = unreadableStdin{t: t}
				calls := h.countStoreCalls()
				args := []string{"--vault", path, "get", "github"}
				if stdin {
					args = append([]string{"--password-stdin"}, args...)
				}

				code := h.run(t, append(args, tt.args...)...)

				if code != 2 {
					t.Fatalf("exit = %d, want 2 (stderr %q)", code, h.stderr.String())
				}
				if got, want := h.stderr.String(), tt.stderr+helpHint+"\n"; got != want {
					t.Fatalf("stderr = %q, want %q", got, want)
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
}

func TestGetFieldFailuresLeaveStdoutEmpty(t *testing.T) {
	t.Parallel()

	t.Run("missing entry", func(t *testing.T) {
		path := vaultWithGithub(t)
		h := newVaultHarness(t, masterPassword)

		code := h.run(t, "--vault", path, "get", "nope", "--field", "username")

		assertFailure(t, h, code, `entry "nope" not found`)
		if got, want := h.stderr.String(), "save_pwd: entry \"nope\" not found\n"; got != want {
			t.Fatalf("stderr = %q, want %q", got, want)
		}
	})
	t.Run("wrong master password", func(t *testing.T) {
		path := vaultWithGithub(t)
		h := newVaultHarness(t, "wrong master pw")

		code := h.run(t, "--vault", path, "get", "github", "--field", "password")

		if code != 1 {
			t.Fatalf("exit = %d, want 1 (stderr %q)", code, h.stderr.String())
		}
		if h.stdout.Len() != 0 {
			t.Fatalf("stdout = %q, want empty", h.stdout.String())
		}
		if got := h.stderr.String(); got != unlockLine {
			t.Fatalf("stderr = %q, want %q", got, unlockLine)
		}
	})
}

func TestGetWipesTheMasterPasswordBeforePrintingAnything(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		args []string
	}{
		{name: "default block", args: []string{"get", "github"}},
		{name: "field", args: []string{"get", "github", "--field", "username"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := vaultWithGithub(t)
			h := newVaultHarness(t, masterPassword)
			out := &wipeCheckingWriter{h: &h}
			h.deps.Streams.Out = out

			code := h.run(t, append([]string{"--vault", path}, tt.args...)...)

			if code != 0 {
				t.Fatalf("exit = %d, want 0 (stderr %q)", code, h.stderr.String())
			}
			if out.writes == 0 {
				t.Fatal("nothing was written to stdout")
			}
			if !out.wipedAtFirst {
				t.Fatal("the master password was not wiped before the first stdout write")
			}
		})
	}
}

func TestGetFieldOnAnExposedVaultWarnsOnStderrOnly(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	h := newVaultHarness(t, masterPassword)
	h.reportExposure()

	code := h.run(t, "--vault", path, "get", "github", "--field", "username")

	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr %q)", code, h.stderr.String())
	}
	if got, want := h.stdout.String(), "alice\n"; got != want {
		t.Fatalf("stdout = %q, want %q", got, want)
	}
	warnings, rest := warningLines(h.stderr.String())
	assertExposureWarning(t, warnings, path)
	if rest != "" {
		t.Fatalf("stderr besides the warning = %q, want nothing", rest)
	}
}
