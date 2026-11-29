package cli_test

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"save_pwd/internal/adapters/encfile"
	"save_pwd/internal/app"
	"save_pwd/internal/domain"
)

// leakMarker surrounds the invalid byte in every rejected value, so a test can
// tell whether any part of the value reached the output.
const leakMarker = "leakmarker"

func invalidText(bad string) string { return leakMarker + bad + leakMarker }

// assertInvalidText checks the usage-style rejection of an entry text field:
// exit 2, nothing on stdout, the message naming the field, and no part of the
// rejected value (or its U+FFFD replacement) on stderr.
func assertInvalidText(t *testing.T, h vaultHarness, code int, wantInStderr string) {
	t.Helper()
	if code != 2 {
		t.Fatalf("exit = %d, want 2 (stderr %q)", code, h.stderr.String())
	}
	if h.stdout.Len() != 0 {
		t.Fatalf("stdout = %q, want empty", h.stdout.String())
	}
	stderr := h.stderr.String()
	if !strings.HasPrefix(stderr, "save_pwd: ") || !strings.Contains(stderr, wantInStderr) {
		t.Fatalf("stderr = %q, want a save_pwd: message containing %q", stderr, wantInStderr)
	}
	if !utf8.ValidString(stderr) || strings.Contains(stderr, leakMarker) || strings.ContainsRune(stderr, utf8.RuneError) {
		t.Fatalf("stderr = %q echoes the rejected value", stderr)
	}
}

func TestAddRejectsAnInvalidUTF8EntryPasswordFromStdin(t *testing.T) {
	t.Parallel()

	path := newVault(t)
	before := readFile(t, path)
	h := newVaultHarness(t).withStdin(masterPassword + "\n" + invalidText("\xff\xfe") + "\n")

	code := h.run(t, "--password-stdin", "--vault", path, "add", "bank")

	assertInvalidText(t, h, code, "password must be valid UTF-8")
	assertUnchanged(t, path, before)
}

func TestAddRejectsAnInvalidUTF8PromptedEntryPasswordAndWipesIt(t *testing.T) {
	t.Parallel()

	path := newVault(t)
	before := readFile(t, path)
	h := newVaultHarness(t, masterPassword, invalidText("\xff"), invalidText("\xff"))

	code := h.run(t, "--vault", path, "add", "bank")

	assertInvalidText(t, h, code, "password must be valid UTF-8")
	assertUnchanged(t, path, before)
	assertPromptedSecretsWiped(t, h)
}

func TestAddRejectsInvalidUTF8NotesFromStdin(t *testing.T) {
	t.Parallel()

	path := newVault(t)
	before := readFile(t, path)
	h := newVaultHarness(t).withStdin(masterPassword + "\nentry-pw\n" + invalidText("\xc3") + "\n")

	code := h.run(t, "--password-stdin", "--vault", path, "add", "bank", "--notes-stdin")

	assertInvalidText(t, h, code, "notes must be valid UTF-8")
	assertUnchanged(t, path, before)
}

func TestInvalidUTF8TextFlagsAreUsageErrorsBeforeAnyPrompt(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "add username", args: []string{"add", "bank", "--username", invalidText("\xff")}, want: "username"},
		{name: "add URL", args: []string{"add", "bank", "--url", invalidText("\xc3")}, want: "URL"},
		{name: "add notes", args: []string{"add", "bank", "--notes", invalidText("\xc3(")}, want: "notes"},
		{name: "update username", args: []string{"update", "github", "--username", invalidText("\xff")}, want: "username"},
		{name: "update URL", args: []string{"update", "github", "--url", invalidText("\xc3")}, want: "URL"},
		{name: "update notes", args: []string{"update", "github", "--notes", invalidText("\xc3(")}, want: "notes"},
	}
	path := vaultWithGithub(t)
	before := readFile(t, path)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newVaultHarness(t) // any prompt fails the test
			h.deps.Streams.In = unreadableStdin{t: t}

			code := h.run(t, append([]string{"--vault", path}, tt.args...)...)

			assertInvalidText(t, h, code, tt.want)
			want := "save_pwd: " + tt.want + " must be valid UTF-8: invalid input\n" + helpHint + "\n"
			if got := h.stderr.String(); got != want {
				t.Fatalf("stderr = %q, want %q", got, want)
			}
			assertPrompts(t, h)
			assertUnchanged(t, path, before)
		})
	}
}

func TestUpdateRejectsInvalidUTF8PasswordOrNotesFromStdin(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		stdin string
		args  []string
		want  string
	}{
		{
			name:  "change password",
			stdin: masterPassword + "\n" + invalidText("\xff\xfe") + "\n",
			args:  []string{"update", "github", "--change-password"},
			want:  "password must be valid UTF-8",
		},
		{
			name:  "notes",
			stdin: masterPassword + "\n" + invalidText("\xc3") + "\n",
			args:  []string{"update", "github", "--notes-stdin"},
			want:  "notes must be valid UTF-8",
		},
		{
			name:  "valid password, then invalid notes",
			stdin: masterPassword + "\nnew-entry-pw\n" + invalidText("\xc3") + "\n",
			args:  []string{"update", "github", "--change-password", "--notes-stdin"},
			want:  "notes must be valid UTF-8",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := vaultWithGithub(t)
			before := readFile(t, path)
			h := newVaultHarness(t).withStdin(tt.stdin)

			code := h.run(t, append([]string{"--password-stdin", "--vault", path}, tt.args...)...)

			assertInvalidText(t, h, code, tt.want)
			assertUnchanged(t, path, before)
		})
	}
}

func TestNULBytesInPasswordAndNotesAreStoredExactly(t *testing.T) {
	t.Parallel()

	t.Run("add", func(t *testing.T) {
		path := newVault(t)
		h := newVaultHarness(t).withStdin(masterPassword + "\nab\x00cd\nn\x00n\n")

		code := h.run(t, "--password-stdin", "--vault", path, "add", "bank", "--notes-stdin")

		assertExit(t, h, code, 0)
		if got := shownPasswordOf(t, path, "bank"); got != "ab\x00cd" {
			t.Fatalf("stored password = %q, want %q", got, "ab\x00cd")
		}
		if got := notesOf(t, path, "bank"); got != "n\x00n" {
			t.Fatalf("stored notes = %q, want %q", got, "n\x00n")
		}
	})
	t.Run("update", func(t *testing.T) {
		path := vaultWithGithub(t)
		h := newVaultHarness(t).withStdin(masterPassword + "\nnew\x00pw\npin\x00code\n")

		code := h.run(t, "--password-stdin", "--vault", path, "update", "github", "--change-password", "--notes-stdin")

		assertExit(t, h, code, 0)
		want := githubShown(map[string]string{
			"Password": "Password: new\x00pw",
			"Notes":    "Notes:    pin\x00code",
		})
		if got := showGithub(t, path); got != want {
			t.Fatalf("get --show = %q, want %q", got, want)
		}
	})
}

func TestNonASCIITextFieldsAreStoredUnchanged(t *testing.T) {
	t.Parallel()

	const (
		password = "pässwörd-日本"
		username = "ålice-日本"
		url      = "https://例え.jp/ü"
		notes    = "PIN für 日本"
	)
	path := newVault(t)
	h := newVaultHarness(t).withStdin(masterPassword + "\n" + password + "\n" + notes + "\n")

	code := h.run(t, "--password-stdin", "--vault", path, "add", "intl", "--username", username, "--url", url, "--notes-stdin")

	assertExit(t, h, code, 0)
	get := newVaultHarness(t, masterPassword)
	if code := get.run(t, "--vault", path, "get", "intl", "--show"); code != 0 {
		t.Fatalf("get exit = %d (stderr %q)", code, get.stderr.String())
	}
	for _, line := range []string{
		"Username: " + username,
		"Password: " + password,
		"URL:      " + url,
		"Notes:    " + notes,
	} {
		if !strings.Contains(get.stdout.String(), "\n"+line+"\n") {
			t.Fatalf("get stdout = %q, want a line %q", get.stdout.String(), line)
		}
	}
}

// TestVaultStoredByTheOldBehaviourStillOpens writes, through the real store,
// what the bug left in vaults: U+FFFD where the invalid bytes were.
func TestVaultStoredByTheOldBehaviourStillOpens(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "v.db")
	name, err := domain.NewName("bank")
	if err != nil {
		t.Fatal(err)
	}
	pw, err := domain.NewPassword("pw��end")
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 11, 19, 8, 0, 0, 0, time.UTC)
	e, err := domain.NewEntry(domain.EntryFields{
		Name: name, Kind: domain.KindSite, Password: pw,
		Username: "al�ice", URL: "http://x/�", Notes: "notes�(",
		CreatedAt: at, UpdatedAt: at,
	})
	if err != nil {
		t.Fatal(err)
	}
	v := domain.NewVault()
	if err := v.Add(e); err != nil {
		t.Fatal(err)
	}
	if err := encfile.New(path, cheapParams).Create(t.Context(), app.NewMasterPassword([]byte(masterPassword)), v); err != nil {
		t.Fatalf("Create: %v", err)
	}
	get := newVaultHarness(t, masterPassword)

	code := get.run(t, "--vault", path, "get", "bank", "--show")

	assertExit(t, get, code, 0)
	want := strings.Join([]string{
		"Name:     bank",
		"Kind:     site",
		"Username: al�ice",
		"Password: pw��end",
		"URL:      http://x/�",
		"Notes:    notes�(",
		"Created:  2026-11-19T08:00:00Z",
		"Updated:  2026-11-19T08:00:00Z",
		"Expires:  ",
	}, "\n") + "\n"
	if got := get.stdout.String(); got != want {
		t.Fatalf("get --show =\n%s\nwant\n%s", got, want)
	}
	update := newVaultHarness(t, masterPassword)
	if code := update.run(t, "--vault", path, "update", "bank", "--kind", "card"); code != 0 {
		t.Fatalf("update of the damaged entry exit = %d (stderr %q)", code, update.stderr.String())
	}
}
