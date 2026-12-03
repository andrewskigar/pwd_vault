package cli_test

import (
	"strings"
	"testing"
)

func TestRenameKeepsTheEntryUnderItsNewName(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	h := newVaultHarness(t, masterPassword)

	code := h.run(t, "--vault", path, "rename", "GITHUB", "GitHub Work")

	if code != 0 {
		t.Fatalf("exit = %d (stderr %q)", code, h.stderr.String())
	}
	if got, want := h.stdout.String(), "Renamed \"github\" to \"GitHub Work\"\n"; got != want {
		t.Fatalf("stdout = %q, want %q", got, want)
	}
	v := loadEntries(t, path)
	if hasEntry(t, v, "github") || !hasEntry(t, v, "github work") {
		t.Fatal("want only the new name stored")
	}
	assertPromptedSecretsWiped(t, h)
}

func TestRenameFailures(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		args     []string
		code     int
		stderr   string
		unlocked bool // whether the master password was asked for
	}{
		{name: "onto another entry", args: []string{"rename", "github", "other"}, code: 1,
			stderr: "save_pwd: entry \"other\" already exists\n", unlocked: true},
		{name: "a typo in the old name", args: []string{"rename", "githb", "x"}, code: 1,
			stderr: "save_pwd: entry \"githb\" not found; did you mean \"github\"?\n", unlocked: true},
		{name: "to the same name", args: []string{"rename", "github", "github"}, code: 2,
			stderr: "save_pwd: entry is already named \"github\"\n", unlocked: true},
		{name: "an invalid new name", args: []string{"rename", "github", ""}, code: 2,
			stderr: "save_pwd: new name must be 1 to 128 characters"},
		// The message says which of the two names is wrong.
		{name: "an invalid old name", args: []string{"rename", "", "x"}, code: 2,
			stderr: "save_pwd: name must be 1 to 128 characters"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := vaultWithGithub(t)
			commitAsOtherWriter(t, path) // adds "other"
			before := readFile(t, path)
			var secrets []string
			if tt.unlocked {
				secrets = []string{masterPassword}
			}
			h := newVaultHarness(t, secrets...)

			code := h.run(t, append([]string{"--vault", path}, tt.args...)...)

			if code != tt.code {
				t.Fatalf("exit = %d, want %d (stderr %q)", code, tt.code, h.stderr.String())
			}
			if !strings.HasPrefix(h.stderr.String(), tt.stderr) {
				t.Fatalf("stderr = %q, want it to start with %q", h.stderr.String(), tt.stderr)
			}
			assertUnchanged(t, path, before)
		})
	}
}

func TestNotFoundSuggestsSimilarNamesInEveryCommand(t *testing.T) {
	t.Parallel()

	for _, args := range [][]string{
		{"get", "githb"},
		{"update", "githb", "--username", "x"},
		{"delete", "githb", "--yes"},
	} {
		t.Run(args[0], func(t *testing.T) {
			path := vaultWithGithub(t)
			h := newVaultHarness(t, masterPassword)

			code := h.run(t, append([]string{"--vault", path}, args...)...)

			if code != 1 {
				t.Fatalf("exit = %d, want 1 (stderr %q)", code, h.stderr.String())
			}
			if got, want := h.stderr.String(), "save_pwd: entry \"githb\" not found; did you mean \"github\"?\n"; got != want {
				t.Fatalf("stderr = %q, want %q", got, want)
			}
		})
	}
}

func TestNotFoundWithNothingSimilarKeepsThePlainMessage(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	h := newVaultHarness(t, masterPassword)

	if code := h.run(t, "--vault", path, "get", "zzzzzzzz"); code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	if got, want := h.stderr.String(), "save_pwd: entry \"zzzzzzzz\" not found\n"; got != want {
		t.Fatalf("stderr = %q, want %q", got, want)
	}
}

func TestListQueryFiltersTheTableAndJSON(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	commitAsOtherWriter(t, path) // adds "other", user "theirs"

	h := newVaultHarness(t, masterPassword)
	if code := h.run(t, "--vault", path, "list", "GITHUB.COM"); code != 0 {
		t.Fatalf("exit = %d (stderr %q)", code, h.stderr.String())
	}
	if out := h.stdout.String(); !strings.Contains(out, "github") || strings.Contains(out, "other") {
		t.Fatalf("table = %q, want only github (matched by URL)", out)
	}

	j := newVaultHarness(t, masterPassword)
	if code := j.run(t, "--vault", path, "list", "theirs", "--json"); code != 0 {
		t.Fatalf("exit = %d (stderr %q)", code, j.stderr.String())
	}
	if out := j.stdout.String(); !strings.Contains(out, `"other"`) || strings.Contains(out, `"github"`) {
		t.Fatalf("json = %q, want only other (matched by username)", out)
	}

	none := newVaultHarness(t, masterPassword)
	if code := none.run(t, "--vault", path, "list", "nothing-like-it"); code != 0 {
		t.Fatalf("exit = %d", code)
	}
	if none.stdout.Len() != 0 || none.stderr.String() != "No entries.\n" {
		t.Fatalf("stdout %q stderr %q, want the No entries. notice", none.stdout.String(), none.stderr.String())
	}
}
