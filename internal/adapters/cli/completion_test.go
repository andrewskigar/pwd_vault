package cli_test

import (
	"strings"
	"testing"
)

func TestEntryNamesCompleteFromTheUnlockedVaultOnly(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	commitAsOtherWriter(t, path) // adds "other"

	h := unlockedHarness(t, path)
	if code := h.run(t, "--vault", path, "__complete", "get", "G"); code != 0 {
		t.Fatalf("exit = %d (stderr %q)", code, h.stderr.String())
	}
	if got, want := h.stdout.String(), "github\n:4\n"; got != want {
		t.Fatalf("completions = %q, want %q", got, want)
	}

	// Locked: no names and, above all, no prompt (the harness fails on one).
	locked := newVaultHarness(t)
	if code := locked.run(t, "--vault", path, "__complete", "rename", ""); code != 0 {
		t.Fatalf("exit = %d (stderr %q)", code, locked.stderr.String())
	}
	if got := locked.stdout.String(); got != ":4\n" {
		t.Fatalf("locked completions = %q, want none", got)
	}

	// Only the first argument is a name.
	second := unlockedHarness(t, path)
	if code := second.run(t, "--vault", path, "__complete", "rename", "github", ""); code != 0 {
		t.Fatalf("exit = %d", code)
	}
	if got := second.stdout.String(); got != ":4\n" {
		t.Fatalf("second-argument completions = %q, want none", got)
	}
}

func TestCompletionScriptIsAvailable(t *testing.T) {
	t.Parallel()

	h := newVaultHarness(t)
	if code := h.run(t, "completion", "bash"); code != 0 {
		t.Fatalf("exit = %d (stderr %q)", code, h.stderr.String())
	}
	if !strings.Contains(h.stdout.String(), "__start_save_pwd") {
		t.Fatal("no bash completion script")
	}
}
