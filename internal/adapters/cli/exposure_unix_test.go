//go:build unix

package cli_test

import (
	"os"
	"testing"
)

func TestWorldReadableVaultWarnsUntilTheNextSave(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	// t.TempDir paths are bare shell words, so the chmod argument is unquoted.
	warning := "save_pwd: warning: " + path + " is readable by other users; restrict it with chmod 600 " + path + "\n"

	get := newVaultHarness(t, masterPassword)
	if code := get.run(t, "--vault", path, "get", "github"); code != 0 {
		t.Fatalf("get exit = %d, want 0 (stderr %q)", code, get.stderr.String())
	}
	if got := get.stderr.String(); got != warning {
		t.Fatalf("get stderr = %q, want %q", got, warning)
	}

	update := newVaultHarness(t, masterPassword)
	if code := update.run(t, "--vault", path, "update", "github", "--username", "bob"); code != 0 {
		t.Fatalf("update exit = %d, want 0 (stderr %q)", code, update.stderr.String())
	}
	if got := update.stderr.String(); got != warning {
		t.Fatalf("update stderr = %q, want the warning once: %q", got, warning)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("mode after update = %v, want 0600", got)
	}

	again := newVaultHarness(t, masterPassword)
	if code := again.run(t, "--vault", path, "get", "github"); code != 0 {
		t.Fatalf("second get exit = %d, want 0 (stderr %q)", code, again.stderr.String())
	}
	if got := again.stderr.String(); got != "" {
		t.Fatalf("second get stderr = %q, want no warning after the save", got)
	}
}
