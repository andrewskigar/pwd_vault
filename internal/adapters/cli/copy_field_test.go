package cli_test

import (
	"testing"
	"time"
)

func copyFieldNotice(label, d string) string {
	return label + " copied to the clipboard; it will be cleared in " + d + " (Ctrl+C clears it now)\n"
}

// --copy --field copies that field instead of the password and prints nothing
// on stdout; the clear works as for the password.
func TestCopyFieldCopiesThatFieldAndPrintsNothing(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t) // user alice, url https://github.com, notes "2FA on"
	for _, tt := range []struct {
		field, label, text string
	}{
		{field: "username", label: "Username", text: "alice"},
		{field: "url", label: "URL", text: "https://github.com"},
		{field: "notes", label: "Notes", text: "2FA on"},
		{field: "password", label: "Password", text: entryPassword},
	} {
		t.Run(tt.field, func(t *testing.T) {
			h := newCopyHarness(t, masterPassword)

			code := h.run(t, "--vault", path, "get", "github", "--copy", "--field", tt.field, "--clear-after", "45s")

			if code != 0 {
				t.Fatalf("exit = %d (stderr %q)", code, h.stderr.String())
			}
			if h.stdout.Len() != 0 {
				t.Fatalf("stdout = %q, want nothing", h.stdout.String())
			}
			if got, want := h.stderr.String(), copyFieldNotice(tt.label, "45s")+clearedLine; got != want {
				t.Fatalf("stderr = %q, want %q", got, want)
			}
			if got := h.after.durations; len(got) != 1 || got[0] != 45*time.Second {
				t.Fatalf("After durations = %v, want [45s]", got)
			}
			h.assertOps(t, "Set("+tt.text+")", "Get", "Set()")
			h.assertClearCalls(t)
			h.assertNoPasswordPrinted(t)
		})
	}
}

func TestCopyFieldRefusesAnEmptyValue(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	addWithPassword(t, path, "bare", "pw-bare-long-1") // no username
	h := newCopyHarness(t, masterPassword)

	code := h.run(t, "--vault", path, "get", "bare", "--copy", "--field", "username")

	if code != 1 {
		t.Fatalf("exit = %d, want 1 (stderr %q)", code, h.stderr.String())
	}
	if got, want := h.stderr.String(), "save_pwd: entry \"bare\" has no username to copy\n"; got != want {
		t.Fatalf("stderr = %q, want %q", got, want)
	}
	h.assertClipboardUntouched(t)
}
