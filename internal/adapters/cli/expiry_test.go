package cli_test

import (
	"strings"
	"testing"
	"time"
)

// expiryVault holds entries due at different distances from the harness
// day, 2026-11-20.
func expiryVault(t *testing.T) string {
	t.Helper()
	path := vaultWithGithub(t) // github expires 2027-01-31, 72 days on
	addWithPassword(t, path, "passport", "pw-passport-long", "--kind", "other", "--expires", "2026-11-19")
	addWithPassword(t, path, "lease", "pw-lease-long-one", "--kind", "note", "--expires", "2026-11-20")
	addWithPassword(t, path, "forever", "pw-forever-long-1")
	return path
}

func listedNames(out string) []string {
	var names []string
	for i, line := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
		if i == 0 || line == "" {
			continue // the header
		}
		names = append(names, strings.Fields(line)[0])
	}
	return names
}

func TestListExpiringKeepsEntriesDueWithinTheDays(t *testing.T) {
	t.Parallel()

	path := expiryVault(t)
	for _, tt := range []struct {
		days string
		want string
	}{
		{days: "0", want: "lease passport"},
		{days: "71", want: "lease passport"},
		{days: "72", want: "github lease passport"},
	} {
		h := newVaultHarness(t, masterPassword)
		if code := h.run(t, "--vault", path, "list", "--expiring", tt.days); code != 0 {
			t.Fatalf("--expiring %s: exit = %d (stderr %q)", tt.days, code, h.stderr.String())
		}
		if got := strings.Join(listedNames(h.stdout.String()), " "); got != tt.want {
			t.Errorf("--expiring %s lists %q, want %q", tt.days, got, tt.want)
		}
	}

	j := newVaultHarness(t, masterPassword)
	if code := j.run(t, "--vault", path, "list", "--expiring", "0", "--kind", "other", "--json"); code != 0 {
		t.Fatalf("json exit = %d (stderr %q)", code, j.stderr.String())
	}
	if out := j.stdout.String(); !strings.Contains(out, `"name":"passport"`) || strings.Contains(out, `"lease"`) {
		t.Fatalf("json = %q, want only passport", out)
	}
}

func TestListExpiringRefusesADayCountBeforeAnyPrompt(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	for _, days := range []string{"-1", "36501", "soon"} {
		h := newVaultHarness(t) // no master password: a prompt would fail
		if code := h.run(t, "--vault", path, "list", "--expiring", days); code != 2 {
			t.Fatalf("--expiring %s: exit = %d, want 2 (stderr %q)", days, code, h.stderr.String())
		}
	}
	h := newVaultHarness(t)
	h.run(t, "--vault", path, "list", "--expiring", "-1")
	if want := "save_pwd: --expiring must be 0 to 36500 days\n"; !strings.HasPrefix(h.stderr.String(), want) {
		t.Fatalf("stderr = %q, want it to start with %q", h.stderr.String(), want)
	}
}

func TestGetNotesAnExpiredEntryOnStderrOnly(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t) // expires 2027-01-31
	for _, tt := range []struct {
		day  time.Time
		note string
	}{
		{day: time.Date(2027, 1, 31, 23, 0, 0, 0, time.UTC), note: ""},
		{day: time.Date(2027, 2, 1, 0, 30, 0, 0, time.UTC), note: "save_pwd: note: \"github\" expired after 2027-01-31\n"},
	} {
		h := newVaultHarness(t, masterPassword)
		h.deps.Clock = func() time.Time { return tt.day }

		if code := h.run(t, "--vault", path, "get", "github", "--field", "password"); code != 0 {
			t.Fatalf("%s: exit = %d (stderr %q)", tt.day, code, h.stderr.String())
		}
		if got := h.stdout.String(); got != entryPassword+"\n" {
			t.Fatalf("%s: stdout = %q, want only the password", tt.day, got)
		}
		if got := h.stderr.String(); got != tt.note {
			t.Fatalf("%s: stderr = %q, want %q", tt.day, got, tt.note)
		}
	}
}
