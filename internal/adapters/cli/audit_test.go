package cli_test

import (
	"strings"
	"testing"
)

// addWithPassword adds name to path with password and any extra add flags.
func addWithPassword(t *testing.T, path, name, password string, flags ...string) {
	t.Helper()
	h := newVaultHarness(t, masterPassword, password, password)
	if code := h.run(t, append([]string{"--vault", path, "add", name}, flags...)...); code != 0 {
		t.Fatalf("add %s: exit = %d (stderr %q)", name, code, h.stderr.String())
	}
}

// auditVault holds every kind of finding as of the harness day, 2026-11-20.
func auditVault(t *testing.T) string {
	t.Helper()
	path := vaultWithGithub(t) // github: entryPassword, expires 2027-01-31
	addWithPassword(t, path, "gitlab", entryPassword)
	addWithPassword(t, path, "router", "short1", "--kind", "other")
	addWithPassword(t, path, "passport", "a-password-of-its-own", "--kind", "other", "--expires", "2026-11-19")
	addWithPassword(t, path, "visa", "1234", "--kind", "card")
	return path
}

func TestAuditReportsWhatToFix(t *testing.T) {
	t.Parallel()

	path := auditVault(t)
	h := newVaultHarness(t, masterPassword)

	if code := h.run(t, "--vault", path, "audit"); code != 0 {
		t.Fatalf("exit = %d (stderr %q)", code, h.stderr.String())
	}

	want := "Checked 4 passwords.\n" +
		"\nReused passwords (each line shares one password):\n" +
		"  github, gitlab\n" +
		"\nShort passwords (under 12 characters):\n" +
		"  router\n" +
		"\nExpired:\n" +
		"  passport (expired after 2026-11-19)\n"
	if got := h.stdout.String(); got != want {
		t.Fatalf("stdout =\n%s\nwant\n%s", got, want)
	}
	if strings.Contains(h.stdout.String()+h.stderr.String(), entryPassword) {
		t.Fatal("audit printed a password")
	}
	assertPromptedSecretsWiped(t, h)
}

func TestAuditJSONHasEveryKeyAndNoPassword(t *testing.T) {
	t.Parallel()

	path := auditVault(t)
	h := newVaultHarness(t, masterPassword)

	if code := h.run(t, "--vault", path, "audit", "--json"); code != 0 {
		t.Fatalf("exit = %d (stderr %q)", code, h.stderr.String())
	}

	want := `{"checked":4,"reused":[["github","gitlab"]],"short":["router"],"expired":[{"name":"passport","expires":"2026-11-19"}]}` + "\n"
	if got := h.stdout.String(); got != want {
		t.Fatalf("stdout = %q, want %q", got, want)
	}

	clean := newVaultHarness(t, masterPassword)
	if code := clean.run(t, "--vault", newVault(t), "audit", "--json"); code != 0 {
		t.Fatalf("empty vault exit = %d", code)
	}
	if got, want := clean.stdout.String(), `{"checked":0,"reused":[],"short":[],"expired":[]}`+"\n"; got != want {
		t.Fatalf("empty vault stdout = %q, want %q", got, want)
	}
}

func TestAuditOfAHealthyVaultSaysSo(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	h := newVaultHarness(t, masterPassword)

	if code := h.run(t, "--vault", path, "audit"); code != 0 {
		t.Fatalf("exit = %d (stderr %q)", code, h.stderr.String())
	}
	if got, want := h.stdout.String(), "Checked 1 password.\nNo problems found.\n"; got != want {
		t.Fatalf("stdout = %q, want %q", got, want)
	}
}

func TestAuditUsesTheAgentKeyAndRefusesArguments(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	h := unlockedHarness(t, path) // no master password scripted
	if code := h.run(t, "--vault", path, "audit"); code != 0 {
		t.Fatalf("unlocked exit = %d (stderr %q)", code, h.stderr.String())
	}
	assertPrompts(t, h)

	bad := newVaultHarness(t)
	if code := bad.run(t, "--vault", path, "audit", "github"); code != 2 {
		t.Fatalf("audit with an argument: exit = %d, want 2", code)
	}

	wrong := newVaultHarness(t, "not the master")
	if code := wrong.run(t, "--vault", path, "audit"); code != 1 || wrong.stderr.String() != unlockLine {
		t.Fatalf("wrong master: exit = %d, stderr %q", code, wrong.stderr.String())
	}
}
