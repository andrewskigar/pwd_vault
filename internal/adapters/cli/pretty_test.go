package cli_test

import (
	"strings"
	"testing"
	"time"

	"save_pwd/internal/adapters/cli"
)

// readableStyles spells out the colour codes so golden files stay readable:
// "\x1b[1mgithub\x1b[0m" becomes "<bold>github</>".
func readableStyles(s string) string {
	return strings.NewReplacer(
		"\x1b[0m", "</>",
		"\x1b[1m", "<bold>",
		"\x1b[2m", "<dim>",
		"\x1b[4m", "<underline>",
		"\x1b[31m", "<red>",
		"\x1b[32m", "<green>",
		"\x1b[33m", "<yellow>",
		"\x1b[34m", "<blue>",
		"\x1b[35m", "<magenta>",
		"\x1b[36m", "<cyan>",
	).Replace(s)
}

func prettyHarness(t *testing.T, day time.Time, secrets ...string) vaultHarness {
	t.Helper()
	h := newVaultHarness(t, secrets...)
	h.deps.Pretty = true
	h.deps.Clock = func() time.Time { return day }
	return h
}

func TestPrettyListIsAColouredTableWithACount(t *testing.T) {
	t.Parallel()

	path := vaultForListing(t) // Alpha expires 2027-01-31
	for _, tt := range []struct {
		name   string
		day    time.Time
		golden string
	}{
		{name: "far off", day: time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC), golden: "list_pretty.golden"},
		{name: "soon", day: time.Date(2027, 1, 10, 10, 0, 0, 0, time.UTC), golden: "list_pretty_soon.golden"},
		{name: "expired", day: time.Date(2027, 2, 3, 10, 0, 0, 0, time.UTC), golden: "list_pretty_expired.golden"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := prettyHarness(t, tt.day, masterPassword)

			if code := h.run(t, "--vault", path, "list"); code != 0 {
				t.Fatalf("exit = %d (stderr %q)", code, h.stderr.String())
			}
			assertGolden(t, tt.golden, readableStyles(h.stdout.String()))
		})
	}
}

func TestPrettyGetIsACard(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	for _, tt := range []struct {
		args   []string
		golden string
	}{
		{args: nil, golden: "get_pretty.golden"},
		{args: []string{"--show"}, golden: "get_pretty_shown.golden"},
	} {
		h := prettyHarness(t, time.Date(2027, 1, 20, 9, 0, 0, 0, time.UTC), masterPassword)

		if code := h.run(t, append([]string{"--vault", path, "get", "github"}, tt.args...)...); code != 0 {
			t.Fatalf("exit = %d (stderr %q)", code, h.stderr.String())
		}
		assertGolden(t, tt.golden, readableStyles(h.stdout.String()))
	}
}

// Stored text can hold control characters (an imported file, say), which a
// terminal would act on: the card shows them as U+FFFD, and notes keep
// their line breaks, indented under the value column.
func TestPrettyGetNeutralisesControlCharactersAndIndentsNotes(t *testing.T) {
	t.Parallel()

	path := newVault(t)
	add := newVaultHarness(t).withStdin(masterPassword + "\n" + "pw-long-enough-1\n" + "line one\x1b[31m\n")
	if code := add.run(t, "--password-stdin", "--vault", path, "add", "odd", "--username", "evil\x1b]0;title\x07", "--notes-stdin"); code != 0 {
		t.Fatalf("add exit = %d (stderr %q)", code, add.stderr.String())
	}
	upd := newVaultHarness(t, masterPassword)
	if code := upd.run(t, "--vault", path, "update", "odd", "--notes", "first\nsecond\tcolumn"); code != 0 {
		t.Fatalf("update exit = %d (stderr %q)", code, upd.stderr.String())
	}
	h := prettyHarness(t, time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC), masterPassword)

	if code := h.run(t, "--vault", path, "get", "odd"); code != 0 {
		t.Fatalf("exit = %d (stderr %q)", code, h.stderr.String())
	}

	out := h.stdout.String()
	if strings.Contains(out, "\x1b]") || strings.Contains(out, "\x07") {
		t.Fatalf("stdout carries the stored control characters: %q", out)
	}
	if !strings.Contains(out, "evil�]0;title�") {
		t.Fatalf("stdout = %q, want the username with its control characters replaced", out)
	}
	if !strings.Contains(out, "first\n          second column") {
		t.Fatalf("stdout = %q, want the second notes line indented under the first", out)
	}
}

// Pretty output is for people: everything a script reads stays exactly as
// before.
func TestPrettyLeavesScriptOutputAlone(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	for _, args := range [][]string{
		{"get", "github", "--field", "password"},
		{"get", "github", "--json"},
		{"list", "--json"},
	} {
		plain := newVaultHarness(t, masterPassword)
		pretty := prettyHarness(t, time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC), masterPassword)

		plain.run(t, append([]string{"--vault", path}, args...)...)
		pretty.run(t, append([]string{"--vault", path}, args...)...)

		if plain.stdout.String() != pretty.stdout.String() {
			t.Fatalf("%v: pretty stdout %q differs from plain %q", args, pretty.stdout.String(), plain.stdout.String())
		}
	}

	empty := prettyHarness(t, time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC), masterPassword)
	if code := empty.run(t, "--vault", newVault(t), "list"); code != 0 || empty.stdout.Len() != 0 || empty.stderr.String() != "No entries.\n" {
		t.Fatalf("empty list: exit %d, stdout %q, stderr %q", code, empty.stdout.String(), empty.stderr.String())
	}
}

func TestPrettyOutputOnlyOnATerminalWithoutNoColor(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name     string
		terminal bool
		env      map[string]string
		want     bool
	}{
		{name: "terminal", terminal: true, want: true},
		{name: "pipe", terminal: false, want: false},
		{name: "NO_COLOR", terminal: true, env: map[string]string{"NO_COLOR": "1"}, want: false},
		{name: "empty NO_COLOR", terminal: true, env: map[string]string{"NO_COLOR": ""}, want: true},
		{name: "dumb terminal", terminal: true, env: map[string]string{"TERM": "dumb"}, want: false},
	} {
		if got := cli.PrettyOutput(tt.terminal, mapEnv(tt.env)); got != tt.want {
			t.Errorf("%s: PrettyOutput = %v, want %v", tt.name, got, tt.want)
		}
	}
}
