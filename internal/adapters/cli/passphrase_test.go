package cli_test

import (
	"crypto/rand"
	"regexp"
	"strings"
	"testing"
)

var passphraseShape = regexp.MustCompile(`^[a-z]{3,8}(-[a-z]{3,8})*$`)

func TestGenerateWordsPrintsAPassphrase(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		words string
		want  int
		warn  string
	}{
		{words: "6", want: 6},
		{words: "20", want: 20},
		{words: "4", want: 4, warn: "save_pwd: warning: a 4-word passphrase is weak; use at least 5 words\n"},
	} {
		h := newHarness(rand.Reader)
		if code := h.run(t, "generate", "--words", tt.words); code != 0 {
			t.Fatalf("--words %s: exit = %d (stderr %q)", tt.words, code, h.stderr.String())
		}
		got := strings.TrimSuffix(singleLine(t, h.stdout.String()), "\n")
		if !passphraseShape.MatchString(got) || strings.Count(got, "-")+1 != tt.want {
			t.Fatalf("--words %s printed %q, want %d hyphen-joined words", tt.words, got, tt.want)
		}
		if h.stderr.String() != tt.warn {
			t.Fatalf("--words %s: stderr = %q, want %q", tt.words, h.stderr.String(), tt.warn)
		}
	}
}

func TestGenerateWordsUsageErrors(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		args   []string
		stderr string
	}{
		{args: []string{"--words", "3"}, stderr: "save_pwd: words 3 must be between 4 and 20"},
		{args: []string{"--words", "21"}, stderr: "save_pwd: words 21 must be between 4 and 20"},
		{args: []string{"--words", "6", "--length", "30"}, stderr: "save_pwd: --words and --length are mutually exclusive"},
		{args: []string{"--words", "6", "--no-symbols"}, stderr: "save_pwd: --words and --no-symbols are mutually exclusive"},
	} {
		h := newHarness(rand.Reader)
		if code := h.run(t, append([]string{"generate"}, tt.args...)...); code != 2 {
			t.Fatalf("%v: exit = %d, want 2", tt.args, code)
		}
		if !strings.HasPrefix(h.stderr.String(), tt.stderr) {
			t.Fatalf("%v: stderr = %q, want it to start with %q", tt.args, h.stderr.String(), tt.stderr)
		}
	}
}

func TestAddGenerateWordsStoresAPassphrase(t *testing.T) {
	t.Parallel()

	path := newVault(t)
	h := newVaultHarness(t, masterPassword)
	if code := h.run(t, "--vault", path, "add", "wifi", "--generate", "--words", "5"); code != 0 {
		t.Fatalf("exit = %d (stderr %q)", code, h.stderr.String())
	}
	got := shownPasswordOf(t, path, "wifi")
	if !passphraseShape.MatchString(got) || strings.Count(got, "-") != 4 {
		t.Fatalf("stored password %q, want a 5-word passphrase", got)
	}

	bad := newVaultHarness(t)
	if code := bad.run(t, "--vault", path, "add", "x", "--words", "5"); code != 2 {
		t.Fatalf("--words without --generate: exit = %d, want 2", code)
	}
	if want := "save_pwd: --words requires --generate"; !strings.HasPrefix(bad.stderr.String(), want) {
		t.Fatalf("stderr = %q, want it to start with %q", bad.stderr.String(), want)
	}
}
