package cli_test

import (
	"bytes"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"save_pwd/internal/adapters/encfile"
	"save_pwd/internal/app"
)

// runInitWith creates a vault in a fresh harness, either prompted (typed twice)
// or from a --password-stdin line.
func runInitWith(t *testing.T, master string, stdin bool) (vaultHarness, string, int) {
	t.Helper()
	if stdin {
		h := newVaultHarness(t).withStdin(master + "\n")
		path := filepath.Join(h.dir, "v.db")
		return h, path, h.run(t, "--password-stdin", "--vault", path, "init")
	}
	h := newVaultHarness(t, master, master)
	path := filepath.Join(h.dir, "v.db")
	return h, path, h.run(t, "--vault", path, "init")
}

var initSources = []struct {
	name  string
	stdin bool
}{
	{name: "prompted", stdin: false},
	{name: "password-stdin", stdin: true},
}

func TestInitWarnsAboutAShortButAcceptedMasterPassword(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		master     string
		characters int
	}{
		{name: "8 ASCII characters", master: "abcd1234", characters: 8},
		{name: "11 ASCII characters", master: "abcd1234efg", characters: 11},
		// 8 characters in 10 bytes: the warning counts characters, not bytes.
		{name: "8 multi-byte characters", master: "pässwörd", characters: 8},
	}
	for _, src := range initSources {
		for _, tt := range tests {
			t.Run(src.name+"/"+tt.name, func(t *testing.T) {
				h, path, code := runInitWith(t, tt.master, src.stdin)

				if code != 0 {
					t.Fatalf("exit = %d, want 0 (stderr %q)", code, h.stderr.String())
				}
				if got, want := h.stdout.String(), "Created vault at "+path+"\n"; got != want {
					t.Fatalf("stdout = %q, want %q", got, want)
				}
				want := fmt.Sprintf("save_pwd: warning: a %d-character master password is weak; use at least 12\n", tt.characters)
				if got := h.stderr.String(); got != want {
					t.Fatalf("stderr = %q, want %q", got, want)
				}
				mp := app.NewMasterPassword([]byte(tt.master))
				if _, _, err := encfile.New(path, cheapParams).Load(t.Context(), app.MasterCredential(mp)); err != nil {
					t.Fatalf("Load with the master password: %v", err)
				}
			})
		}
	}
}

func TestInitDoesNotWarnAboutATwelveCharacterMasterPassword(t *testing.T) {
	t.Parallel()

	for _, src := range initSources {
		t.Run(src.name, func(t *testing.T) {
			h, path, code := runInitWith(t, "abcd1234efgh", src.stdin)

			if code != 0 {
				t.Fatalf("exit = %d, want 0 (stderr %q)", code, h.stderr.String())
			}
			if got, want := h.stdout.String(), "Created vault at "+path+"\n"; got != want {
				t.Fatalf("stdout = %q, want %q", got, want)
			}
			if h.stderr.Len() != 0 {
				t.Fatalf("stderr = %q, want empty", h.stderr.String())
			}
		})
	}
}

func TestInitRejectsASevenCharacterMasterPasswordWithoutWarning(t *testing.T) {
	t.Parallel()

	for _, src := range initSources {
		t.Run(src.name, func(t *testing.T) {
			h, path, code := runInitWith(t, "abcd123", src.stdin)

			assertFailure(t, h, code, "")
			if got, want := h.stderr.String(), "save_pwd: master password must be at least 8 characters\n"; got != want {
				t.Fatalf("stderr = %q, want %q", got, want)
			}
			assertNoFile(t, path)
		})
	}
}

// orderedStreams records which stream each write went to, in call order.
type orderedStreams struct{ log []string }

type taggedWriter struct {
	tag  string
	into *orderedStreams
}

func (w taggedWriter) Write(p []byte) (int, error) {
	w.into.log = append(w.into.log, w.tag+":"+string(p))
	return len(p), nil
}

func TestInitWarnsOnlyAfterReportingTheCreatedVault(t *testing.T) {
	t.Parallel()

	h := newVaultHarness(t, "abcd1234", "abcd1234")
	streams := &orderedStreams{}
	h.deps.Streams.Out = taggedWriter{tag: "out", into: streams}
	h.deps.Streams.Err = taggedWriter{tag: "err", into: streams}
	path := filepath.Join(h.dir, "v.db")

	if code := h.run(t, "--vault", path, "init"); code != 0 {
		t.Fatalf("exit = %d, want 0 (log %q)", code, streams.log)
	}

	want := []string{
		"out:Created vault at " + path + "\n",
		"err:save_pwd: warning: a 8-character master password is weak; use at least 12\n",
	}
	if strings.Join(streams.log, "|") != strings.Join(want, "|") {
		t.Fatalf("writes = %q, want %q", streams.log, want)
	}
	for i, b := range h.prompter.replies {
		if !bytes.Equal(b, make([]byte, len(b))) {
			t.Fatalf("secret %d was not wiped: %q", i, b)
		}
	}
}
