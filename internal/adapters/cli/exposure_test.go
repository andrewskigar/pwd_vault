package cli_test

import (
	"bytes"
	"context"
	"runtime"
	"strings"
	"testing"

	"save_pwd/internal/adapters/encfile"
	"save_pwd/internal/app"
	"save_pwd/internal/domain"
)

const warningPrefix = "save_pwd: warning: "

// exposedStore is the real encfile store standing in for a vault other
// accounts can read: Exposed is true once its inner Load succeeded, whatever
// the platform's permissions say. It also records whether the warning was
// already on stderr when a Save began.
type exposedStore struct {
	store            app.VaultStore
	stderr           *bytes.Buffer
	loaded           bool
	saves            int
	warnedBeforeSave bool
}

func (s *exposedStore) Create(ctx context.Context, mp app.MasterPassword) error {
	return s.store.Create(ctx, mp)
}

func (s *exposedStore) Seal(id domain.EntryID, field domain.SecretField, plain domain.Secret) (domain.Sealed, error) {
	return s.store.Seal(id, field, plain)
}

func (s *exposedStore) Open(id domain.EntryID, field domain.SecretField, sealed domain.Sealed) (domain.Secret, error) {
	return s.store.Open(id, field, sealed)
}

func (s *exposedStore) Load(ctx context.Context, c app.Credential) (domain.Vault, app.VaultKey, error) {
	v, key, err := s.store.Load(ctx, c)
	s.loaded = err == nil
	return v, key, err
}

func (s *exposedStore) Save(ctx context.Context, c app.Credential, v domain.Vault) error {
	s.saves++
	s.warnedBeforeSave = strings.Contains(s.stderr.String(), warningPrefix)
	return s.store.Save(ctx, c, v)
}

func (s *exposedStore) Rekey(ctx context.Context, next app.MasterPassword, v domain.Vault) (domain.Vault, app.VaultKey, error) {
	s.saves++
	s.warnedBeforeSave = strings.Contains(s.stderr.String(), warningPrefix)
	return s.store.Rekey(ctx, next, v)
}

func (s *exposedStore) Exposed() bool { return s.loaded }

// reportExposure makes h's vault store an exposedStore and returns it.
func (h *vaultHarness) reportExposure() *exposedStore {
	e := &exposedStore{stderr: h.stderr}
	h.deps.NewStore = func(path string) app.VaultStore {
		e.store = encfile.New(path, cheapParams)
		return e
	}
	return e
}

// exposureCommand is one command that unlocks the vault, with the secrets it
// reads from the prompter or, for --password-stdin, from stdin.
type exposureCommand struct {
	name    string
	secrets []string
	stdin   string
	args    []string
	saves   bool
}

func (c exposureCommand) harness(t *testing.T, master string) vaultHarness {
	t.Helper()
	if c.stdin != "" {
		return newVaultHarness(t).withStdin(master + "\n" + c.stdin)
	}
	return newVaultHarness(t, append([]string{master}, c.secrets...)...)
}

var exposureCommands = []exposureCommand{
	{name: "get", args: []string{"get", "github"}},
	{name: "list", args: []string{"list"}},
	{name: "add", stdin: entryPassword + "\n", args: []string{"--password-stdin", "add", "gitlab"}, saves: true},
	{name: "update", args: []string{"update", "github", "--username", "bob"}, saves: true},
	{name: "delete", args: []string{"delete", "github", "--yes"}, saves: true},
}

// warningLines returns the lines of stderr that are exposure warnings and
// stderr with them removed.
func warningLines(stderr string) (warnings []string, rest string) {
	var kept []string
	for line := range strings.SplitAfterSeq(stderr, "\n") {
		if strings.HasPrefix(line, warningPrefix) {
			warnings = append(warnings, line)
			continue
		}
		kept = append(kept, line)
	}
	return warnings, strings.Join(kept, "")
}

func assertExposureWarning(t *testing.T, warnings []string, path string) {
	t.Helper()
	if len(warnings) != 1 {
		t.Fatalf("warning lines = %q, want exactly one", warnings)
	}
	if !strings.Contains(warnings[0], path) {
		t.Fatalf("warning %q does not name the vault %s", warnings[0], path)
	}
	if runtime.GOOS != "windows" && !strings.Contains(warnings[0], "chmod 600") {
		t.Fatalf("warning %q does not give the chmod 600 fix", warnings[0])
	}
}

func TestExposedVaultWarnsOnceAndKeepsOutputAndExitCode(t *testing.T) {
	t.Parallel()

	for _, c := range exposureCommands {
		t.Run(c.name, func(t *testing.T) {
			plainPath := vaultWithGithub(t)
			plain := c.harness(t, masterPassword)
			plainCode := plain.run(t, append([]string{"--vault", plainPath}, c.args...)...)

			exposedPath := vaultWithGithub(t)
			h := c.harness(t, masterPassword)
			store := h.reportExposure()
			code := h.run(t, append([]string{"--vault", exposedPath}, c.args...)...)

			if code != plainCode {
				t.Fatalf("exit = %d, want %d as without the warning (stderr %q)", code, plainCode, h.stderr.String())
			}
			if got, want := h.stdout.String(), plain.stdout.String(); got != want {
				t.Fatalf("stdout = %q, want %q as without the warning", got, want)
			}
			if warnings, _ := warningLines(plain.stderr.String()); len(warnings) != 0 {
				t.Fatalf("a vault save_pwd created warned: %q", warnings)
			}
			warnings, rest := warningLines(h.stderr.String())
			assertExposureWarning(t, warnings, exposedPath)
			if rest != plain.stderr.String() {
				t.Fatalf("stderr without the warning = %q, want %q", rest, plain.stderr.String())
			}
			if c.saves && (store.saves != 1 || !store.warnedBeforeSave) {
				t.Fatalf("saves = %d, warned before save = %v; want 1 save after the warning", store.saves, store.warnedBeforeSave)
			}
		})
	}
}

func TestWrongMasterOnExposedVaultShowsOnlyTheUnlockError(t *testing.T) {
	t.Parallel()

	for _, c := range exposureCommands {
		t.Run(c.name, func(t *testing.T) {
			path := vaultWithGithub(t)
			before := readFile(t, path)
			h := c.harness(t, "wrong master pw")
			h.reportExposure()

			code := h.run(t, append([]string{"--vault", path}, c.args...)...)

			if code != 1 {
				t.Fatalf("exit = %d, want 1 (stderr %q)", code, h.stderr.String())
			}
			if got := h.stderr.String(); got != unlockLine {
				t.Fatalf("stderr = %q, want only %q", got, unlockLine)
			}
			assertUnchanged(t, path, before)
		})
	}
}

// The warning follows the unlock, not the command's success: a typo in the
// entry name still tells the user the vault is exposed.
func TestExposedVaultWarnsEvenWhenTheEntryIsMissing(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	h := newVaultHarness(t, masterPassword)
	h.reportExposure()

	code := h.run(t, "--vault", path, "get", "nope")

	if code != 1 {
		t.Fatalf("exit = %d, want 1 (stderr %q)", code, h.stderr.String())
	}
	warnings, rest := warningLines(h.stderr.String())
	assertExposureWarning(t, warnings, path)
	if want := "save_pwd: entry \"nope\" not found\n"; rest != want {
		t.Fatalf("stderr without the warning = %q, want %q", rest, want)
	}
}
