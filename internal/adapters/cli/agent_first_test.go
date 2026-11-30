package cli_test

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"save_pwd/internal/adapters/encfile"
	"save_pwd/internal/app"
	"save_pwd/internal/domain"
)

// credentialKind names the secret a store call was given.
type credentialKind string

const (
	kindMaster credentialKind = "master"
	kindKey    credentialKind = "key"
)

func kindOf(c app.Credential) credentialKind {
	if _, ok := c.Key(); ok {
		return kindKey
	}
	return kindMaster
}

// credentialStore is the real encfile store with the credential kind of every
// Load and Save recorded, and every Rekey as a master save.
type credentialStore struct {
	store app.VaultStore
	loads []credentialKind
	saves []credentialKind
}

func (s *credentialStore) Create(ctx context.Context, mp app.MasterPassword) error {
	return s.store.Create(ctx, mp)
}

func (s *credentialStore) Seal(id domain.EntryID, field domain.SecretField, plain domain.Secret) (domain.Sealed, error) {
	return s.store.Seal(id, field, plain)
}

func (s *credentialStore) Open(id domain.EntryID, field domain.SecretField, sealed domain.Sealed) (domain.Secret, error) {
	return s.store.Open(id, field, sealed)
}

func (s *credentialStore) Load(ctx context.Context, c app.Credential) (domain.Vault, app.VaultKey, error) {
	s.loads = append(s.loads, kindOf(c))
	return s.store.Load(ctx, c)
}

func (s *credentialStore) Save(ctx context.Context, c app.Credential, v domain.Vault) error {
	s.saves = append(s.saves, kindOf(c))
	return s.store.Save(ctx, c, v)
}

func (s *credentialStore) Rekey(ctx context.Context, next app.MasterPassword, v domain.Vault) (domain.Vault, app.VaultKey, error) {
	s.saves = append(s.saves, kindMaster)
	return s.store.Rekey(ctx, next, v)
}

func (h *vaultHarness) recordCredentials() *credentialStore {
	c := &credentialStore{}
	h.deps.NewStore = func(path string) app.VaultStore {
		c.store = encfile.New(path, cheapParams)
		return c
	}
	return c
}

func assertCredentials(t *testing.T, got []credentialKind, want ...credentialKind) {
	t.Helper()
	if strings.Join(kindStrings(got), ",") != strings.Join(kindStrings(want), ",") {
		t.Fatalf("credentials = %q, want %q", got, want)
	}
}

func kindStrings(kinds []credentialKind) []string {
	s := make([]string, len(kinds))
	for i, k := range kinds {
		s[i] = string(k)
	}
	return s
}

func getCall(t *testing.T, vault string) agentCall {
	t.Helper()
	return agentCall{op: opGet, path: agentIndex(t, vault)}
}

func forgetCall(t *testing.T, vault string) agentCall {
	t.Helper()
	return agentCall{op: opForget, path: agentIndex(t, vault)}
}

func TestUnlockedReadCommandsPrintTodaysOutputWithoutAPrompt(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		listing bool
		args    []string
		golden  string
		stdout  string
	}{
		{name: "get", args: []string{"get", "github"}, golden: "get_masked.golden"},
		{name: "get field password", args: []string{"get", "github", "--field", "password"}, stdout: entryPassword + "\n"},
		{name: "get json", args: []string{"get", "github", "--json"}, golden: "get_json.golden"},
		{name: "list", listing: true, args: []string{"list"}, golden: "list_all.golden"},
		{name: "list json", listing: true, args: []string{"list", "--json"}, golden: "list_json.golden"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := vaultWithGithub(t)
			if tt.listing {
				path = vaultForListing(t)
			}
			h := unlockedHarness(t, path)
			creds := h.recordCredentials()

			code := h.run(t, append([]string{"--vault", path}, tt.args...)...)

			assertExit(t, h, code, 0)
			if tt.golden != "" {
				assertGolden(t, tt.golden, h.stdout.String())
			} else if got := h.stdout.String(); got != tt.stdout {
				t.Fatalf("stdout = %q, want %q", got, tt.stdout)
			}
			if h.stderr.Len() != 0 {
				t.Fatalf("stderr = %q, want empty", h.stderr.String())
			}
			assertPrompts(t, h)
			assertAgentCalls(t, h.agent, getCall(t, path))
			assertCredentials(t, creds.loads, kindKey)
			assertCredentials(t, creds.saves)
			assertHandedOutWiped(t, h.agent)
		})
	}
}

func TestUnlockedGetCopyWipesTheAgentKeyBeforeTheCountdown(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	h := newCopyHarness(t)
	h.agent.hold(agentIndex(t, path), vaultKeyOf(t, path))
	h.after.hook = func() { assertHandedOutWiped(t, h.agent) }

	code := h.run(t, "--vault", path, "get", "github", "--copy")

	assertExit(t, h.vaultHarness, code, 0)
	assertGolden(t, "get_masked.golden", h.stdout.String())
	if got, want := h.stderr.String(), copiedNotice("30s")+clearedLine; got != want {
		t.Fatalf("stderr = %q, want %q", got, want)
	}
	assertPrompts(t, h.vaultHarness)
	assertAgentCalls(t, h.agent, getCall(t, path))
	h.assertOps(t, "Set("+entryPassword+")", "Get", "Set()")
	if len(h.agent.handedOut) != 1 {
		t.Fatalf("Get handed out %d keys, want 1", len(h.agent.handedOut))
	}
}

func TestUnlockedMutationsAskOnlyTheirOwnQuestionsAndSaveWithTheKey(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		secrets []string
		stdin   string
		args    []string
		prompts []string
		stdout  string
		stderr  string
	}{
		{
			name:    "add",
			secrets: []string{entryPassword, entryPassword},
			args:    []string{"add", "gitlab"},
			prompts: []string{"Entry password: ", "Repeat entry password: "},
			stdout:  "Added \"gitlab\"\n",
		},
		{
			name:   "update",
			args:   []string{"update", "github", "--username", "bob"},
			stdout: "Updated \"github\"\n",
		},
		{
			name:    "update change-password",
			secrets: []string{"n3w-entry-pw", "n3w-entry-pw"},
			args:    []string{"update", "github", "--change-password"},
			prompts: []string{"Entry password: ", "Repeat entry password: "},
			stdout:  "Updated \"github\"\n",
		},
		{
			name:   "delete with y/N from stdin line 1",
			stdin:  "y\n",
			args:   []string{"delete", "github"},
			stdout: "Deleted \"github\"\n",
			stderr: "Delete entry \"github\"? [y/N] ",
		},
		{
			name:   "delete yes",
			args:   []string{"delete", "github", "--yes"},
			stdout: "Deleted \"github\"\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := vaultWithGithub(t)
			before := readFile(t, path)
			h := unlockedHarness(t, path, tt.secrets...).withStdin(tt.stdin)
			creds := h.recordCredentials()

			code := h.run(t, append([]string{"--vault", path}, tt.args...)...)

			assertExit(t, h, code, 0)
			if got := h.stdout.String(); got != tt.stdout {
				t.Fatalf("stdout = %q, want %q", got, tt.stdout)
			}
			if got := h.stderr.String(); got != tt.stderr {
				t.Fatalf("stderr = %q, want %q", got, tt.stderr)
			}
			assertPrompts(t, h, tt.prompts...)
			assertAgentCalls(t, h.agent, getCall(t, path))
			assertCredentials(t, creds.loads, kindKey)
			assertCredentials(t, creds.saves, kindKey)
			assertHandedOutWiped(t, h.agent)
			if bytes.Equal(readFile(t, path), before) {
				t.Fatal("the vault file did not change")
			}
		})
	}
}

func TestUnlockedDeleteAbortsOnAnythingButYes(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	before := readFile(t, path)
	h := unlockedHarness(t, path).withStdin("n\n")

	code := h.run(t, "--vault", path, "delete", "github")

	assertExit(t, h, code, 1)
	if got, want := h.stderr.String(), "Delete entry \"github\"? [y/N] save_pwd: deletion aborted\n"; got != want {
		t.Fatalf("stderr = %q, want %q", got, want)
	}
	assertPrompts(t, h)
	assertAgentCalls(t, h.agent, getCall(t, path))
	assertUnchanged(t, path, before)
}

func TestStaleAgentKeyIsForgottenAndTheCommandPrompts(t *testing.T) {
	t.Parallel()

	t.Run("get", func(t *testing.T) {
		path := vaultWithGithub(t)
		h := newVaultHarness(t, masterPassword)
		h.agent.hold(agentIndex(t, path), randomKey(t))

		code := h.run(t, "--vault", path, "get", "github")

		assertExit(t, h, code, 0)
		assertGolden(t, "get_masked.golden", h.stdout.String())
		if h.stderr.Len() != 0 {
			t.Fatalf("stderr = %q, want empty", h.stderr.String())
		}
		assertPrompts(t, h, "Master password: ")
		assertAgentCalls(t, h.agent, getCall(t, path), forgetCall(t, path))
		if len(h.agent.keys) != 0 {
			t.Fatal("the stale key is still held")
		}
		assertHandedOutWiped(t, h.agent)
		assertPromptedSecretsWiped(t, h)
	})
	t.Run("add", func(t *testing.T) {
		path := vaultWithGithub(t)
		h := newVaultHarness(t, masterPassword, entryPassword, entryPassword)
		h.agent.hold(agentIndex(t, path), randomKey(t))
		creds := h.recordCredentials()

		code := h.run(t, "--vault", path, "add", "gitlab")

		assertExit(t, h, code, 0)
		if got, want := h.stdout.String(), "Added \"gitlab\"\n"; got != want {
			t.Fatalf("stdout = %q, want %q", got, want)
		}
		assertPrompts(t, h, "Master password: ", "Entry password: ", "Repeat entry password: ")
		assertAgentCalls(t, h.agent, getCall(t, path), forgetCall(t, path))
		assertCredentials(t, creds.loads, kindKey, kindMaster)
		assertCredentials(t, creds.saves, kindMaster)
	})
	t.Run("wrong password after the stale key", func(t *testing.T) {
		path := vaultWithGithub(t)
		before := readFile(t, path)
		h := newVaultHarness(t, "wrong master pw")
		h.agent.hold(agentIndex(t, path), randomKey(t))

		code := h.run(t, "--vault", path, "delete", "github", "--yes")

		assertExit(t, h, code, 1)
		if got := h.stderr.String(); got != unlockLine {
			t.Fatalf("stderr = %q, want %q", got, unlockLine)
		}
		assertPrompts(t, h, "Master password: ")
		assertAgentCalls(t, h.agent, getCall(t, path), forgetCall(t, path))
		assertUnchanged(t, path, before)
	})
}

func TestAgentGetErrorFallsBackToThePromptSilently(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	h := newVaultHarness(t, masterPassword)
	h.agent.errs[opGet] = errors.New("no unlock agent is running")

	code := h.run(t, "--vault", path, "get", "github")

	assertExit(t, h, code, 0)
	assertGolden(t, "get_masked.golden", h.stdout.String())
	if h.stderr.Len() != 0 {
		t.Fatalf("stderr = %q, want empty", h.stderr.String())
	}
	assertPrompts(t, h, "Master password: ")
	assertAgentCalls(t, h.agent, getCall(t, path))
}

func TestAgentKeyForAMissingVaultReportsNoVaultWithoutPrompting(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "gone.db")
	h := newVaultHarness(t)
	h.agent.hold(agentIndex(t, path), randomKey(t))

	code := h.run(t, "--vault", path, "get", "github")

	assertFailure(t, h, code, `no vault at `+path+`; run "save_pwd init" first`)
	assertPrompts(t, h)
	assertAgentCalls(t, h.agent, getCall(t, path))
	assertHandedOutWiped(t, h.agent)
}

func TestPasswordStdinAndNoAgentNeverTouchTheAgent(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		secrets []string // prompted run with --no-agent, master first
		stdin   string   // --password-stdin run, master line first
		args    []string
		stdout  string
	}{
		{
			name: "get", secrets: []string{masterPassword}, stdin: masterPassword + "\n",
			args: []string{"get", "github", "--field", "username"}, stdout: "alice\n",
		},
		{
			name: "list", secrets: []string{masterPassword}, stdin: masterPassword + "\n",
			args: []string{"list", "--json"},
		},
		{
			name: "add", secrets: []string{masterPassword, entryPassword, entryPassword}, stdin: masterPassword + "\n" + entryPassword + "\n",
			args: []string{"add", "gitlab"}, stdout: "Added \"gitlab\"\n",
		},
		{
			name: "update", secrets: []string{masterPassword}, stdin: masterPassword + "\n",
			args: []string{"update", "github", "--username", "bob"}, stdout: "Updated \"github\"\n",
		},
		{
			name: "delete", secrets: []string{masterPassword}, stdin: masterPassword + "\n",
			args: []string{"delete", "github", "--yes"}, stdout: "Deleted \"github\"\n",
		},
		{
			name: "passwd", secrets: []string{masterPassword, newMasterPassword, newMasterPassword}, stdin: masterPassword + "\n" + newMasterPassword + "\n",
			args: []string{"passwd"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name+" password-stdin", func(t *testing.T) {
			path := vaultWithGithub(t)
			h := unlockedHarness(t, path).withStdin(tt.stdin)
			creds := h.recordCredentials()

			code := h.run(t, append([]string{"--password-stdin", "--vault", path}, tt.args...)...)

			assertExit(t, h, code, 0)
			assertUnlockedOutput(t, h, path, tt.args, tt.stdout)
			assertPrompts(t, h)
			assertAgentCalls(t, h.agent)
			assertCredentials(t, creds.loads, kindMaster)
		})
		t.Run(tt.name+" no-agent", func(t *testing.T) {
			path := vaultWithGithub(t)
			h := unlockedHarness(t, path, tt.secrets...)
			creds := h.recordCredentials()

			code := h.run(t, append([]string{"--no-agent", "--vault", path}, tt.args...)...)

			assertExit(t, h, code, 0)
			assertUnlockedOutput(t, h, path, tt.args, tt.stdout)
			if got := h.prompter.prompts; len(got) != len(tt.secrets) || got[0] != "Master password: " {
				t.Fatalf("prompts = %q, want the master password prompt first and %d prompts", got, len(tt.secrets))
			}
			assertAgentCalls(t, h.agent)
			assertCredentials(t, creds.loads, kindMaster)
		})
	}
}

// assertUnlockedOutput checks stdout against want, or, for list and passwd,
// against the line the command prints today.
func assertUnlockedOutput(t *testing.T, h vaultHarness, path string, args []string, want string) {
	t.Helper()
	switch args[0] {
	case "list":
		if got := h.stdout.String(); !strings.HasPrefix(got, `[{"name":"github"`) {
			t.Fatalf("stdout = %q, want the github summary", got)
		}
	case "passwd":
		if got := h.stdout.String(); got != passwdChanged(path) {
			t.Fatalf("stdout = %q, want %q", got, passwdChanged(path))
		}
	default:
		if got := h.stdout.String(); got != want {
			t.Fatalf("stdout = %q, want %q", got, want)
		}
	}
}

func TestInitNeverTouchesTheAgent(t *testing.T) {
	t.Parallel()

	t.Run("prompted", func(t *testing.T) {
		h := newVaultHarness(t, masterPassword, masterPassword)

		code := h.run(t, "--vault", filepath.Join(h.dir, "v.db"), "init")

		assertExit(t, h, code, 0)
		assertAgentCalls(t, h.agent)
	})
	t.Run("password-stdin", func(t *testing.T) {
		h := newVaultHarness(t).withStdin(masterPassword + "\n")

		code := h.run(t, "--password-stdin", "--vault", filepath.Join(h.dir, "v.db"), "init")

		assertExit(t, h, code, 0)
		assertAgentCalls(t, h.agent)
	})
}

func TestPasswdOnAnUnlockedVaultPromptsAndThenForgetsTheKey(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	oldKey := vaultKeyOf(t, path)
	h := unlockedHarness(t, path, masterPassword, newMasterPassword, newMasterPassword)
	creds := h.recordCredentials()

	code := h.run(t, "--vault", path, "passwd")

	assertExit(t, h, code, 0)
	if got := h.stdout.String(); got != passwdChanged(path) {
		t.Fatalf("stdout = %q, want %q", got, passwdChanged(path))
	}
	assertPrompts(t, h, "Master password: ", promptNewMaster, promptRepeatNewMaster)
	assertAgentCalls(t, h.agent, forgetCall(t, path))
	assertCredentials(t, creds.loads, kindMaster)
	if err := opensWithKey(t, path, oldKey); !errors.Is(err, app.ErrUnlock) {
		t.Fatalf("the old agent key opens the changed vault: err = %v, want ErrUnlock", err)
	}
	getGithubAs(t, path, newMasterPassword)
}

func TestPasswdWithPasswordStdinSendsNoForget(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	h := unlockedHarness(t, path).withStdin(masterPassword + "\n" + newMasterPassword + "\n")

	code := h.run(t, "--password-stdin", "--vault", path, "passwd")

	assertExit(t, h, code, 0)
	assertAgentCalls(t, h.agent)
}

func TestFailedPasswdSendsNoForget(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	h := unlockedHarness(t, path, "wrong master pw")

	code := h.run(t, "--vault", path, "passwd")

	assertExit(t, h, code, 1)
	assertAgentCalls(t, h.agent)
}

func TestAgentIndexIsTheAbsoluteResolvedVaultPath(t *testing.T) {
	path := newVault(t)
	dir, name := filepath.Split(path)

	abs := newVaultHarness(t, masterPassword)
	if code := abs.run(t, "--vault", path, "unlock"); code != 0 {
		t.Fatalf("unlock (absolute) exit = %d (stderr %q)", code, abs.stderr.String())
	}
	t.Chdir(dir)
	rel := newVaultHarness(t, masterPassword)
	if code := rel.run(t, "--vault", name, "unlock"); code != 0 {
		t.Fatalf("unlock (relative) exit = %d (stderr %q)", code, rel.stderr.String())
	}

	if len(abs.agent.calls) != 1 || len(rel.agent.calls) != 1 {
		t.Fatalf("calls: absolute %+v, relative %+v; want one Put each", abs.agent.calls, rel.agent.calls)
	}
	if a, r := abs.agent.calls[0].path, rel.agent.calls[0].path; a != r || !filepath.IsAbs(a) {
		t.Fatalf("index: absolute run %q, relative run %q; want the same absolute path", a, r)
	}
	if got, want := rel.stdout.String(), unlockedLine(name, "15m", "8h"); got != want {
		t.Fatalf("relative stdout = %q, want %q", got, want)
	}

	// A get through the relative path finds the key the absolute unlock put.
	get := newVaultHarness(t)
	get.agent = abs.agent
	get.deps.Agent = abs.agent
	abs.agent.calls = nil
	if code := get.run(t, "--vault", name, "list"); code != 0 {
		t.Fatalf("list exit = %d (stderr %q)", code, get.stderr.String())
	}
	assertPrompts(t, get)
}

func TestUnlockingOneVaultLeavesAnotherLocked(t *testing.T) {
	t.Parallel()

	first := vaultWithGithub(t)
	second := vaultWithGithub(t)
	h := newVaultHarness(t, masterPassword)
	if code := h.run(t, "--vault", first, "unlock"); code != 0 {
		t.Fatalf("unlock exit = %d (stderr %q)", code, h.stderr.String())
	}

	get := newVaultHarness(t, masterPassword)
	get.agent = h.agent
	get.deps.Agent = h.agent
	h.agent.calls = nil
	code := get.run(t, "--vault", second, "get", "github")

	assertExit(t, get, code, 0)
	assertPrompts(t, get, "Master password: ")
	if agentIndex(t, first) == agentIndex(t, second) {
		t.Fatal("two vaults share one agent index")
	}
	assertAgentCalls(t, h.agent, getCall(t, second))
}

func TestPromptedGetCopyWipesTheStaleKeyAndTheMasterBeforeTheCountdown(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	h := newCopyHarness(t, masterPassword)
	h.agent.hold(agentIndex(t, path), randomKey(t))
	h.after.hook = func() {
		assertHandedOutWiped(t, h.agent)
		assertPromptedSecretsWiped(t, h.vaultHarness)
	}

	code := h.run(t, "--vault", path, "get", "github", "--copy")

	assertExit(t, h.vaultHarness, code, 0)
	assertAgentCalls(t, h.agent, getCall(t, path), forgetCall(t, path))
	if len(h.after.durations) != 1 {
		t.Fatalf("After calls = %v, want 1", h.after.durations)
	}
}
