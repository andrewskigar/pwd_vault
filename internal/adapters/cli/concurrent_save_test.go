package cli_test

import (
	"context"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"save_pwd/internal/adapters/cli"
	"save_pwd/internal/adapters/encfile"
	"save_pwd/internal/app"
	"save_pwd/internal/domain"
)

const vaultChangedLine = "save_pwd: vault changed since it was unlocked; nothing was saved; run the command again\n"

// hookedPrompter runs hook once, just before the prompt named before, so a
// test can act while the user would still be typing.
type hookedPrompter struct {
	inner  cli.Prompter
	before string
	hook   func()
	done   bool
}

func (p *hookedPrompter) ReadSecret(prompt string) ([]byte, error) {
	if prompt == p.before && !p.done {
		p.done = true
		p.hook()
	}
	return p.inner.ReadSecret(prompt)
}

// commitAsOtherWriter is a second save_pwd process committing in between: its
// commitChange is a second save_pwd process committing in between: its own
// store loads the vault, applies change and saves. It returns the file bytes
// that commit wrote.
func commitChange(t *testing.T, path string, change func(t *testing.T, store app.VaultStore, v *domain.Vault)) []byte {
	t.Helper()
	ctx := context.Background()
	mp := app.NewMasterPassword([]byte(masterPassword))
	store := encfile.New(path, cheapParams)
	v, _, err := store.Load(ctx, app.MasterCredential(mp))
	if err != nil {
		t.Fatalf("other writer Load: %v", err)
	}
	change(t, store, &v)
	if err := store.Save(ctx, app.MasterCredential(mp), v); err != nil {
		t.Fatalf("other writer Save: %v", err)
	}
	return readFile(t, path)
}

// otherEntry is an entry named name, as another process would add it: its
// password sealed by that process's store, which has loaded the vault.
func otherEntry(t *testing.T, store app.VaultStore, name, username string) domain.Entry {
	t.Helper()
	n, err := domain.NewName(name)
	if err != nil {
		t.Fatalf("NewName: %v", err)
	}
	pw, err := domain.NewPassword([]byte("other-pw"))
	if err != nil {
		t.Fatalf("NewPassword: %v", err)
	}
	id := domain.NewEntryID()
	sealed, err := store.Seal(id, domain.FieldPassword, pw)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	stamp := time.Date(2026, 11, 20, 11, 0, 0, 0, time.UTC)
	e, err := domain.NewEntry(domain.EntryFields{ID: id, Name: n, Kind: domain.KindSite, Username: username, Password: sealed, CreatedAt: stamp, UpdatedAt: stamp})
	if err != nil {
		t.Fatalf("NewEntry: %v", err)
	}
	return e
}

func addsEntry(name string) func(t *testing.T, store app.VaultStore, v *domain.Vault) {
	return func(t *testing.T, store app.VaultStore, v *domain.Vault) {
		if err := v.Add(otherEntry(t, store, name, "theirs")); err != nil {
			t.Fatalf("Add: %v", err)
		}
	}
}

func changesGithub(t *testing.T, store app.VaultStore, v *domain.Vault) {
	if err := v.Replace(otherEntry(t, store, "github", "carol")); err != nil {
		t.Fatalf("Replace: %v", err)
	}
}

// commitAsOtherWriter is another process adding an unrelated "other" entry.
func commitAsOtherWriter(t *testing.T, path string) []byte {
	t.Helper()
	return commitChange(t, path, addsEntry("other"))
}

// loadEntries opens the vault at path as a later command would.
func loadEntries(t *testing.T, path string) domain.Vault {
	t.Helper()
	v, key, err := encfile.New(path, cheapParams).Load(context.Background(), app.MasterCredential(app.NewMasterPassword([]byte(masterPassword))))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	key.Wipe()
	return v
}

func hasEntry(t *testing.T, v domain.Vault, name string) bool {
	t.Helper()
	n, err := domain.NewName(name)
	if err != nil {
		t.Fatal(err)
	}
	_, err = v.Get(n)
	return err == nil
}

// mutationRaces are the mutating commands, each with the moment another
// process commits: while the user still types or confirms.
var mutationRaces = []struct {
	name    string
	secrets []string
	args    []string
	target  string // the entry the command changes
	race    func(h *vaultHarness, commit func())
}{
	{
		name:    "add",
		secrets: []string{masterPassword, entryPassword, entryPassword},
		args:    []string{"add", "gitlab"},
		target:  "gitlab",
		race: func(h *vaultHarness, commit func()) {
			h.deps.Prompter = &hookedPrompter{inner: h.prompter, before: "Entry password: ", hook: commit}
		},
	},
	{
		name:    "add --generate",
		secrets: []string{masterPassword},
		args:    []string{"add", "gitlab", "--generate"},
		target:  "gitlab",
		race: func(h *vaultHarness, commit func()) {
			h.deps.Random = &hookedReader{r: rand.Reader, hook: commit}
		},
	},
	{
		name:    "update --change-password",
		secrets: []string{masterPassword, "new-entry-pw", "new-entry-pw"},
		args:    []string{"update", "github", "--change-password"},
		target:  "github",
		race: func(h *vaultHarness, commit func()) {
			h.deps.Prompter = &hookedPrompter{inner: h.prompter, before: "Entry password: ", hook: commit}
		},
	},
	{
		name:    "delete answered y",
		secrets: []string{masterPassword},
		args:    []string{"delete", "github"},
		target:  "github",
		race: func(h *vaultHarness, commit func()) {
			h.deps.Streams.In = &hookedReader{r: strings.NewReader("y\n"), hook: commit}
		},
	},
}

func TestMutationKeepsAnUnrelatedCommitMadeSinceUnlock(t *testing.T) {
	t.Parallel()

	for _, tt := range mutationRaces {
		t.Run(tt.name, func(t *testing.T) {
			path := vaultWithGithub(t)
			h := newVaultHarness(t, tt.secrets...)
			ran := false
			tt.race(&h, func() { commitAsOtherWriter(t, path); ran = true })

			code := h.run(t, append([]string{"--vault", path}, tt.args...)...)

			if code != 0 {
				t.Fatalf("exit = %d, want 0 (stderr %q)", code, h.stderr.String())
			}
			if !ran {
				t.Fatal("the other writer never ran")
			}
			v := loadEntries(t, path)
			if !hasEntry(t, v, "other") {
				t.Fatal("the other writer's entry was overwritten")
			}
			wantTarget := tt.args[0] != "delete"
			if hasEntry(t, v, tt.target) != wantTarget {
				t.Fatalf("%s present = %v, want %v", tt.target, !wantTarget, wantTarget)
			}
			assertPromptedSecretsWiped(t, h)
		})
	}
}

func TestMutationOfAnEntryChangedSinceUnlockSavesNothing(t *testing.T) {
	t.Parallel()

	for _, tt := range mutationRaces {
		t.Run(tt.name, func(t *testing.T) {
			path := vaultWithGithub(t)
			h := newVaultHarness(t, tt.secrets...)
			change := changesGithub
			if tt.target != "github" {
				change = addsEntry(tt.target)
			}
			var committed []byte
			tt.race(&h, func() { committed = commitChange(t, path, change) })

			code := h.run(t, append([]string{"--vault", path}, tt.args...)...)

			if code != 1 {
				t.Fatalf("exit = %d, want 1 (stderr %q)", code, h.stderr.String())
			}
			if committed == nil {
				t.Fatal("the other writer never ran")
			}
			stderr := strings.TrimPrefix(h.stderr.String(), confirmQuestion)
			if stderr != vaultChangedLine {
				t.Fatalf("stderr = %q, want exactly %q", h.stderr.String(), vaultChangedLine)
			}
			if h.stdout.Len() != 0 {
				t.Fatalf("stdout = %q, want no success text", h.stdout.String())
			}
			assertUnchanged(t, path, committed)
			assertPromptedSecretsWiped(t, h)
		})
	}
}

func TestUnlockedMutationReplaysWithTheAgentKeyAndNoPrompt(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	h := unlockedHarness(t, path, entryPassword, entryPassword)
	creds := h.recordCredentials()
	h.deps.Prompter = &hookedPrompter{inner: h.prompter, before: "Entry password: ", hook: func() { commitAsOtherWriter(t, path) }}

	code := h.run(t, "--vault", path, "add", "gitlab")

	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr %q)", code, h.stderr.String())
	}
	// Open, failed save, reload, save: all with the vault key, no master
	// password prompt.
	assertCredentials(t, creds.loads, kindKey, kindKey)
	assertCredentials(t, creds.saves, kindKey, kindKey)
	v := loadEntries(t, path)
	if !hasEntry(t, v, "other") || !hasEntry(t, v, "gitlab") {
		t.Fatal("want both the other writer's entry and gitlab")
	}
	assertPromptedSecretsWiped(t, h)
}
