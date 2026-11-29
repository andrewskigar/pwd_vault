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
// own store loads the vault, adds an "other" entry and saves. It returns the
// file bytes that commit wrote.
func commitAsOtherWriter(t *testing.T, path string) []byte {
	t.Helper()
	ctx := context.Background()
	mp := app.NewMasterPassword([]byte(masterPassword))
	store := encfile.New(path, cheapParams)
	v, _, err := store.Load(ctx, app.MasterCredential(mp))
	if err != nil {
		t.Fatalf("other writer Load: %v", err)
	}
	name, err := domain.NewName("other")
	if err != nil {
		t.Fatalf("NewName: %v", err)
	}
	pw, err := domain.NewPassword("other-pw")
	if err != nil {
		t.Fatalf("NewPassword: %v", err)
	}
	stamp := time.Date(2026, 11, 20, 11, 0, 0, 0, time.UTC)
	e, err := domain.NewEntry(domain.EntryFields{Name: name, Kind: domain.KindSite, Password: pw, CreatedAt: stamp, UpdatedAt: stamp})
	if err != nil {
		t.Fatalf("NewEntry: %v", err)
	}
	if err := v.Add(e); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if err := store.Save(ctx, app.MasterCredential(mp), v); err != nil {
		t.Fatalf("other writer Save: %v", err)
	}
	return readFile(t, path)
}

func TestMutationOfAVaultChangedSinceUnlockSavesNothing(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		secrets []string
		args    []string
		// race installs the other writer's commit between unlock and save.
		race func(h *vaultHarness, commit func())
	}{
		{
			name:    "add",
			secrets: []string{masterPassword, entryPassword, entryPassword},
			args:    []string{"add", "gitlab"},
			race: func(h *vaultHarness, commit func()) {
				h.deps.Prompter = &hookedPrompter{inner: h.prompter, before: "Entry password: ", hook: commit}
			},
		},
		{
			name:    "add --generate",
			secrets: []string{masterPassword},
			args:    []string{"add", "gitlab", "--generate"},
			race: func(h *vaultHarness, commit func()) {
				h.deps.Random = &hookedReader{r: rand.Reader, hook: commit}
			},
		},
		{
			name:    "update --change-password",
			secrets: []string{masterPassword, "new-entry-pw", "new-entry-pw"},
			args:    []string{"update", "github", "--change-password"},
			race: func(h *vaultHarness, commit func()) {
				h.deps.Prompter = &hookedPrompter{inner: h.prompter, before: "Entry password: ", hook: commit}
			},
		},
		{
			name:    "delete answered y",
			secrets: []string{masterPassword},
			args:    []string{"delete", "github"},
			race: func(h *vaultHarness, commit func()) {
				h.deps.Streams.In = &hookedReader{r: strings.NewReader("y\n"), hook: commit}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := vaultWithGithub(t)
			h := newVaultHarness(t, tt.secrets...)
			var committed []byte
			tt.race(&h, func() { committed = commitAsOtherWriter(t, path) })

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
