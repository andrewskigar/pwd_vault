package cli_test

import (
	"strings"
	"testing"

	"save_pwd/internal/adapters/encfile"
	"save_pwd/internal/app"
	"save_pwd/internal/domain"
)

// openRecorder is the real store, recording which secrets each command opens
// and seals.
type openRecorder struct {
	app.VaultStore
	opens, seals []domain.SecretField
}

func (s *openRecorder) Open(id domain.EntryID, field domain.SecretField, sealed domain.Sealed) (domain.Secret, error) {
	s.opens = append(s.opens, field)
	return s.VaultStore.Open(id, field, sealed)
}

func (s *openRecorder) Seal(id domain.EntryID, field domain.SecretField, plain domain.Secret) (domain.Sealed, error) {
	s.seals = append(s.seals, field)
	return s.VaultStore.Seal(id, field, plain)
}

func fields(fs []domain.SecretField) string {
	s := make([]string, len(fs))
	for i, f := range fs {
		s[i] = f.String()
	}
	return strings.Join(s, ",")
}

// TestCommandsOpenOnlyTheSecretsTheyPrint is ADR-0006 decision 2: a command
// decrypts exactly what it outputs, so a masked get never puts the password
// in memory and list puts no secret there at all.
func TestCommandsOpenOnlyTheSecretsTheyPrint(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		args         []string
		opens, seals string
	}{
		{name: "list", args: []string{"list"}},
		{name: "list --json", args: []string{"list", "--json"}},
		// audit compares passwords in memory; it never needs the notes.
		{name: "audit", args: []string{"audit"}, opens: "password"},
		{name: "get (masked)", args: []string{"get", "github"}, opens: "notes"},
		{name: "get --show", args: []string{"get", "github", "--show"}, opens: "password,notes"},
		{name: "get --json", args: []string{"get", "github", "--json"}, opens: "notes"},
		{name: "get --json --show", args: []string{"get", "github", "--json", "--show"}, opens: "password,notes"},
		{name: "get --field username", args: []string{"get", "github", "--field", "username"}},
		{name: "get --field password", args: []string{"get", "github", "--field", "password"}, opens: "password"},
		{name: "get --field notes", args: []string{"get", "github", "--field", "notes"}, opens: "notes"},
		{name: "update --username", args: []string{"update", "github", "--username", "bob"}},
		{name: "rename", args: []string{"rename", "github", "gh"}},
		{name: "delete", args: []string{"delete", "github", "--yes"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := vaultWithGithub(t)
			h := newVaultHarness(t, masterPassword)
			rec := &openRecorder{}
			h.deps.NewStore = func(p string) app.VaultStore {
				rec.VaultStore = encfile.New(p, cheapParams)
				return rec
			}

			code := h.run(t, append([]string{"--vault", path}, tt.args...)...)

			if code != 0 {
				t.Fatalf("exit = %d (stderr %q)", code, h.stderr.String())
			}
			if got := fields(rec.opens); got != tt.opens {
				t.Errorf("opened %q, want %q", got, tt.opens)
			}
			if got := fields(rec.seals); got != tt.seals {
				t.Errorf("sealed %q, want %q", got, tt.seals)
			}
		})
	}

	for _, tt := range []struct {
		name  string
		args  []string
		opens string
	}{
		// The password for the clipboard, the notes for the masked block.
		{name: "get --copy", args: []string{"--copy"}, opens: "password,notes"},
		// A field copy shows no block, so it opens only what it copies.
		{name: "get --copy --field username", args: []string{"--copy", "--field", "username"}},
		{name: "get --copy --field notes", args: []string{"--copy", "--field", "notes"}, opens: "notes"},
		{name: "get --copy --field password", args: []string{"--copy", "--field", "password"}, opens: "password"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := vaultWithGithub(t)
			h := newCopyHarness(t, masterPassword)
			rec := &openRecorder{}
			h.deps.NewStore = func(p string) app.VaultStore {
				rec.VaultStore = encfile.New(p, cheapParams)
				return rec
			}
			if code := h.run(t, append([]string{"--vault", path, "get", "github"}, tt.args...)...); code != 0 {
				t.Fatalf("exit = %d (stderr %q)", code, h.stderr.String())
			}
			if got := fields(rec.opens); got != tt.opens {
				t.Fatalf("opened %q, want %q", got, tt.opens)
			}
		})
	}
}
