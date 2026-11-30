package encfile_test

import (
	"path/filepath"
	"testing"
	"time"

	"save_pwd/internal/app"
	"save_pwd/internal/domain"
)

// storedText is one entry's text fields: name, username and URL as the
// payload stores them, password and notes as they open.
type storedText struct {
	name, password, username, url, notes string
}

// TestValidTextSurvivesExactlyIncludingReplacementCharactersAndNUL saves
// valid UTF-8 that JSON and the secret seal could plausibly mangle (U+FFFD,
// NUL) and checks every field comes back byte for byte.
func TestValidTextSurvivesExactlyIncludingReplacementCharactersAndNUL(t *testing.T) {
	t.Parallel()

	want := []storedText{
		{name: "nul", password: "ab\x00cd", username: "u\x00u", url: "http://x/\x00", notes: "n\x00n"},
		{name: "replacement", password: "pw��end", username: "al�ice", url: "http://x/�", notes: "notes�("},
	}
	path := filepath.Join(t.TempDir(), "v.db")
	mp := master("first password")
	store := newStore(path)
	if err := store.Create(t.Context(), mp); err != nil {
		t.Fatalf("Create: %v", err)
	}
	v, _, err := store.Load(t.Context(), app.MasterCredential(mp))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	stamp := time.Date(2026, 11, 19, 8, 0, 0, 0, time.UTC)
	for _, s := range want {
		id := domain.NewEntryID()
		pw, err := domain.NewPassword([]byte(s.password))
		if err != nil {
			t.Fatal(err)
		}
		notes, err := domain.NewNotes([]byte(s.notes))
		if err != nil {
			t.Fatal(err)
		}
		sealedPW, err := store.Seal(id, domain.FieldPassword, pw)
		if err != nil {
			t.Fatal(err)
		}
		sealedNotes, err := store.Seal(id, domain.FieldNotes, notes)
		if err != nil {
			t.Fatal(err)
		}
		e, err := domain.NewEntry(domain.EntryFields{
			ID: id, Name: mustName(t, s.name), Kind: domain.KindSite, Password: sealedPW, Notes: sealedNotes,
			Username: s.username, URL: s.url, CreatedAt: stamp, UpdatedAt: stamp,
		})
		if err != nil {
			t.Fatalf("NewEntry(%s): %v", s.name, err)
		}
		if err := v.Add(e); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Save(t.Context(), app.MasterCredential(mp), v); err != nil {
		t.Fatalf("Save: %v", err)
	}

	fresh := newStore(path)
	loaded, _, err := fresh.Load(t.Context(), app.MasterCredential(mp))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	var got []storedText
	for _, e := range loaded.Entries() {
		got = append(got, storedText{
			name: e.Name().String(), password: openText(t, fresh, e, domain.FieldPassword),
			username: e.Username(), url: e.URL(), notes: openText(t, fresh, e, domain.FieldNotes),
		})
	}
	if len(got) != len(want) {
		t.Fatalf("loaded %d entries, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("entry %d = %q, want %q", i, got[i], want[i])
		}
	}
}

func mustName(t *testing.T, s string) domain.Name {
	t.Helper()
	n, err := domain.NewName(s)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// openText opens e's field through store as text.
func openText(t *testing.T, store app.VaultStore, e domain.Entry, field domain.SecretField) string {
	t.Helper()
	s, err := store.Open(e.ID(), field, e.Sealed(field))
	if err != nil {
		t.Fatalf("Open %s of %s: %v", field, e.Name(), err)
	}
	defer s.Wipe()
	return string(s.Bytes())
}
