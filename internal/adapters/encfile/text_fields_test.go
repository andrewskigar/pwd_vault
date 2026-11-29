package encfile_test

import (
	"path/filepath"
	"testing"
	"time"

	"save_pwd/internal/app"
	"save_pwd/internal/domain"
)

// storedText is one entry's text fields as the domain holds them.
type storedText struct {
	name, password, username, url, notes string
}

// TestLoadKeepsReplacementCharactersAndNULBytes guards the load path of
// vaults that exist today: U+FFFD left by the old invalid-UTF-8 replacement,
// and NUL bytes, which JSON stores losslessly, must still open unchanged.
func TestLoadKeepsReplacementCharactersAndNULBytes(t *testing.T) {
	t.Parallel()

	want := []storedText{
		{name: "damaged", password: "pw��end", username: "al�ice", url: "http://x/�", notes: "notes�("},
		{name: "nul", password: "ab\x00cd", username: "u\x00u", url: "http://x/\x00", notes: "n\x00n"},
	}
	v := domain.NewVault()
	stamp := time.Date(2026, 11, 19, 8, 0, 0, 0, time.UTC)
	for _, s := range want {
		name, err := domain.NewName(s.name)
		if err != nil {
			t.Fatalf("NewName: %v", err)
		}
		pw, err := domain.NewPassword(s.password)
		if err != nil {
			t.Fatalf("NewPassword(%q): %v", s.password, err)
		}
		e, err := domain.NewEntry(domain.EntryFields{
			Name: name, Kind: domain.KindSite, Password: pw,
			Username: s.username, URL: s.url, Notes: s.notes,
			CreatedAt: stamp, UpdatedAt: stamp,
		})
		if err != nil {
			t.Fatalf("NewEntry(%s): %v", s.name, err)
		}
		if err := v.Add(e); err != nil {
			t.Fatalf("Add: %v", err)
		}
	}
	path := filepath.Join(t.TempDir(), "v.db")
	if err := newStore(path).Create(t.Context(), master("first password"), v); err != nil {
		t.Fatalf("Create: %v", err)
	}

	loaded, _, err := newStore(path).Load(t.Context(), app.MasterCredential(master("first password")))

	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	var got []storedText
	for _, e := range loaded.Entries() {
		got = append(got, storedText{
			name: e.Name().String(), password: e.Password().Reveal(),
			username: e.Username(), url: e.URL(), notes: e.Notes(),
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
