package encfile

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"save_pwd/internal/app"
)

// TestLoadOpensAPayloadSealedFromInvalidUTF8 rebuilds, from inside the
// package, a vault exactly as releases before the UTF-8 rule wrote it: the
// raw invalid bytes went into the DTO and json.Marshal stored them as U+FFFD.
// Such a vault must open, with U+FFFD in place of the bad bytes.
func TestLoadOpensAPayloadSealedFromInvalidUTF8(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v.db")
	store := New(path, Params{Time: 1, MemoryKiB: 64, Threads: 1})
	mp := app.NewMasterPassword([]byte("first password"))
	stamp := time.Date(2026, 11, 19, 8, 0, 0, 0, time.UTC)
	data, err := store.seal(mp, payload{Entries: []entryDTO{{
		Name: "bank", Kind: "site",
		Password: "pw\xff\xfeend", Username: "al\xffice", URL: "http://x/\xc3", Notes: "notes\xc3(",
		CreatedAt: stamp, UpdatedAt: stamp,
	}}})
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	v, _, err := store.Load(t.Context(), app.MasterCredential(mp))

	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	entries := v.Entries()
	if len(entries) != 1 {
		t.Fatalf("loaded %d entries, want 1", len(entries))
	}
	e := entries[0]
	got := [4]string{e.Password().Reveal(), e.Username(), e.URL(), e.Notes()}
	want := [4]string{"pw��end", "al�ice", "http://x/�", "notes�("}
	if got != want {
		t.Fatalf("password, username, URL, notes = %q, want %q", got, want)
	}
}
