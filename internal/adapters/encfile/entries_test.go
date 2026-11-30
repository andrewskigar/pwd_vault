package encfile

import (
	"testing"
	"time"

	"save_pwd/internal/app"
	"save_pwd/internal/domain"
)

// entrySpec is an entry to store with real sealed secrets.
type entrySpec struct{ name, password, notes string }

// createWithEntries creates a vault at path under mp holding specs, through
// the real path: Create, Load, Seal for each secret, then one Save with mp.
// It returns the store, loaded and ready to save again.
func createWithEntries(t *testing.T, path string, p Params, mp app.MasterPassword, specs ...entrySpec) *Store {
	t.Helper()
	if err := New(path, p).Create(t.Context(), mp); err != nil {
		t.Fatalf("Create: %v", err)
	}
	store := New(path, p)
	v, _, err := store.Load(t.Context(), app.MasterCredential(mp))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	for _, s := range specs {
		if err := v.Add(sealedEntry(t, store, s)); err != nil {
			t.Fatalf("Add %s: %v", s.name, err)
		}
	}
	if err := store.Save(t.Context(), app.MasterCredential(mp), v); err != nil {
		t.Fatalf("Save: %v", err)
	}
	return store
}

// sealedEntry builds the entry s describes with secrets sealed by store,
// which must hold a loaded key.
func sealedEntry(t *testing.T, store *Store, s entrySpec) domain.Entry {
	t.Helper()
	name, err := domain.NewName(s.name)
	if err != nil {
		t.Fatal(err)
	}
	id := domain.NewEntryID()
	pw, err := domain.NewPassword([]byte(s.password))
	if err != nil {
		t.Fatal(err)
	}
	sealedPW, err := store.Seal(id, domain.FieldPassword, pw)
	if err != nil {
		t.Fatalf("Seal password: %v", err)
	}
	var sealedNotes domain.Sealed
	if s.notes != "" {
		notes, err := domain.NewNotes([]byte(s.notes))
		if err != nil {
			t.Fatal(err)
		}
		if sealedNotes, err = store.Seal(id, domain.FieldNotes, notes); err != nil {
			t.Fatalf("Seal notes: %v", err)
		}
	}
	stamp := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	e, err := domain.NewEntry(domain.EntryFields{
		ID: id, Name: name, Kind: domain.KindSite, Password: sealedPW, Notes: sealedNotes,
		CreatedAt: stamp, UpdatedAt: stamp,
	})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// openedText opens e's field with store and returns it as text.
func openedText(t *testing.T, store *Store, e domain.Entry, field domain.SecretField) string {
	t.Helper()
	s, err := store.Open(e.ID(), field, e.Sealed(field))
	if err != nil {
		t.Fatalf("Open %s: %v", field, err)
	}
	defer s.Wipe()
	return string(s.Bytes())
}
