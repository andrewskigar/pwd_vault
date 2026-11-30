package app_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"save_pwd/internal/app"
	"save_pwd/internal/domain"
)

// memStore is an in-memory app.VaultStore. Every successful Load and Rekey
// hands out a new key buffer, filled with a byte that differs per buffer and
// kept in keys, so tests can tell which key a session holds and check that it
// was wiped. saves and savedWith count and describe every write, Save or
// Rekey, in order: the credential a Save used (see describe), or the password
// a Rekey was given. loadedWith describes each Load's credential and
// rekeyedWith holds each Rekey's password, so saveCalls tells Saves apart.
// Load fails with loadErr, and Save and Rekey with saveErr, when set. Load
// hands out the stored vault itself, so its entry map is shared with the
// caller.
type memStore struct {
	vault       domain.Vault
	keys        [][]byte
	loads       int
	loadedWith  []string
	saves       int
	savedWith   []string
	rekeyedWith []string
	loadErr     error
	saveErr     error
}

// keyCredential is how describe shows any app.KeyCredential.
const keyCredential = "vault key"

// describe is a credential as memStore records it: the master password's
// text, keyCredential, or "no credential" for the zero Credential.
func describe(c app.Credential) string {
	if mp, ok := c.Master(); ok {
		return string(mp.Bytes())
	}
	if _, ok := c.Key(); ok {
		return keyCredential
	}
	return "no credential"
}

func (s *memStore) Create(context.Context, app.MasterPassword) error {
	s.vault = domain.NewVault()
	return nil
}

func (s *memStore) Seal(id domain.EntryID, field domain.SecretField, plain domain.Secret) (domain.Sealed, error) {
	return fakeSeal(id, field, plain)
}

func (s *memStore) Open(id domain.EntryID, field domain.SecretField, sealed domain.Sealed) (domain.Secret, error) {
	return fakeOpen(id, field, sealed)
}

func (s *memStore) Load(_ context.Context, c app.Credential) (domain.Vault, app.VaultKey, error) {
	s.loads++
	s.loadedWith = append(s.loadedWith, describe(c))
	if s.loadErr != nil {
		return domain.Vault{}, app.VaultKey{}, s.loadErr
	}
	k, err := s.handOutKey()
	if err != nil {
		return domain.Vault{}, app.VaultKey{}, err
	}
	return s.vault, k, nil
}

func (s *memStore) Save(_ context.Context, c app.Credential, v domain.Vault) error {
	s.saves++
	s.savedWith = append(s.savedWith, describe(c))
	if s.saveErr != nil {
		return s.saveErr
	}
	s.vault = v
	return nil
}

func (s *memStore) Rekey(_ context.Context, next app.MasterPassword, v domain.Vault) (domain.Vault, app.VaultKey, error) {
	s.saves++
	s.savedWith = append(s.savedWith, string(next.Bytes()))
	s.rekeyedWith = append(s.rekeyedWith, string(next.Bytes()))
	if s.saveErr != nil {
		return domain.Vault{}, app.VaultKey{}, s.saveErr
	}
	s.vault = v
	k, err := s.handOutKey()
	return v, k, err
}

// saveCalls is the number of Save calls, Rekeys left out.
func (s *memStore) saveCalls() int { return s.saves - len(s.rekeyedWith) }

func (s *memStore) handOutKey() (app.VaultKey, error) {
	b := bytes.Repeat([]byte{byte(len(s.keys) + 1)}, app.VaultKeySize)
	s.keys = append(s.keys, b)
	return app.NewVaultKey(b)
}

// lastKey is the buffer the latest successful Load or Rekey handed out.
func (s *memStore) lastKey() []byte { return s.keys[len(s.keys)-1] }

// reset forgets every call and key recorded so far, keeping the vault and the
// injected errors.
func (s *memStore) reset() {
	*s = memStore{vault: s.vault, loadErr: s.loadErr, saveErr: s.saveErr}
}

func mustName(t *testing.T, s string) domain.Name {
	t.Helper()
	n, err := domain.NewName(s)
	if err != nil {
		t.Fatalf("NewName(%q): %v", s, err)
	}
	return n
}

// open loads svc's vault into a new session with currentMaster, the way each
// command does; the session is wiped when the test ends.
func open(t *testing.T, svc *app.Service) *app.Session {
	t.Helper()
	sess, err := svc.Open(t.Context(), app.MasterCredential(app.NewMasterPassword([]byte(currentMaster))))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(sess.Wipe)
	return sess
}

func draft(t *testing.T, name string) app.EntryDraft {
	t.Helper()
	return app.EntryDraft{Name: mustName(t, name), Kind: domain.KindSite, Password: secretOf(t, domain.FieldPassword, "entry pw")}
}

func TestAddStampsUTCSecondPrecisionTimestamps(t *testing.T) {
	t.Parallel()

	store := &memStore{vault: domain.NewVault()}
	plusTwo := time.FixedZone("UTC+2", 2*60*60)
	clock := func() time.Time { return time.Date(2026, 11, 20, 12, 0, 5, 987654321, plusTwo) }
	svc := app.NewService(store, clock)

	e, err := open(t, svc).Add(t.Context(), draft(t, "github"))
	if err != nil {
		t.Fatalf("Add: %v", err)
	}

	want := time.Date(2026, 11, 20, 10, 0, 5, 0, time.UTC)
	for label, got := range map[string]time.Time{"CreatedAt": e.CreatedAt(), "UpdatedAt": e.UpdatedAt()} {
		if !got.Equal(want) || got.Location() != time.UTC {
			t.Errorf("%s = %v, want %v", label, got, want)
		}
	}
	if store.saves != 1 {
		t.Fatalf("saves = %d, want 1", store.saves)
	}
}

func TestDuplicateAddAndGetNeverSave(t *testing.T) {
	t.Parallel()

	store := &memStore{vault: domain.NewVault()}
	svc := app.NewService(store, func() time.Time { return time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC) })
	if _, err := open(t, svc).Add(t.Context(), draft(t, "github")); err != nil {
		t.Fatalf("Add: %v", err)
	}

	_, dupErr := open(t, svc).Add(t.Context(), draft(t, "GitHub"))
	got, getErr := open(t, svc).Find(mustName(t, "GITHUB"))
	_, missingErr := open(t, svc).Find(mustName(t, "nope"))

	if !errors.Is(dupErr, domain.ErrDuplicate) {
		t.Errorf("duplicate Add error = %v, want domain.ErrDuplicate", dupErr)
	}
	if getErr != nil || got.Name().String() != "github" {
		t.Errorf("Get = %q, %v, want the stored github entry", got.Name(), getErr)
	}
	if !errors.Is(missingErr, domain.ErrNotFound) {
		t.Errorf("missing Get error = %v, want domain.ErrNotFound", missingErr)
	}
	if store.saves != 1 {
		t.Fatalf("saves = %d, want only the first Add to save", store.saves)
	}
}

func withKind(d app.EntryDraft, k domain.Kind) app.EntryDraft {
	d.Kind = k
	return d
}

// seededForUpdate returns a service whose vault holds one fully populated
// "GitHub" entry created at 10:00 UTC, the clock it reads (so tests can move
// it on), and the store with its load and save records reset.
func seededForUpdate(t *testing.T) (*app.Service, *time.Time, *memStore) {
	t.Helper()
	store := &memStore{vault: domain.NewVault()}
	now := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	svc := app.NewService(store, func() time.Time { return now })
	d := draft(t, "GitHub")
	d.Username = "alice"
	d.URL = "https://github.com"
	d.Notes = secretOf(t, domain.FieldNotes, "2FA on")
	expires, err := domain.ParseDate("2027-01-31")
	if err != nil {
		t.Fatalf("ParseDate: %v", err)
	}
	d.ExpiresOn = expires
	if _, err := open(t, svc).Add(t.Context(), d); err != nil {
		t.Fatalf("Add: %v", err)
	}
	store.reset()
	return svc, &now, store
}

func TestUpdateChangesOnlyGivenFieldsKeepsCreatedAndBumpsUpdated(t *testing.T) {
	t.Parallel()

	svc, now, store := seededForUpdate(t)
	*now = time.Date(2026, 11, 21, 9, 30, 15, 500000000, time.FixedZone("UTC+2", 2*60*60))
	bob, empty := "bob", domain.Secret{}
	noExpiry := domain.Date{}

	e, err := open(t, svc).Update(t.Context(), mustName(t, "github"),
		app.EntryChanges{Username: &bob, Notes: &empty, ExpiresOn: &noExpiry})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}

	stored, err := open(t, svc).Find(mustName(t, "github"))
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	for label, got := range map[string]domain.Entry{"returned": e, "stored": stored} {
		checks := []struct{ field, got, want string }{
			{"name", got.Name().String(), "GitHub"},
			{"kind", string(got.Kind()), "site"},
			{"username", got.Username(), "bob"},
			{"password", plainOf(t, got, domain.FieldPassword), "entry pw"},
			{"url", got.URL(), "https://github.com"},
			{"notes", plainOf(t, got, domain.FieldNotes), ""},
			{"expires", got.ExpiresOn().String(), ""},
			{"created", got.CreatedAt().Format(time.RFC3339), "2026-11-20T10:00:00Z"},
			{"updated", got.UpdatedAt().Format(time.RFC3339), "2026-11-21T07:30:15Z"},
		}
		for _, c := range checks {
			if c.got != c.want {
				t.Errorf("%s %s = %q, want %q", label, c.field, c.got, c.want)
			}
		}
	}
	if store.saves != 1 {
		t.Fatalf("saves = %d, want exactly 1", store.saves)
	}
}

func TestUpdateReplacesPassword(t *testing.T) {
	t.Parallel()

	svc, _, store := seededForUpdate(t)
	pw := secretOf(t, domain.FieldPassword, "brand new pw")

	e, err := open(t, svc).Update(t.Context(), mustName(t, "GITHUB"),
		app.EntryChanges{Password: &pw})

	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if got := plainOf(t, e, domain.FieldPassword); got != "brand new pw" {
		t.Fatalf("password = %q, want the new one", got)
	}
	if e.Username() != "alice" || e.Name().String() != "GitHub" {
		t.Fatalf("entry = %q/%q, want the other fields unchanged", e.Name(), e.Username())
	}
	if store.saves != 1 {
		t.Fatalf("saves = %d, want exactly 1", store.saves)
	}
}

func TestFailedUpdatesNeverSave(t *testing.T) {
	t.Parallel()

	bob := "bob"
	longURL := "https://example.com/" + strings.Repeat("a", 2048)
	tests := []struct {
		name    string
		entry   string
		changes app.EntryChanges
		want    error
	}{
		{name: "no changes", entry: "github", changes: app.EntryChanges{}, want: app.ErrNoChanges},
		{name: "entry not found", entry: "nope", changes: app.EntryChanges{Username: &bob}, want: domain.ErrNotFound},
		{name: "URL over 2048 bytes", entry: "github", changes: app.EntryChanges{URL: &longURL}, want: domain.ErrInvalid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, _, store := seededForUpdate(t)

			_, err := open(t, svc).Update(t.Context(), mustName(t, tt.entry), tt.changes)

			if !errors.Is(err, tt.want) {
				t.Fatalf("error = %v, want %v", err, tt.want)
			}
			if store.saves != 0 {
				t.Fatalf("saves = %d, want 0", store.saves)
			}
			stored, err := open(t, svc).Find(mustName(t, "github"))
			if err != nil {
				t.Fatalf("Get: %v", err)
			}
			if stored.URL() != "https://github.com" || stored.Username() != "alice" {
				t.Fatalf("stored entry changed: url %q, username %q", stored.URL(), stored.Username())
			}
		})
	}
}

func TestEntryChangesIsEmpty(t *testing.T) {
	t.Parallel()

	empty := ""
	if !(app.EntryChanges{}).IsEmpty() {
		t.Error("zero EntryChanges is not empty")
	}
	// A pointer to "" is a request to clear the field, so it is a change.
	if (app.EntryChanges{URL: &empty}).IsEmpty() {
		t.Error("EntryChanges clearing the URL reports empty")
	}
}

func TestDeleteRemovesEntryAndSavesOnce(t *testing.T) {
	t.Parallel()

	svc, _, store := seededForUpdate(t)

	if err := open(t, svc).Delete(t.Context(), mustName(t, "GITHUB")); err != nil {
		t.Fatalf("Delete: %v", err)
	}

	if _, err := open(t, svc).Find(mustName(t, "github")); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Get after Delete error = %v, want domain.ErrNotFound", err)
	}
	if store.saves != 1 {
		t.Fatalf("saves = %d, want exactly 1", store.saves)
	}
}

func TestDeleteMissingEntryNeverSaves(t *testing.T) {
	t.Parallel()

	svc, _, store := seededForUpdate(t)

	err := open(t, svc).Delete(t.Context(), mustName(t, "nope"))

	if !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("error = %v, want domain.ErrNotFound", err)
	}
	if store.saves != 0 {
		t.Fatalf("saves = %d, want 0", store.saves)
	}
	if _, err := open(t, svc).Find(mustName(t, "github")); err != nil {
		t.Fatalf("Get github after failed Delete: %v", err)
	}
}
