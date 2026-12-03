package encfile

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"save_pwd/internal/app"
	"save_pwd/internal/domain"
)

// A master-password Save re-wraps the vault key under whatever password it is
// given, and Rekey also replaces the key; these tests pin the header both
// write after Load(old).

var (
	rekeyCreateParams = Params{Time: 1, MemoryKiB: 64, Threads: 1}
	rekeySaveParams   = Params{Time: 2, MemoryKiB: 128, Threads: 1}
)

func rekeyMaster(s string) app.MasterPassword { return app.NewMasterPassword([]byte(s)) }

// rekeyVault creates a vault holding one fully populated entry under "old
// master pw" with rekeyCreateParams and returns its path and that entry.
func rekeyVault(t *testing.T) (string, domain.EntryFields) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "v.db")
	name, err := domain.NewName("GitHub")
	if err != nil {
		t.Fatalf("NewName: %v", err)
	}
	expires, err := domain.ParseDate("2027-01-31")
	if err != nil {
		t.Fatalf("ParseDate: %v", err)
	}
	store := createWithEntries(t, path, rekeyCreateParams, rekeyMaster("old master pw"))
	v, _, err := store.Load(t.Context(), app.MasterCredential(rekeyMaster("old master pw")))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	sealed := sealedEntry(t, store, entrySpec{"GitHub", "entry pw", "2FA on\nsecond line"}).Fields()
	stamp := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	fields := domain.EntryFields{
		ID: sealed.ID, Name: name, Kind: domain.KindSite, Username: "alice", Password: sealed.Password,
		URL: "https://github.com", Notes: sealed.Notes,
		CreatedAt: stamp, UpdatedAt: stamp.Add(time.Hour), ExpiresOn: expires,
	}
	e, err := domain.NewEntry(fields)
	if err != nil {
		t.Fatalf("NewEntry: %v", err)
	}
	if err := v.Add(e); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if err := store.Save(t.Context(), app.MasterCredential(rekeyMaster("old master pw")), v); err != nil {
		t.Fatalf("Save: %v", err)
	}
	return path, fields
}

func rekeyHeader(t *testing.T, raw []byte) header {
	t.Helper()
	h, ok := decodeHeader(raw)
	if !ok {
		t.Fatal("decodeHeader rejected the vault file")
	}
	return h
}

func TestSaveUnderANewPasswordWritesAFreshSaltAndTheSavingStoresParams(t *testing.T) {
	t.Parallel()

	path, fields := rekeyVault(t)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	store := New(path, rekeySaveParams)
	v, _, err := store.Load(t.Context(), app.MasterCredential(rekeyMaster("old master pw")))
	if err != nil {
		t.Fatalf("Load(old): %v", err)
	}

	if err := store.Save(t.Context(), app.MasterCredential(rekeyMaster("new master pw")), v); err != nil {
		t.Fatalf("Save(new): %v", err)
	}

	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	old, rekeyed := rekeyHeader(t, before), rekeyHeader(t, after)
	if old.salt == rekeyed.salt {
		t.Error("the salt did not change")
	}
	if old.nonce == rekeyed.nonce {
		t.Error("the nonce did not change")
	}
	if rekeyed.params != rekeySaveParams {
		t.Errorf("header params = %+v, want the saving store's %+v", rekeyed.params, rekeySaveParams)
	}

	fresh := New(path, rekeyCreateParams)
	if _, _, err := fresh.Load(t.Context(), app.MasterCredential(rekeyMaster("old master pw"))); !errors.Is(err, app.ErrUnlock) {
		t.Fatalf("Load(old) after the rekey error = %v, want app.ErrUnlock", err)
	}
	got, _, err := fresh.Load(t.Context(), app.MasterCredential(rekeyMaster("new master pw")))
	if err != nil {
		t.Fatalf("Load(new): %v", err)
	}
	entries := got.Entries()
	if len(entries) != 1 {
		t.Fatalf("Load(new) returned %d entries, want 1", len(entries))
	}
	assertRekeyedFields(t, entries[0].Fields(), fields)
}

func TestFailedRenameDuringARekeyKeepsTheOldPassword(t *testing.T) {
	t.Parallel()

	path, _ := rekeyVault(t)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	store := New(path, rekeySaveParams)
	v, _, err := store.Load(t.Context(), app.MasterCredential(rekeyMaster("old master pw")))
	if err != nil {
		t.Fatalf("Load(old): %v", err)
	}
	injected := errors.New("injected rename failure")
	store.rename = func(string, string) error { return injected }

	err = store.Save(t.Context(), app.MasterCredential(rekeyMaster("new master pw")), v)

	if !errors.Is(err, injected) {
		t.Fatalf("Save error = %v, want the rename error wrapped", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Equal(after, before) {
		t.Fatal("the vault file changed after a failed rename")
	}
	fresh := New(path, rekeyCreateParams)
	if _, _, err := fresh.Load(t.Context(), app.MasterCredential(rekeyMaster("old master pw"))); err != nil {
		t.Fatalf("Load(old) after the failed rekey: %v", err)
	}
	if _, _, err := fresh.Load(t.Context(), app.MasterCredential(rekeyMaster("new master pw"))); !errors.Is(err, app.ErrUnlock) {
		t.Fatalf("Load(new) after the failed rekey error = %v, want app.ErrUnlock", err)
	}
}

func assertRekeyedFields(t *testing.T, got, want domain.EntryFields) {
	t.Helper()
	// A save under a new master password re-wraps the same vault key, so the
	// sealed secrets carry over byte for byte.
	if got.ID != want.ID || got.Name.String() != want.Name.String() || got.Kind != want.Kind || got.Username != want.Username ||
		got.Password != want.Password || got.URL != want.URL || got.Notes != want.Notes ||
		!got.CreatedAt.Equal(want.CreatedAt) || !got.UpdatedAt.Equal(want.UpdatedAt) || got.ExpiresOn != want.ExpiresOn {
		t.Fatalf("entry after the rekey = %+v, want %+v", got, want)
	}
}

func TestRekeyReSealsEverySecretForTheNewKey(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "v.db")
	store := createWithEntries(t, path, rekeyCreateParams, rekeyMaster("old master pw"),
		entrySpec{"github", "pw-github", "codes"}, entrySpec{"bank", "pw-bank", ""})
	v, _, err := store.Load(t.Context(), app.MasterCredential(rekeyMaster("old master pw")))
	if err != nil {
		t.Fatal(err)
	}
	old := v.Entries()

	resealed, _, err := store.Rekey(t.Context(), rekeyMaster("new master pw"), v)
	if err != nil {
		t.Fatalf("Rekey: %v", err)
	}

	fresh := New(path, rekeyCreateParams)
	stored, _, err := fresh.Load(t.Context(), app.MasterCredential(rekeyMaster("new master pw")))
	if err != nil {
		t.Fatalf("Load(new): %v", err)
	}
	for i, e := range resealed.Entries() {
		if e.ID() != old[i].ID() || e.Password() == old[i].Password() {
			t.Fatalf("%s: id changed or password not re-sealed", e.Name())
		}
		got, _ := stored.Get(e.Name())
		if got.Password() != e.Password() {
			t.Fatalf("%s: the stored blob is not the returned one", e.Name())
		}
	}
	github, _ := stored.Get(old[1].Name()) // sorted: bank, github
	if openedText(t, fresh, github, domain.FieldPassword) != "pw-github" || openedText(t, fresh, github, domain.FieldNotes) != "codes" {
		t.Fatal("re-sealed secrets do not open to the originals")
	}
	if _, err := fresh.Open(old[1].ID(), domain.FieldPassword, old[1].Password()); !errors.Is(err, app.ErrUnlock) {
		t.Fatalf("an old blob opened under the new key: %v", err)
	}
}

// A failed Rekey must leave the file as it was and the store holding the key
// that still opens it; otherwise a failed passwd would lose every secret.
func TestFailedRekeyKeepsTheFileAndTheOldKey(t *testing.T) {
	t.Parallel()

	foreignEntry := func(t *testing.T) domain.Entry {
		t.Helper()
		id := domain.NewEntryID()
		blob, err := sealSecret(bytes.Repeat([]byte{0x42}, keySize), id, domain.FieldPassword, []byte("not our key"))
		if err != nil {
			t.Fatal(err)
		}
		name, err := domain.NewName("foreign")
		if err != nil {
			t.Fatal(err)
		}
		stamp := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
		e, err := domain.NewEntry(domain.EntryFields{ID: id, Name: name, Kind: domain.KindSite,
			Password: domain.NewSealed(blob), CreatedAt: stamp, UpdatedAt: stamp})
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	tests := []struct {
		name string
		// arrange may change the context, the vault to rekey or the store.
		arrange func(t *testing.T, s *Store, v *domain.Vault) context.Context
		want    error
	}{
		{
			name:    "a cancelled context",
			arrange: func(t *testing.T, _ *Store, _ *domain.Vault) context.Context { return cancelled(t) },
			want:    context.Canceled,
		},
		{
			name: "a secret the store's key cannot open",
			arrange: func(t *testing.T, _ *Store, v *domain.Vault) context.Context {
				if err := v.Add(foreignEntry(t)); err != nil {
					t.Fatal(err)
				}
				return t.Context()
			},
			want: app.ErrUnlock,
		},
		{
			name: "a failed rename",
			arrange: func(t *testing.T, s *Store, _ *domain.Vault) context.Context {
				s.rename = func(string, string) error { return errInjected }
				return t.Context()
			},
			want: errInjected,
		},
		// Another writer's commit: TestRekeyRefusesAVaultChangedSinceItsLoad.
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path, fields := rekeyVault(t)
			store := New(path, rekeySaveParams)
			v, _, err := store.Load(t.Context(), app.MasterCredential(rekeyMaster("old master pw")))
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			ctx := tt.arrange(t, store, &v)
			before := mustRead(t, path)

			_, key, err := store.Rekey(ctx, rekeyMaster("new master pw"), v)

			if !errors.Is(err, tt.want) {
				t.Fatalf("Rekey error = %v, want %v", err, tt.want)
			}
			if len(key.Bytes()) != 0 {
				t.Fatal("a failed Rekey handed out a key")
			}
			if !bytes.Equal(mustRead(t, path), before) {
				t.Fatal("a failed Rekey changed the vault file")
			}
			assertNoTemp(t, filepath.Dir(path))
			assertUnlockError(t, path, app.MasterCredential(rekeyMaster("new master pw")))
			// The store still holds the old key: it opens the stored secret.
			pw, err := store.Open(fields.ID, domain.FieldPassword, fields.Password)
			if err != nil {
				t.Fatalf("Open after the failed Rekey: %v", err)
			}
			defer pw.Wipe()
			if string(pw.Bytes()) != "entry pw" {
				t.Fatalf("password = %q, want the stored one", pw.Bytes())
			}
		})
	}
}

func TestRekeyWithoutALoadedKeyIsTheUnlockError(t *testing.T) {
	t.Parallel()

	path, _ := rekeyVault(t)
	before := mustRead(t, path)

	_, _, err := New(path, rekeySaveParams).Rekey(t.Context(), rekeyMaster("new master pw"), domain.NewVault())

	if !errors.Is(err, app.ErrUnlock) {
		t.Fatalf("Rekey error = %v, want app.ErrUnlock", err)
	}
	if !bytes.Equal(mustRead(t, path), before) {
		t.Fatal("Rekey without a key changed the vault file")
	}
}

var errInjected = errors.New("injected rename failure")

func cancelled(t *testing.T) context.Context {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	return ctx
}
