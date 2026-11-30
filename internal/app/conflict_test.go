package app_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"save_pwd/internal/app"
	"save_pwd/internal/domain"
)

// writerStore models the vault file and its version check: every successful
// save bumps the version, and a save fails with ErrVaultChanged, writing
// nothing, when the version moved since this store's last Load or save.
// before runs just ahead of each save's check, as another process committing
// while the user typed; Load hands out a copy, as decoding a file does.
type writerStore struct {
	stored      domain.Vault
	version     int
	seen        int
	before      func(v *domain.Vault) bool // reports whether it committed
	loads       int
	loadedWith  []string
	saves       int
	loadErr     error
	loadErrFrom int // loadErr applies from this Load on (1-based)
	keys        [][]byte
}

func (s *writerStore) Seal(id domain.EntryID, field domain.SecretField, plain domain.Secret) (domain.Sealed, error) {
	return fakeSeal(id, field, plain)
}

func (s *writerStore) Open(id domain.EntryID, field domain.SecretField, sealed domain.Sealed) (domain.Secret, error) {
	return fakeOpen(id, field, sealed)
}

func (s *writerStore) Create(context.Context, app.MasterPassword) error {
	return errors.New("not used")
}

func (s *writerStore) Load(_ context.Context, c app.Credential) (domain.Vault, app.VaultKey, error) {
	s.loads++
	s.loadedWith = append(s.loadedWith, describe(c))
	if s.loadErr != nil && s.loads >= s.loadErrFrom {
		return domain.Vault{}, app.VaultKey{}, s.loadErr
	}
	s.seen = s.version
	b := bytes.Repeat([]byte{byte(len(s.keys) + 1)}, app.VaultKeySize)
	s.keys = append(s.keys, b)
	k, err := app.NewVaultKey(b)
	return s.copy(), k, err
}

func (s *writerStore) copy() domain.Vault {
	c := domain.NewVault()
	for _, e := range s.stored.Entries() {
		_ = c.Add(e)
	}
	return c
}

func (s *writerStore) Save(_ context.Context, _ app.Credential, v domain.Vault) error {
	s.saves++
	if s.before != nil && s.before(&s.stored) {
		s.version++
	}
	if s.seen != s.version {
		return app.ErrVaultChanged
	}
	s.stored = domain.NewVault()
	for _, e := range v.Entries() {
		_ = s.stored.Add(e)
	}
	s.version++
	s.seen = s.version
	return nil
}

func (s *writerStore) Rekey(context.Context, app.MasterPassword, domain.Vault) (domain.Vault, app.VaultKey, error) {
	return domain.Vault{}, app.VaultKey{}, errors.New("not used")
}

var stamp = time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)

func entryNamed(t *testing.T, name, username string) domain.Entry {
	t.Helper()
	id := domain.NewEntryID()
	e, err := domain.NewEntry(domain.EntryFields{
		ID: id, Name: mustName(t, name), Kind: domain.KindSite, Username: username,
		Password:  sealedFor(t, id, domain.FieldPassword, "pw-"+name),
		CreatedAt: stamp, UpdatedAt: stamp,
	})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// withGithub is a store holding one "github" entry, user alice.
func withGithub(t *testing.T) *writerStore {
	t.Helper()
	s := &writerStore{stored: domain.NewVault()}
	if err := s.stored.Add(entryNamed(t, "github", "alice")); err != nil {
		t.Fatal(err)
	}
	return s
}

// once is a concurrent commit that happens before the first save only.
func once(commit func(v *domain.Vault)) func(v *domain.Vault) bool {
	done := false
	return func(v *domain.Vault) bool {
		if done {
			return false
		}
		done = true
		commit(v)
		return true
	}
}

func addsOther(t *testing.T) func(v *domain.Vault) {
	return func(v *domain.Vault) {
		if err := v.Add(entryNamed(t, "other", "o")); err != nil {
			t.Fatal(err)
		}
	}
}

func renamesGithubUser(t *testing.T) func(v *domain.Vault) {
	return func(v *domain.Vault) {
		if err := v.Replace(entryNamed(t, "github", "carol")); err != nil {
			t.Fatal(err)
		}
	}
}

func openWriter(t *testing.T, s *writerStore, c app.Credential) *app.Session {
	t.Helper()
	sess, err := app.NewService(s, func() time.Time { return stamp.Add(time.Hour) }).Open(t.Context(), c)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return sess
}

func masterCred() app.Credential {
	return app.MasterCredential(app.NewMasterPassword([]byte("master")))
}

func usernameOf(t *testing.T, v domain.Vault, name string) string {
	t.Helper()
	e, err := v.Get(mustName(t, name))
	if err != nil {
		t.Fatalf("get %s: %v", name, err)
	}
	return e.Username()
}

func TestMutationsReplayOntoAnUnrelatedConcurrentCommit(t *testing.T) {
	t.Parallel()

	bob := "bob"
	tests := []struct {
		name   string
		mutate func(t *testing.T, sess *app.Session) error
		check  func(t *testing.T, v domain.Vault)
	}{
		{
			name: "Add",
			mutate: func(t *testing.T, sess *app.Session) error {
				_, err := sess.Add(t.Context(), draft(t, "gitlab"))
				return err
			},
			check: func(t *testing.T, v domain.Vault) {
				if _, err := v.Get(mustName(t, "gitlab")); err != nil {
					t.Fatalf("gitlab missing after the replay: %v", err)
				}
			},
		},
		{
			name: "Update",
			mutate: func(t *testing.T, sess *app.Session) error {
				_, err := sess.Update(t.Context(), mustName(t, "github"), app.EntryChanges{Username: &bob})
				return err
			},
			check: func(t *testing.T, v domain.Vault) {
				if got := usernameOf(t, v, "github"); got != "bob" {
					t.Fatalf("github user = %q, want bob", got)
				}
			},
		},
		{
			name: "Delete",
			mutate: func(t *testing.T, sess *app.Session) error {
				return sess.Delete(t.Context(), mustName(t, "github"))
			},
			check: func(t *testing.T, v domain.Vault) {
				if _, err := v.Get(mustName(t, "github")); !errors.Is(err, domain.ErrNotFound) {
					t.Fatalf("github still there after the replayed delete: %v", err)
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := withGithub(t)
			store.before = once(addsOther(t))
			sess := openWriter(t, store, masterCred())

			if err := tt.mutate(t, sess); err != nil {
				t.Fatalf("mutation = %v, want it replayed onto the other commit", err)
			}

			if store.loads != 2 || store.saves != 2 {
				t.Fatalf("loads, saves = %d, %d, want 2, 2", store.loads, store.saves)
			}
			if got := usernameOf(t, store.stored, "other"); got != "o" {
				t.Fatalf("the other writer's entry was lost (user %q)", got)
			}
			tt.check(t, store.stored)
		})
	}
}

func TestMutationsOfAnEntryAnotherWriterChangedAreConflicts(t *testing.T) {
	t.Parallel()

	bob := "bob"
	tests := []struct {
		name   string
		commit func(t *testing.T) func(v *domain.Vault)
		mutate func(t *testing.T, sess *app.Session) error
	}{
		{
			name:   "Update of an entry they changed",
			commit: renamesGithubUser,
			mutate: func(t *testing.T, sess *app.Session) error {
				_, err := sess.Update(t.Context(), mustName(t, "github"), app.EntryChanges{Username: &bob})
				return err
			},
		},
		{
			name:   "Delete of an entry they changed",
			commit: renamesGithubUser,
			mutate: func(t *testing.T, sess *app.Session) error {
				return sess.Delete(t.Context(), mustName(t, "github"))
			},
		},
		{
			name: "Add of a name they added",
			commit: func(t *testing.T) func(v *domain.Vault) {
				return func(v *domain.Vault) {
					if err := v.Add(entryNamed(t, "GitLab", "theirs")); err != nil {
						t.Fatal(err)
					}
				}
			},
			mutate: func(t *testing.T, sess *app.Session) error {
				_, err := sess.Add(t.Context(), draft(t, "gitlab"))
				return err
			},
		},
		{
			name: "Update of an entry they deleted",
			commit: func(t *testing.T) func(v *domain.Vault) {
				return func(v *domain.Vault) {
					if err := v.Remove(mustName(t, "github")); err != nil {
						t.Fatal(err)
					}
				}
			},
			mutate: func(t *testing.T, sess *app.Session) error {
				_, err := sess.Update(t.Context(), mustName(t, "github"), app.EntryChanges{Username: &bob})
				return err
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := withGithub(t)
			store.before = once(tt.commit(t))
			sess := openWriter(t, store, masterCred())

			err := tt.mutate(t, sess)

			if !errors.Is(err, app.ErrVaultChanged) {
				t.Fatalf("error = %v, want app.ErrVaultChanged", err)
			}
			if store.saves != 1 {
				t.Fatalf("saves = %d, want 1: a conflict is never replayed", store.saves)
			}
			if store.version != 1 {
				t.Fatalf("version = %d, want 1: only the other writer's commit", store.version)
			}
		})
	}
}

func TestReplayGivesUpAfterThreeAttempts(t *testing.T) {
	t.Parallel()

	store := withGithub(t)
	n := 0
	store.before = func(v *domain.Vault) bool {
		n++
		if err := v.Add(entryNamed(t, "other"+string(rune('a'+n)), "o")); err != nil {
			t.Fatal(err)
		}
		return true
	}
	sess := openWriter(t, store, masterCred())

	_, err := sess.Add(t.Context(), draft(t, "gitlab"))

	if !errors.Is(err, app.ErrVaultChanged) {
		t.Fatalf("error = %v, want app.ErrVaultChanged", err)
	}
	if store.saves != 3 || store.loads != 3 {
		t.Fatalf("saves, loads = %d, %d, want 3, 3", store.saves, store.loads)
	}
	if _, err := store.stored.Get(mustName(t, "gitlab")); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("gitlab was saved despite the failure")
	}
}

func TestReplayReloadsWithTheSessionsVaultKey(t *testing.T) {
	t.Parallel()

	store := withGithub(t)
	store.before = once(addsOther(t))
	key, err := app.NewVaultKey(bytes.Repeat([]byte{9}, app.VaultKeySize))
	if err != nil {
		t.Fatal(err)
	}
	sess := openWriter(t, store, app.KeyCredential(key))

	if _, err := sess.Add(t.Context(), draft(t, "gitlab")); err != nil {
		t.Fatalf("Add: %v", err)
	}

	if got := store.loadedWith; len(got) != 2 || got[1] != keyCredential {
		t.Fatalf("loads used %q, want the reload to use the vault key, never a prompt", got)
	}
	if !bytes.Equal(sess.VaultKey().Bytes(), store.keys[1]) {
		t.Fatal("the session does not hold the key its reload returned")
	}
	sess.Wipe()
	if !bytes.Equal(store.keys[1], make([]byte, app.VaultKeySize)) {
		t.Fatal("Wipe did not clear the reloaded key")
	}
}

func TestReplayThatCannotReloadIsTheVaultChangedError(t *testing.T) {
	t.Parallel()

	// A passwd in another terminal: the file changed and the session's key
	// no longer opens it.
	store := withGithub(t)
	store.before = once(addsOther(t))
	store.loadErr, store.loadErrFrom = app.ErrUnlock, 2
	sess := openWriter(t, store, masterCred())

	_, err := sess.Add(t.Context(), draft(t, "gitlab"))

	if !errors.Is(err, app.ErrVaultChanged) || errors.Is(err, app.ErrUnlock) {
		t.Fatalf("error = %v, want only app.ErrVaultChanged", err)
	}
}

func TestReplayStopsWhenTheCommandIsInterrupted(t *testing.T) {
	t.Parallel()

	store := withGithub(t)
	ctx, cancel := context.WithCancel(t.Context())
	store.before = once(func(v *domain.Vault) { addsOther(t)(v); cancel() })
	sess := openWriter(t, store, masterCred())

	_, err := sess.Add(ctx, draft(t, "gitlab"))

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
	if store.loads != 1 {
		t.Fatalf("loads = %d, want no reload after the interrupt", store.loads)
	}
}
