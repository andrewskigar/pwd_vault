package app_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"save_pwd/internal/app"
	"save_pwd/internal/domain"
)

// fakeCache is an in-memory KeyCache. It hands out a fresh copy of key on
// each Get, recording every buffer so tests can see it was wiped.
type fakeCache struct {
	key     []byte
	getErr  error
	gets    []string
	forgets []string
	handed  [][]byte
}

func (c *fakeCache) Get(_ context.Context, vault string) (app.VaultKey, error) {
	c.gets = append(c.gets, vault)
	if c.getErr != nil {
		return app.VaultKey{}, c.getErr
	}
	b := bytes.Clone(c.key)
	c.handed = append(c.handed, b)
	return app.NewVaultKey(b)
}

func (c *fakeCache) Forget(_ context.Context, vault string) error {
	c.forgets = append(c.forgets, vault)
	return nil
}

// keyStore is a memStore whose Loads with a vault key fail with keyErr, as
// a stale or foreign key does against a real file.
type keyStore struct {
	*memStore
	keyErr error
}

func (s *keyStore) Load(ctx context.Context, c app.Credential) (domain.Vault, app.VaultKey, error) {
	if _, ok := c.Key(); ok && s.keyErr != nil {
		s.loads++
		s.loadedWith = append(s.loadedWith, describe(c))
		return domain.Vault{}, app.VaultKey{}, s.keyErr
	}
	return s.memStore.Load(ctx, c)
}

// masterSource counts its calls and returns a password over a buffer the
// test keeps, so it can check the wipe.
type masterSource struct {
	calls int
	buf   []byte
	err   error
}

func (m *masterSource) read() (app.MasterPassword, error) {
	m.calls++
	if m.err != nil {
		return app.MasterPassword{}, m.err
	}
	m.buf = []byte("master")
	return app.NewMasterPassword(m.buf), nil
}

const vaultID = "/vaults/v.db"

func unlockFixture(keyErr error) (*app.Service, *keyStore) {
	store := &keyStore{memStore: &memStore{vault: domain.NewVault()}, keyErr: keyErr}
	return app.NewService(store, nil), store
}

func TestUnlockUsesTheCachedKeyWithoutAskingForTheMaster(t *testing.T) {
	t.Parallel()

	svc, store := unlockFixture(nil)
	cache := &fakeCache{key: bytes.Repeat([]byte{7}, app.VaultKeySize)}
	master := &masterSource{}

	sess, err := svc.Unlock(t.Context(), cache, vaultID, master.read)
	if err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	defer sess.Wipe()

	if master.calls != 0 {
		t.Fatalf("master asked %d times, want 0", master.calls)
	}
	if got := store.loadedWith; len(got) != 1 || got[0] != keyCredential {
		t.Fatalf("loads = %q, want one with the vault key", got)
	}
	if len(cache.gets) != 1 || cache.gets[0] != vaultID {
		t.Fatalf("cache gets = %q, want [%q]", cache.gets, vaultID)
	}
	if !bytes.Equal(cache.handed[0], make([]byte, app.VaultKeySize)) {
		t.Fatal("the cache's key buffer was not wiped; the store keeps its own copy")
	}
}

func TestUnlockAsksForTheMasterWhenNoCachedKeyHelps(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		cache       *fakeCache
		keyErr      error
		wantForgets int
	}{
		{name: "no cache"},
		{name: "cache has no key", cache: &fakeCache{getErr: errors.New("no key")}},
		{
			name:        "cached key no longer opens the vault",
			cache:       &fakeCache{key: bytes.Repeat([]byte{7}, app.VaultKeySize)},
			keyErr:      app.ErrUnlock,
			wantForgets: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, store := unlockFixture(tt.keyErr)
			master := &masterSource{}
			var cache app.KeyCache
			if tt.cache != nil {
				cache = tt.cache
			}

			sess, err := svc.Unlock(t.Context(), cache, vaultID, master.read)
			if err != nil {
				t.Fatalf("Unlock: %v", err)
			}

			if master.calls != 1 {
				t.Fatalf("master asked %d times, want 1", master.calls)
			}
			if got := store.loadedWith[len(store.loadedWith)-1]; got != "master" {
				t.Fatalf("last load used %q, want the master password", got)
			}
			if tt.cache != nil && len(tt.cache.forgets) != tt.wantForgets {
				t.Fatalf("forgets = %q, want %d", tt.cache.forgets, tt.wantForgets)
			}
			if tt.wantForgets == 1 && tt.cache.forgets[0] != vaultID {
				t.Fatalf("forgot %q, want %q", tt.cache.forgets[0], vaultID)
			}
			// The session owns the password it asked for.
			sess.Wipe()
			if !bytes.Equal(master.buf, make([]byte, len(master.buf))) {
				t.Fatal("Wipe did not clear the master password Unlock asked for")
			}
		})
	}
}

func TestUnlockReportsOtherCachedKeyFailuresWithoutAPrompt(t *testing.T) {
	t.Parallel()

	svc, _ := unlockFixture(app.ErrVaultNotFound)
	cache := &fakeCache{key: bytes.Repeat([]byte{7}, app.VaultKeySize)}
	master := &masterSource{}

	_, err := svc.Unlock(t.Context(), cache, vaultID, master.read)

	if !errors.Is(err, app.ErrVaultNotFound) {
		t.Fatalf("Unlock = %v, want ErrVaultNotFound", err)
	}
	if master.calls != 0 || len(cache.forgets) != 0 {
		t.Fatalf("master calls %d, forgets %q; want neither for a vanished file", master.calls, cache.forgets)
	}
}

func TestUnlockReturnsTheMasterSourceErrorAsIs(t *testing.T) {
	t.Parallel()

	svc, store := unlockFixture(nil)
	errPrompt := errors.New("interrupted")

	_, err := svc.Unlock(t.Context(), nil, vaultID, (&masterSource{err: errPrompt}).read)

	if err != errPrompt {
		t.Fatalf("Unlock = %v, want the prompt's own error", err)
	}
	if store.loads != 0 {
		t.Fatalf("loads = %d, want none", store.loads)
	}
}

func TestUnlockWipesTheMasterWhenItDoesNotOpen(t *testing.T) {
	t.Parallel()

	svc, store := unlockFixture(nil)
	store.loadErr = app.ErrUnlock
	master := &masterSource{}

	_, err := svc.Unlock(t.Context(), nil, vaultID, master.read)

	if !errors.Is(err, app.ErrUnlock) {
		t.Fatalf("Unlock = %v, want ErrUnlock", err)
	}
	if !bytes.Equal(master.buf, make([]byte, len(master.buf))) {
		t.Fatal("the wrong master password was not wiped")
	}
}
