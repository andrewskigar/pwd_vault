package app

import (
	"context"
	"errors"
)

// KeyCache holds the vault keys of unlocked vaults between commands: the
// unlock agent's port. vault names one vault file the way the adapter
// indexes it. Implementations never print, log or persist a key.
type KeyCache interface {
	// Get returns a new buffer holding vault's key, which the caller wipes.
	// Any error means "no usable key".
	Get(ctx context.Context, vault string) (VaultKey, error)
	// Forget wipes vault's key; no cache or no key is not an error.
	Forget(ctx context.Context, vault string) error
}

// MasterSource supplies the master password, typically from a prompt, when no
// cached key opens the vault. The session Unlock returns owns what it gives.
type MasterSource func() (MasterPassword, error)

// errNoCachedKey means the cache gave no key that opens the vault.
var errNoCachedKey = errors.New("no usable cached key")

// Unlock opens the vault for one command: with cache's key for vault when it
// holds one that opens it, else with the password master supplies. cache may
// be nil, for commands that must not use it.
//
// A cached key that no longer opens the vault (ErrUnlock: a passwd elsewhere,
// a restored older file) is forgotten, so it is never offered again, and the
// master password is asked for. Any other failure with a cached key, such as
// a vanished file, is returned without asking. master's own error is returned
// as is; a failed Open is wrapped "load vault: %w" and wipes the password.
// The session owns the master password it asked for: Session.Wipe clears it.
func (s *Service) Unlock(ctx context.Context, cache KeyCache, vault string, master MasterSource) (*Session, error) {
	if cache != nil {
		sess, err := s.openCached(ctx, cache, vault)
		if !errors.Is(err, errNoCachedKey) {
			return sess, err
		}
	}
	mp, err := master()
	if err != nil {
		return nil, err
	}
	sess, err := s.Open(ctx, MasterCredential(mp))
	if err != nil {
		mp.Wipe()
		return nil, err
	}
	sess.owned = mp
	return sess, nil
}

// openCached opens the vault with cache's key for vault: errNoCachedKey when
// there is none or it no longer fits. The cache's buffer is wiped at once,
// since the store keeps its own copy.
func (s *Service) openCached(ctx context.Context, cache KeyCache, vault string) (*Session, error) {
	key, err := cache.Get(ctx, vault)
	if err != nil {
		return nil, errNoCachedKey
	}
	sess, err := s.Open(ctx, KeyCredential(key))
	key.Wipe()
	if errors.Is(err, ErrUnlock) {
		// Best effort: the master password is asked for either way.
		_ = cache.Forget(ctx, vault)
		return nil, errNoCachedKey
	}
	return sess, err
}
