// Package app holds the vault use cases and the ports they drive.
package app

import "errors"

var (
	ErrVaultExists   = errors.New("vault already exists")
	ErrVaultNotFound = errors.New("vault not found")
	// ErrUnlock deliberately covers both a wrong password and a damaged file,
	// so the error is no oracle for an attacker.
	ErrUnlock     = errors.New("cannot unlock vault: wrong master password or corrupted file")
	ErrWeakMaster = errors.New("master password must be at least 8 characters")
	ErrNoChanges  = errors.New("no changes requested")
	ErrSameMaster = errors.New("new master password is the same as the current one")
	// ErrVaultChanged means another writer replaced the vault after this
	// command loaded it; saving would silently drop that writer's change.
	ErrVaultChanged    = errors.New("vault changed since it was unlocked; nothing was saved; run the command again")
	ErrInvalidVaultKey = errors.New("vault key must be 32 bytes")
	// ErrMasterRequired keeps a cached vault key from replacing the master
	// password: whoever holds only the key must not lock the owner out.
	ErrMasterRequired = errors.New("changing the master password requires the current master password")
	// ErrKeyFileRequired and ErrKeyFileUnused say that the vault's header and
	// the credential disagree about a key file (ADR-0011). They are checked
	// before any KDF run and reveal only what the header already shows.
	ErrKeyFileRequired = errors.New("this vault needs its key file; pass --key-file PATH")
	ErrKeyFileUnused   = errors.New("this vault does not use a key file; leave out --key-file")
)
