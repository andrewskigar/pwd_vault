package app

import "time"

// VaultKeySize is the length of a vault key in bytes.
const VaultKeySize = 32

// The longest an unlocked vault key may be kept: unlock's flags and the
// agent's put both enforce these bounds.
const (
	MaxUnlockIdle     = 8 * time.Hour
	MaxUnlockLifetime = 24 * time.Hour
)

// VaultKey is the random key that encrypts a vault's entries. It never
// formats its value; Wipe zeroes it.
type VaultKey struct{ b []byte }

// NewVaultKey takes ownership of b without copying, so Wipe also clears the
// caller's buffer: ErrInvalidVaultKey unless len(b) == VaultKeySize.
func NewVaultKey(b []byte) (VaultKey, error) {
	if len(b) != VaultKeySize {
		return VaultKey{}, ErrInvalidVaultKey
	}
	return VaultKey{b: b}, nil
}

// Bytes returns the key itself, not a copy.
func (k VaultKey) Bytes() []byte { return k.b }

// Wipe zeroes the key in place.
func (k VaultKey) Wipe() { clear(k.b) }

func (k VaultKey) String() string { return masterMask }

func (k VaultKey) GoString() string { return "app.VaultKey(" + masterMask + ")" }

// credentialKind tells which secret a Credential holds; the zero value holds
// none.
type credentialKind uint8

const (
	noCredential credentialKind = iota
	masterCredential
	keyCredential
)

// Credential is what opens a vault: a master password or a vault key, never
// both. The zero Credential holds neither, and stores refuse it with
// ErrUnlock. It borrows its secret, so the owner still wipes it.
type Credential struct {
	kind   credentialKind
	master MasterPassword
	key    VaultKey
}

// MasterCredential opens a vault with its master password.
func MasterCredential(mp MasterPassword) Credential {
	return Credential{kind: masterCredential, master: mp}
}

// KeyCredential opens a vault with its vault key, running no key derivation.
func KeyCredential(k VaultKey) Credential {
	return Credential{kind: keyCredential, key: k}
}

// Master returns the master password; ok only for a MasterCredential.
func (c Credential) Master() (MasterPassword, bool) {
	return c.master, c.kind == masterCredential
}

// Key returns the vault key; ok only for a KeyCredential.
func (c Credential) Key() (VaultKey, bool) {
	return c.key, c.kind == keyCredential
}

// String and GoString are defined here because fmt never calls the methods of
// unexported fields: without them %v would print the raw secret bytes.
func (c Credential) String() string { return masterMask }

func (c Credential) GoString() string { return "app.Credential(" + masterMask + ")" }
