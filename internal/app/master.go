package app

import (
	"crypto/subtle"
	"unicode/utf8"
)

const masterMask = "********"

// minMasterRunes is the hard minimum, in characters (runes), for any master
// password a vault is written with: at init and when it is changed.
const minMasterRunes = 8

// WeakMasterBelow is the length, in characters (runes), under which a master
// password is accepted at init but flagged as weak.
const WeakMasterBelow = 12

// MasterPassword wraps the bytes read from a prompt and, for a vault that
// uses one, the SHA-256 digest of its key file (ADR-0011). It never formats
// its value, and Wipe zeroes both buffers once the command is done with them.
type MasterPassword struct {
	b       []byte
	keyFile []byte
}

// NewMasterPassword takes ownership of b without copying, so Wipe also clears
// the caller's buffer.
func NewMasterPassword(b []byte) MasterPassword { return MasterPassword{b: b} }

// Bytes returns the secret for key derivation.
func (m MasterPassword) Bytes() []byte { return m.b }

// WithKeyFile returns m with the digest of a key file, taking ownership of
// digest: Wipe clears it too.
func (m MasterPassword) WithKeyFile(digest []byte) MasterPassword {
	m.keyFile = digest
	return m
}

// KeyFile returns the key file digest, or nil when m has none.
func (m MasterPassword) KeyFile() []byte { return m.keyFile }

// HasKeyFile reports whether m carries a key file digest.
func (m MasterPassword) HasKeyFile() bool { return len(m.keyFile) > 0 }

// Length returns the number of characters (runes) in m; each invalid UTF-8
// byte counts as one, as utf8.RuneCount does.
func (m MasterPassword) Length() int { return utf8.RuneCount(m.b) }

// IsWeak reports whether m is shorter than WeakMasterBelow characters.
func (m MasterPassword) IsWeak() bool { return m.Length() < WeakMasterBelow }

// Equal reports whether m and o hold the same password and the same key file
// (or none), in time that does not depend on where they first differ.
func (m MasterPassword) Equal(o MasterPassword) bool {
	samePassword := subtle.ConstantTimeCompare(m.b, o.b)
	sameKeyFile := subtle.ConstantTimeCompare(m.keyFile, o.keyFile)
	return samePassword&sameKeyFile == 1
}

// Wipe zeroes the password and the key file digest in place.
func (m MasterPassword) Wipe() {
	clear(m.b)
	clear(m.keyFile)
}

func (m MasterPassword) String() string { return masterMask }

func (m MasterPassword) GoString() string { return "app.MasterPassword(" + masterMask + ")" }

// requireMinimum is the one length rule for every master password a vault is
// written with.
func requireMinimum(mp MasterPassword) error {
	if mp.Length() < minMasterRunes {
		return ErrWeakMaster
	}
	return nil
}
