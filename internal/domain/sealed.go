package domain

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
)

// SecretField names which secret of an entry a Sealed holds. The store binds
// it into the seal, so a password can never be opened as notes or the
// reverse.
type SecretField byte

const (
	FieldPassword SecretField = 1
	FieldNotes    SecretField = 2
)

func (f SecretField) String() string {
	switch f {
	case FieldPassword:
		return "password"
	case FieldNotes:
		return "notes"
	}
	return fmt.Sprintf("SecretField(%d)", byte(f))
}

// Sealed is an entry secret as the store encrypted it: ciphertext, which is
// not secret and is immutable. The domain never opens it; app.VaultStore
// does, for the entry and field it was sealed for.
type Sealed struct{ b string }

// NewSealed copies b.
func NewSealed(b []byte) Sealed { return Sealed{b: string(b)} }

// Bytes returns a copy of the ciphertext.
func (s Sealed) Bytes() []byte { return []byte(s.b) }

// IsZero reports whether s holds nothing: an entry without notes.
func (s Sealed) IsZero() bool { return s.b == "" }

// EntryID is an entry's identity for its secrets: random, assigned when the
// entry is created, and kept by rename and update. Each secret is sealed for
// its entry's id, so it cannot be moved to another entry.
type EntryID [16]byte

// NewEntryID draws a random id.
func NewEntryID() EntryID {
	var id EntryID
	_, _ = rand.Read(id[:]) // crypto/rand.Read never fails (Go 1.24+).
	return id
}

// ParseEntryID reads the 32 hex digits String writes.
func ParseEntryID(s string) (EntryID, error) {
	var id EntryID
	if len(s) != 2*len(id) {
		return EntryID{}, fmt.Errorf("entry id must be %d hex digits: %w", 2*len(id), ErrInvalid)
	}
	if _, err := hex.Decode(id[:], []byte(s)); err != nil || id.IsZero() {
		return EntryID{}, fmt.Errorf("entry id must be %d hex digits, not all zero: %w", 2*len(id), ErrInvalid)
	}
	return id, nil
}

func (id EntryID) String() string { return hex.EncodeToString(id[:]) }

// IsZero reports whether id is the zero id, which no entry has.
func (id EntryID) IsZero() bool { return id == EntryID{} }
