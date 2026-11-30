package domain

import (
	"crypto/subtle"
	"fmt"
	"unicode/utf8"
)

const (
	maxPasswordBytes = 1024
	maxNotesBytes    = 8192
	// The mask has a fixed width so formatted output never reveals the length.
	secretMask = "********"
)

// Secret is an entry's password or notes in plaintext, in a byte buffer the
// holder wipes once done (Wipe). It is never a Go string, so it can be
// cleared; String and GoString always return a mask, so fmt and slog never
// leak it. Entries never hold a Secret: they hold its Sealed form, and the
// store opens one only when a command prints or copies it (ADR-0006).
type Secret struct{ b []byte }

// NewPassword takes ownership of b as an entry password: ErrInvalid, with b
// wiped, when it is empty, not valid UTF-8 or longer than 1024 bytes.
func NewPassword(b []byte) (Secret, error) {
	switch {
	case len(b) == 0:
		return Secret{}, fmt.Errorf("password must not be empty: %w", ErrInvalid)
	case !utf8.Valid(b):
		clear(b)
		return Secret{}, fmt.Errorf("password must be valid UTF-8: %w", ErrInvalid)
	case len(b) > maxPasswordBytes:
		clear(b)
		return Secret{}, fmt.Errorf("password must be at most %d bytes: %w", maxPasswordBytes, ErrInvalid)
	}
	return Secret{b: b}, nil
}

// NewNotes takes ownership of b as an entry's notes: ErrInvalid, with b
// wiped, when it is not valid UTF-8 or longer than 8192 bytes. Empty notes
// are the zero Secret.
func NewNotes(b []byte) (Secret, error) {
	switch {
	case len(b) == 0:
		return Secret{}, nil
	case !utf8.Valid(b):
		clear(b)
		return Secret{}, fmt.Errorf("notes must be valid UTF-8: %w", ErrInvalid)
	case len(b) > maxNotesBytes:
		clear(b)
		return Secret{}, fmt.Errorf("notes must be at most %d bytes: %w", maxNotesBytes, ErrInvalid)
	}
	return Secret{b: b}, nil
}

// Bytes returns the secret itself, not a copy.
func (s Secret) Bytes() []byte { return s.b }

// IsZero reports whether s holds nothing.
func (s Secret) IsZero() bool { return len(s.b) == 0 }

// Equal reports, in constant time, whether s and o hold the same bytes.
func (s Secret) Equal(o Secret) bool { return subtle.ConstantTimeCompare(s.b, o.b) == 1 }

// Wipe zeroes the secret in place.
func (s Secret) Wipe() { clear(s.b) }

func (s Secret) String() string { return secretMask }

func (s Secret) GoString() string { return "domain.Secret(" + secretMask + ")" }
