package app

import "unicode/utf8"

const masterMask = "********"

// WeakMasterBelow is the length, in characters (runes), under which a master
// password is accepted at init but flagged as weak.
const WeakMasterBelow = 12

// MasterPassword wraps the bytes read from a prompt. It never formats its
// value, and Wipe zeroes the buffer once the command is done with it.
type MasterPassword struct{ b []byte }

// NewMasterPassword takes ownership of b without copying, so Wipe also clears
// the caller's buffer.
func NewMasterPassword(b []byte) MasterPassword { return MasterPassword{b: b} }

// Bytes returns the secret for key derivation.
func (m MasterPassword) Bytes() []byte { return m.b }

// Length returns the number of characters (runes) in m; each invalid UTF-8
// byte counts as one, as utf8.RuneCount does.
func (m MasterPassword) Length() int { return utf8.RuneCount(m.b) }

// IsWeak reports whether m is shorter than WeakMasterBelow characters.
func (m MasterPassword) IsWeak() bool { return m.Length() < WeakMasterBelow }

// Wipe zeroes the secret in place.
func (m MasterPassword) Wipe() { clear(m.b) }

func (m MasterPassword) String() string { return masterMask }

func (m MasterPassword) GoString() string { return "app.MasterPassword(" + masterMask + ")" }
