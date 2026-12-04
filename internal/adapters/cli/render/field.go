// Package render decides how nook's output looks. The plain formats (the
// key/value block, the table, JSON, single fields) are the contract scripts
// parse; the pretty view styles the same data for a person at a terminal.
// Secrets are written from their buffers, never turned into strings, except
// where encoding/json demands it.
package render

import (
	"fmt"
	"strings"
	"time"

	"nook/internal/domain"
)

// Field is one entry attribute that get --field prints bare.
type Field string

const (
	FieldPassword Field = "password"
	FieldUsername Field = "username"
	FieldURL      Field = "url"
	FieldNotes    Field = "notes"
	FieldKind     Field = "kind"
	FieldName     Field = "name"
	FieldCreated  Field = "created"
	FieldUpdated  Field = "updated"
	FieldExpires  Field = "expires"
	// FieldTOTP is not stored: it is the current one-time code computed from
	// the TOTP secret in the notes.
	FieldTOTP Field = "totp"
)

// Fields is the --field vocabulary in the order help and errors list it.
func Fields() []Field {
	return []Field{
		FieldPassword, FieldUsername, FieldURL, FieldNotes, FieldKind,
		FieldName, FieldCreated, FieldUpdated, FieldExpires, FieldTOTP,
	}
}

// FieldNames lists Fields for help and error messages: "password, username, …".
func FieldNames() string {
	fields := Fields()
	names := make([]string, len(fields))
	for i, f := range fields {
		names[i] = string(f)
	}
	return strings.Join(names, ", ")
}

// ParseField returns the Field named s.
func ParseField(s string) (Field, error) {
	for _, f := range Fields() {
		if string(f) == s {
			return f, nil
		}
	}
	return "", fmt.Errorf("unknown field %q; valid fields: %s", s, FieldNames())
}

// Label is f as the start of a sentence: Password, Username, URL, TOTP code.
func (f Field) Label() string {
	switch f {
	case FieldURL:
		return "URL"
	case FieldTOTP:
		return "TOTP code"
	}
	return strings.ToUpper(string(f[:1])) + string(f[1:])
}

// Bytes is f's value for printing or copying: a secret straight from its
// opened buffer, any other field as text.
func (f Field) Bytes(e domain.Entry, r Revealed) []byte {
	switch f {
	case FieldPassword:
		return r.Password.Bytes()
	case FieldNotes:
		return r.Notes.Bytes()
	case FieldTOTP:
		return r.TOTP
	}
	return []byte(f.text(e))
}

// text is the one place a non-secret attribute is formatted: the block,
// --field and both JSON shapes all take it from here.
func (f Field) text(e domain.Entry) string {
	switch f {
	case FieldUsername:
		return e.Username()
	case FieldURL:
		return e.URL()
	case FieldKind:
		return string(e.Kind())
	case FieldName:
		return e.Name().String()
	case FieldCreated:
		return e.CreatedAt().UTC().Format(time.RFC3339)
	case FieldUpdated:
		return e.UpdatedAt().UTC().Format(time.RFC3339)
	case FieldExpires:
		return e.ExpiresOn().String()
	}
	panic("not a text field: " + string(f))
}

// Revealed holds the secrets a command opened to print or copy. A secret it
// does not print stays zero: it was never opened (ADR-0006).
type Revealed struct {
	Password, Notes domain.Secret
	// TOTP is the one-time code computed for --field totp.
	TOTP []byte
}

func (r Revealed) Wipe() {
	r.Password.Wipe()
	r.Notes.Wipe()
	clear(r.TOTP)
}

// passwordMask stands for the password wherever it is not shown; its fixed
// width never reveals the length.
const passwordMask = "********"

func (r Revealed) passwordOrMask(show bool) []byte {
	if show {
		return r.Password.Bytes()
	}
	return []byte(passwordMask)
}
