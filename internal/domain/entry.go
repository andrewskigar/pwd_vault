package domain

import (
	"fmt"
	"time"
)

const (
	maxUsernameBytes = 256
	maxURLBytes      = 2048
	maxNotesBytes    = 8192
)

// EntryFields is the immutable DTO used to build and restore entries.
type EntryFields struct {
	Name      Name
	Kind      Kind
	Username  string
	Password  Password
	URL       string
	Notes     string
	CreatedAt time.Time
	UpdatedAt time.Time
	ExpiresOn Date
}

// Entry is one stored credential. It is valid by construction.
type Entry struct{ f EntryFields }

// NewEntry returns ErrInvalid unless f satisfies every entry invariant.
func NewEntry(f EntryFields) (Entry, error) {
	if err := f.validate(); err != nil {
		return Entry{}, err
	}
	return Entry{f: f}, nil
}

func (f EntryFields) validate() error {
	switch {
	case f.Name.IsZero():
		return fmt.Errorf("name is required: %w", ErrInvalid)
	case !f.Kind.valid():
		return fmt.Errorf("kind must be site, card, note or other: %w", ErrInvalid)
	case f.Password.IsZero():
		return fmt.Errorf("password is required: %w", ErrInvalid)
	case len(f.Username) > maxUsernameBytes:
		return fmt.Errorf("username must be at most %d bytes: %w", maxUsernameBytes, ErrInvalid)
	case len(f.URL) > maxURLBytes:
		return fmt.Errorf("URL must be at most %d bytes: %w", maxURLBytes, ErrInvalid)
	case len(f.Notes) > maxNotesBytes:
		return fmt.Errorf("notes must be at most %d bytes: %w", maxNotesBytes, ErrInvalid)
	case f.CreatedAt.IsZero() || f.UpdatedAt.IsZero():
		return fmt.Errorf("created and updated times are required: %w", ErrInvalid)
	case !storableTime(f.CreatedAt) || !storableTime(f.UpdatedAt):
		return fmt.Errorf("created and updated times must fall in the years 0 to 9999 UTC: %w", ErrInvalid)
	case f.UpdatedAt.Before(f.CreatedAt):
		return fmt.Errorf("updated time must not precede created time: %w", ErrInvalid)
	}
	return CheckEntryText(f.Username, f.URL, f.Notes)
}

// storableTime reports whether t's UTC year fits an RFC 3339 timestamp, the
// form a stored vault keeps times in. Without it an offset could push a
// decoded time into UTC year 10000 or -1: the entry would load, but no save
// could ever encode it again.
func storableTime(t time.Time) bool {
	y := t.UTC().Year()
	return y >= 0 && y <= 9999
}

// CheckEntryText applies CheckText to an entry's free-text fields. Adapters
// call it to reject input before prompting for secrets; it accepts anything a
// stored vault can hold, because JSON decoding always yields valid UTF-8.
func CheckEntryText(username, url, notes string) error {
	if err := CheckText("username", username); err != nil {
		return err
	}
	if err := CheckText("URL", url); err != nil {
		return err
	}
	return CheckText("notes", notes)
}

func (e Entry) Name() Name           { return e.f.Name }
func (e Entry) Kind() Kind           { return e.f.Kind }
func (e Entry) Username() string     { return e.f.Username }
func (e Entry) Password() Password   { return e.f.Password }
func (e Entry) URL() string          { return e.f.URL }
func (e Entry) Notes() string        { return e.f.Notes }
func (e Entry) CreatedAt() time.Time { return e.f.CreatedAt }
func (e Entry) UpdatedAt() time.Time { return e.f.UpdatedAt }
func (e Entry) ExpiresOn() Date      { return e.f.ExpiresOn }

// Equal reports whether e and o hold the same data: every field, with the
// display name compared exactly and times compared as instants.
func (e Entry) Equal(o Entry) bool {
	a, b := e.f, o.f
	return a.Name == b.Name && a.Kind == b.Kind && a.Username == b.Username &&
		a.Password == b.Password && a.URL == b.URL && a.Notes == b.Notes &&
		a.CreatedAt.Equal(b.CreatedAt) && a.UpdatedAt.Equal(b.UpdatedAt) &&
		a.ExpiresOn.t.Equal(b.ExpiresOn.t)
}

// Fields returns a copy of the entry's data for storage and updates.
func (e Entry) Fields() EntryFields { return e.f }
