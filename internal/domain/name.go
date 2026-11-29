package domain

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

// MaxNameRunes is the longest name, in characters (runes).
const MaxNameRunes = 128

// Name identifies an entry. It keeps the spelling the user typed for display,
// but names with the same Key are the same entry.
type Name struct{ display string }

// NewName trims surrounding space and returns ErrInvalid unless the result is
// 1..128 runes of valid UTF-8 without control characters.
func NewName(s string) (Name, error) {
	s = strings.TrimSpace(s)
	if err := CheckText("name", s); err != nil {
		return Name{}, err
	}
	if n := utf8.RuneCountInString(s); n == 0 || n > MaxNameRunes {
		return Name{}, fmt.Errorf("name must be 1 to %d characters: %w", MaxNameRunes, ErrInvalid)
	}
	if strings.ContainsFunc(s, unicode.IsControl) {
		return Name{}, fmt.Errorf("name must not contain control characters: %w", ErrInvalid)
	}
	return Name{display: s}, nil
}

func (n Name) String() string { return n.display }

// Key is the identity used for uniqueness and lookup: Unicode's canonical
// caseless match (NFD, full case folding, then NFC). Names that differ only
// in case (GitHub and github, Straße and STRASSE) or in how an accent is
// encoded (café composed, or as e plus a combining accent) are one entry.
func (n Name) Key() string { return Fold(n.display) }

// Fold is the form names are matched in, for any text: searches and prefixes
// fold the same way, so they find what Key does.
func Fold(s string) string {
	return norm.NFC.String(cases.Fold().String(norm.NFD.String(s)))
}

// IsZero reports whether n is the zero Name.
func (n Name) IsZero() bool { return n.display == "" }
