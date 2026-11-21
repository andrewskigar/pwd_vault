package domain

import (
	"fmt"
	"unicode/utf8"
)

// CheckText returns ErrInvalid, naming the field by label, unless s is valid
// UTF-8. Entry text must be: the vault payload is JSON, which would store
// invalid bytes as U+FFFD and hand the user back a different value. Valid
// text, U+FFFD and NUL included, is kept exactly; the value is never echoed.
func CheckText(label, s string) error {
	if !utf8.ValidString(s) {
		return fmt.Errorf("%s must be valid UTF-8: %w", label, ErrInvalid)
	}
	return nil
}
