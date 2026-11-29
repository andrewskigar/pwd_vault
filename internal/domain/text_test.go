package domain_test

import (
	"errors"
	"testing"

	"save_pwd/internal/domain"
)

func TestCheckText(t *testing.T) {
	t.Parallel()

	for _, s := range []string{"", "plain", "pässwörd-日本", "al\uFFFDice", "n\x00n"} {
		if err := domain.CheckText("notes", s); err != nil {
			t.Errorf("CheckText(%q) error = %v, want nil", s, err)
		}
	}

	err := domain.CheckText("URL", "http://x/\xc3")

	if !errors.Is(err, domain.ErrInvalid) {
		t.Fatalf("CheckText(invalid UTF-8) error = %v, want ErrInvalid", err)
	}
	if got, want := err.Error(), "URL must be valid UTF-8: invalid input"; got != want {
		t.Fatalf("error = %q, want %q", got, want)
	}
}
