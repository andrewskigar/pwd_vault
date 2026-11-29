package domain_test

import (
	"errors"
	"testing"

	"save_pwd/internal/domain"
)

// The same text in two Unicode forms: "café" composed (U+00E9) and
// decomposed (e + U+0301), as macOS file names and some keyboards give it.
const (
	cafeComposed   = "café"
	cafeDecomposed = "café"
)

func TestNameKeysMatchUnicodeEquivalentsAndCase(t *testing.T) {
	t.Parallel()

	same := []struct{ a, b string }{
		{cafeComposed, cafeDecomposed},
		{cafeComposed, "CAFÉ"},
		{"Straße", "STRASSE"},  // full case folding, not just lower-casing
		{"ſtrasse", "strasse"}, // the long s folds to s
		{"GitHub", "github"},
		{"\xef\xac\x81le", "file"}, // U+FB01, the fi ligature: full case folding expands it
	}
	for _, tt := range same {
		if name(t, tt.a).Key() != name(t, tt.b).Key() {
			t.Errorf("%q and %q have different keys", tt.a, tt.b)
		}
	}
	if name(t, "github").Key() == name(t, "gitlab").Key() {
		t.Error("different names share a key")
	}
}

func TestVaultTreatsEquivalentSpellingsAsOneEntry(t *testing.T) {
	t.Parallel()

	v := vaultOf(t, cafeComposed, "Straße")
	for _, typed := range []string{cafeDecomposed, "CAFÉ", "strasse"} {
		if _, err := v.Get(name(t, typed)); err != nil {
			t.Errorf("Get(%q) = %v, want the stored entry", typed, err)
		}
	}
	f := validFields(t)
	f.Name = name(t, cafeDecomposed)
	e, err := domain.NewEntry(f)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Add(e); !errors.Is(err, domain.ErrDuplicate) {
		t.Fatalf("Add(decomposed café) = %v, want ErrDuplicate", err)
	}
	if err := v.Remove(name(t, "STRASSE")); err != nil || v.Len() != 1 {
		t.Fatalf("Remove(STRASSE) = %v, Len %d", err, v.Len())
	}
	// The display name keeps the spelling it was stored with.
	if got, _ := v.Get(name(t, cafeDecomposed)); got.Name().String() != cafeComposed {
		t.Fatalf("display = %q, want the stored spelling", got.Name())
	}
}
