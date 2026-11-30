package app_test

import (
	"bytes"
	"testing"

	"save_pwd/internal/app"
	"save_pwd/internal/domain"
)

// fakeSeal is the test stores' Seal: no cryptography, but bound to the entry
// and field like the real one, so opening it for another entry or field
// fails as the real store does.
func fakeSeal(id domain.EntryID, field domain.SecretField, plain domain.Secret) (domain.Sealed, error) {
	b := append([]byte{byte(field)}, id[:]...)
	return domain.NewSealed(append(b, plain.Bytes()...)), nil
}

// fakeOpen undoes fakeSeal into a new buffer: app.ErrUnlock for any other
// entry or field.
func fakeOpen(id domain.EntryID, field domain.SecretField, sealed domain.Sealed) (domain.Secret, error) {
	b := sealed.Bytes()
	if len(b) < 1+len(id) || b[0] != byte(field) || !bytes.Equal(b[1:1+len(id)], id[:]) {
		return domain.Secret{}, app.ErrUnlock
	}
	plain := bytes.Clone(b[1+len(id):])
	if field == domain.FieldNotes {
		return domain.NewNotes(plain)
	}
	return domain.NewPassword(plain)
}

// sealedFor fake-seals text as field of id, for building stored entries.
func sealedFor(t *testing.T, id domain.EntryID, field domain.SecretField, text string) domain.Sealed {
	t.Helper()
	if text == "" {
		return domain.Sealed{}
	}
	s, err := fakeSeal(id, field, secretOf(t, field, text))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// secretOf is text as a password or notes Secret.
func secretOf(t *testing.T, field domain.SecretField, text string) domain.Secret {
	t.Helper()
	var (
		s   domain.Secret
		err error
	)
	if field == domain.FieldNotes {
		s, err = domain.NewNotes([]byte(text))
	} else {
		s, err = domain.NewPassword([]byte(text))
	}
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// reveal opens e's field through sess and returns it as text.
func reveal(t *testing.T, sess *app.Session, e domain.Entry, field domain.SecretField) string {
	t.Helper()
	s, err := sess.Reveal(e, field)
	if err != nil {
		t.Fatalf("Reveal %s: %v", field, err)
	}
	defer s.Wipe()
	return string(s.Bytes())
}

// plainOf fake-opens e's field as text, "" for absent notes.
func plainOf(t *testing.T, e domain.Entry, field domain.SecretField) string {
	t.Helper()
	if field == domain.FieldNotes && !e.HasNotes() {
		return ""
	}
	s, err := fakeOpen(e.ID(), field, e.Sealed(field))
	if err != nil {
		t.Fatalf("open %s of %s: %v", field, e.Name(), err)
	}
	return string(s.Bytes())
}
