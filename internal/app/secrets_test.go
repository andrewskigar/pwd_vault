package app_test

import (
	"testing"
	"time"

	"save_pwd/internal/app"
	"save_pwd/internal/domain"
)

// countingStore counts Seal and Open calls, so tests see which secrets a use
// case touches.
type countingStore struct {
	*writerStore
	seals, opens []domain.SecretField
}

func (s *countingStore) Seal(id domain.EntryID, field domain.SecretField, plain domain.Secret) (domain.Sealed, error) {
	s.seals = append(s.seals, field)
	return s.writerStore.Seal(id, field, plain)
}

func (s *countingStore) Open(id domain.EntryID, field domain.SecretField, sealed domain.Sealed) (domain.Secret, error) {
	s.opens = append(s.opens, field)
	return s.writerStore.Open(id, field, sealed)
}

func countingSession(t *testing.T) (*app.Session, *countingStore) {
	t.Helper()
	store := &countingStore{writerStore: withGithub(t)}
	sess, err := app.NewService(store, func() time.Time { return stamp }).Open(t.Context(), masterCred())
	if err != nil {
		t.Fatal(err)
	}
	return sess, store
}

func TestAddSealsBothSecretsForANewEntryID(t *testing.T) {
	t.Parallel()

	sess, store := countingSession(t)
	d := draft(t, "gitlab")
	d.Notes = secretOf(t, domain.FieldNotes, "recovery codes")

	e, err := sess.Add(t.Context(), d)
	if err != nil {
		t.Fatalf("Add: %v", err)
	}

	github, _ := sess.Find(mustName(t, "github"))
	if e.ID().IsZero() || e.ID() == github.ID() {
		t.Fatal("the new entry has no id of its own")
	}
	if plainOf(t, e, domain.FieldPassword) != "entry pw" || plainOf(t, e, domain.FieldNotes) != "recovery codes" {
		t.Fatal("the sealed secrets do not open to the draft's")
	}
	if len(store.seals) != 2 || len(store.opens) != 0 {
		t.Fatalf("seals %v, opens %v; want two seals and no opens", store.seals, store.opens)
	}
}

func TestUpdateOfOtherFieldsNeverTouchesTheSecrets(t *testing.T) {
	t.Parallel()

	sess, store := countingSession(t)
	before, _ := sess.Find(mustName(t, "github"))
	bob := "bob"

	e, err := sess.Update(t.Context(), mustName(t, "github"), app.EntryChanges{Username: &bob})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}

	if e.Password() != before.Password() || e.ID() != before.ID() {
		t.Fatal("the password was re-sealed or the id changed")
	}
	if len(store.seals) != 0 || len(store.opens) != 0 {
		t.Fatalf("seals %v, opens %v; want none", store.seals, store.opens)
	}
}

func TestUpdateClearsNotesWithTheZeroSecret(t *testing.T) {
	t.Parallel()

	sess, _ := countingSession(t)
	notes := secretOf(t, domain.FieldNotes, "n")
	if _, err := sess.Update(t.Context(), mustName(t, "github"), app.EntryChanges{Notes: &notes}); err != nil {
		t.Fatal(err)
	}
	none := domain.Secret{}
	e, err := sess.Update(t.Context(), mustName(t, "github"), app.EntryChanges{Notes: &none})
	if err != nil {
		t.Fatal(err)
	}
	if e.HasNotes() {
		t.Fatal("notes not cleared")
	}
}

func TestRevealOpensOnlyTheFieldAsked(t *testing.T) {
	t.Parallel()

	sess, store := countingSession(t)
	github, _ := sess.Find(mustName(t, "github"))

	notes, err := sess.Reveal(github, domain.FieldNotes)
	if err != nil || !notes.IsZero() {
		t.Fatalf("Reveal(notes) of an entry without notes = %v, %v; want the zero Secret", notes, err)
	}
	if len(store.opens) != 0 {
		t.Fatal("absent notes reached the store")
	}
	if got := reveal(t, sess, github, domain.FieldPassword); got != "pw-github" {
		t.Fatalf("password = %q", got)
	}
	if len(store.opens) != 1 || store.opens[0] != domain.FieldPassword {
		t.Fatalf("opens = %v, want just the password", store.opens)
	}
}
